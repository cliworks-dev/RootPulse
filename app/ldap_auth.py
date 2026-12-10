"""Optional LDAP / Active Directory login.

Flow: bind with the service account, find the user with the user filter, bind as the user's DN with the
given password, then read the group DNs (memberOf, or all nested groups via AD's LDAP_MATCHING_RULE_IN_CHAIN).
ldap3 is blocking, so callers run these functions in a thread; they never touch the database.
"""
import json
import ssl

import ldap3
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from . import crypto, db

DEFAULTS = {
    "enabled": False,
    "url": "ldaps://dc01.example.local",  # several servers separated by spaces
    "start_tls": False,
    "verify_cert": True,
    "bind_dn": "",
    "bind_pw_enc": "",
    "base_dn": "",
    "user_filter": "(&(objectCategory=person)(objectClass=user)(sAMAccountName={username}))",
    "login_attr": "sAMAccountName",
    "nested": True,
    "timeout": 10,
}
IN_CHAIN = "1.2.840.113556.1.4.1941"  # AD: transitive group membership
STRATEGY = ldap3.SYNC  # tests swap in ldap3.MOCK_SYNC


class LDAPError(Exception):
    pass


def load() -> dict:
    row = db.q1("SELECT value FROM settings WHERE key='ldap'")
    return {**DEFAULTS, **(json.loads(row[0]) if row else {})}


def save(cfg: dict):
    db.x("INSERT INTO settings(key, value) VALUES ('ldap', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
         json.dumps({k: cfg[k] for k in DEFAULTS}))


def _server(cfg):
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED if cfg["verify_cert"] else ssl.CERT_NONE)
    servers = [ldap3.Server(u, tls=tls, connect_timeout=cfg["timeout"], get_info=ldap3.NONE) for u in cfg["url"].split()]
    if not servers:
        raise LDAPError("Kein LDAP-Server konfiguriert.")
    return servers[0] if len(servers) == 1 else ldap3.ServerPool(servers, ldap3.FIRST, active=1, exhaust=60)


def _bind(cfg, server, user, password, what):
    try:
        c = ldap3.Connection(server, user=user, password=password, receive_timeout=cfg["timeout"],
                             auto_referrals=False, raise_exceptions=False, read_only=True,
                             client_strategy=STRATEGY)
        if cfg["start_tls"]:
            c.open()
            c.start_tls()
        if not c.bind():
            raise LDAPError(f"{what} fehlgeschlagen: {c.result.get('description')} {c.result.get('message') or ''}".strip())
        return c
    except LDAPException as e:
        raise LDAPError(f"{what} fehlgeschlagen: {e}") from e


def _service(cfg, server):
    pw = crypto.decrypt(cfg["bind_pw_enc"]) if cfg["bind_pw_enc"] else ""
    return _bind(cfg, server, cfg["bind_dn"] or None, pw or None, "Bind mit Dienstkonto")


def _entries(conn):
    return [e for e in conn.response or [] if e.get("type") == "searchResEntry"]


def _first(value):
    return (value[0] if value else "") if isinstance(value, list) else (value or "")


def test_connection(cfg, server=None) -> str:
    server = server or _server(cfg)
    c = _service(cfg, server)
    try:
        if not c.search(cfg["base_dn"], "(objectClass=*)", ldap3.BASE, attributes=["distinguishedName"]):
            raise LDAPError(f"Base-DN nicht lesbar: {c.result.get('description')}")
    finally:
        c.unbind()
    return "Verbindung und Bind erfolgreich, Base-DN ist lesbar."


def authenticate(cfg, username: str, password: str, server=None) -> dict:
    """Returns {"username", "dn", "display_name", "groups": [dn, ...]} or raises LDAPError."""
    if not username or not password:  # an empty password would be an anonymous bind that "succeeds"
        raise LDAPError("Benutzername und Passwort erforderlich.")
    server = server or _server(cfg)
    svc = _service(cfg, server)
    try:
        flt = cfg["user_filter"].replace("{username}", escape_filter_chars(username))
        svc.search(cfg["base_dn"], flt, ldap3.SUBTREE,
                   attributes=["displayName", "memberOf", cfg["login_attr"]], size_limit=2)
        found = _entries(svc)
        if len(found) != 1:
            raise LDAPError("Benutzer nicht gefunden." if not found else "Benutzerfilter ist nicht eindeutig.")
        dn, attrs = found[0]["dn"], found[0]["attributes"]
        _bind(cfg, server, dn, password, "Anmeldung des Benutzers").unbind()
        groups = list(attrs.get("memberOf") or [])
        if cfg["nested"]:
            svc.search(cfg["base_dn"], f"(member:{IN_CHAIN}:={escape_filter_chars(dn)})", ldap3.SUBTREE, attributes=[])
            groups = sorted({*groups, *(e["dn"] for e in _entries(svc))})
    finally:
        svc.unbind()
    return {"username": _first(attrs.get(cfg["login_attr"])) or username, "dn": dn,
            "display_name": _first(attrs.get("displayName")), "groups": groups}


def mapped_roles(groups: list[str]) -> set[int]:
    lower = {g.lower() for g in groups}
    return {r["role_id"] for r in db.q("SELECT group_dn, role_id FROM ldap_group_roles") if r["group_dn"].lower() in lower}
