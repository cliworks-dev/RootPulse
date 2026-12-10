"""Roles/permissions and LDAP login (against ldap3's in-memory mock server). Plain asserts, no pytest needed."""
import json
import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("ROOTPULSE_SECRET", "testsecret1234567890")
os.environ["ROOTPULSE_DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ldap3  # noqa: E402
from cryptography import x509  # noqa: E402

from app import crypto, db, ldap_auth, rbac  # noqa: E402

db.init()


def test_access_scopes():
    d1 = db.x("INSERT INTO devices(name, host, username, password_enc, root_username, root_password_enc, created) "
              "VALUES ('web1','h','', '', 'root', '', 0)")
    d2 = db.x("INSERT INTO devices(name, host, username, password_enc, root_username, root_password_enc, created) "
              "VALUES ('db1','h','', '', 'root', '', 0)")
    g = db.x("INSERT INTO device_groups(name) VALUES ('web')")
    db.x("INSERT INTO device_group_members(group_id, device_id) VALUES (?,?)", g, d1)
    web = db.x("INSERT INTO roles(name, permissions, all_devices) VALUES ('web-ops', ?, 0)",
               json.dumps(["action.upgrade", "users.manage"]))
    db.x("INSERT INTO role_device_groups(role_id, group_id) VALUES (?,?)", web, g)
    reader = db.x("INSERT INTO roles(name, permissions, all_devices) VALUES ('reader', ?, 1)", json.dumps(["device.view"]))

    a = rbac.Access([web])
    assert a.can("action.upgrade", d1) and not a.can("action.upgrade", d2)
    assert a.can("device.view", d1) and not a.can("device.view", d2)  # implied by the device permission
    assert a.can("users.manage") and not a.has("action.reboot")       # global permission ignores the scope
    assert not a.can("device.view", None)                             # deleted devices need full scope
    assert a.sql_filter("device.view") == ("device_id IN (?)", [d1])

    b = rbac.Access([web, reader])
    assert b.devices("device.view") is None and b.devices("action.upgrade") == {d1}
    assert rbac.Access([]).sql_filter("device.view") == ("0=1", [])

    rbac.seed()
    admin = rbac.Access([rbac.admin_role_id()])
    assert all(admin.can(p, d2) for p in rbac.PERMISSIONS)


def _mock_server():
    server = ldap3.Server("mock_ad")
    c = ldap3.Connection(server, client_strategy=ldap3.MOCK_SYNC)
    c.strategy.add_entry("cn=svc,dc=ex,dc=local", {"userPassword": "svcpw", "objectClass": "user"})
    c.strategy.add_entry("dc=ex,dc=local", {"objectClass": "domain"})
    c.strategy.add_entry("cn=Anna Admin,ou=users,dc=ex,dc=local", {
        "userPassword": "annapw", "objectClass": "user", "objectCategory": "person", "sAMAccountName": "anna",
        "displayName": "Anna Admin", "memberOf": ["CN=RP-Admins,OU=Groups,DC=ex,DC=local"]})
    return server


def test_ldap_login():
    ldap_auth.STRATEGY = ldap3.MOCK_SYNC
    cfg = {**ldap_auth.DEFAULTS, "enabled": True, "url": "mock_ad", "bind_dn": "cn=svc,dc=ex,dc=local",
           "bind_pw_enc": crypto.encrypt("svcpw"), "base_dn": "dc=ex,dc=local", "nested": False}
    server = _mock_server()
    info = ldap_auth.authenticate(cfg, "anna", "annapw", server)
    assert info["dn"] == "cn=Anna Admin,ou=users,dc=ex,dc=local" and info["display_name"] == "Anna Admin"
    assert info["groups"] == ["CN=RP-Admins,OU=Groups,DC=ex,DC=local"]
    for user, pw in [("anna", "wrong"), ("anna", ""), ("nobody", "x"), ("*", "annapw")]:
        try:
            ldap_auth.authenticate(cfg, user, pw, server)
            raise AssertionError(f"login {user!r} must fail")
        except ldap_auth.LDAPError:
            pass
    assert ldap_auth.test_connection(cfg, server).startswith("Verbindung")
    role = db.x("INSERT INTO roles(name, permissions) VALUES ('ldap-admins', '[]')")
    db.x("INSERT INTO ldap_group_roles(group_dn, role_id) VALUES ('cn=rp-admins,ou=groups,dc=ex,dc=local', ?)", role)
    assert ldap_auth.mapped_roles(info["groups"]) == {role}  # DN comparison ignores case
    assert ldap_auth.mapped_roles(["CN=Other,DC=ex,DC=local"]) == set()


def test_live_events_filtered():
    from app import jobs
    scoped, full = jobs.Client(0, {1}), jobs.Client(0, None)
    jobs.clients.update({scoped, full})
    jobs.broadcast({"t": "status", "device_id": 2, "action_id": 5}, [1, 2])
    assert scoped.queue.empty() and full.queue.get_nowait()["waiting"] == 2
    jobs.broadcast({"t": "status", "device_id": 1, "action_id": 6}, [1, 2])
    assert scoped.queue.get_nowait()["waiting"] == 1  # only counts prompts it may see
    jobs.clients.clear()


def make_ca(name="Test Proxy CA"):
    import datetime
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, hashes.SHA256()))
    return cert, key


def test_trusted_ca():
    from cryptography.hazmat.primitives.serialization import Encoding
    from app import trust
    cert, _ = make_ca()
    pem = cert.public_bytes(Encoding.PEM)
    base = len(trust.ssl_context().get_ca_certs())
    assert trust.add(pem, "admin") == ["CN=Test Proxy CA"]
    assert trust.add(cert.public_bytes(Encoding.DER), "admin") == []  # same cert as DER: deduplicated
    assert len(trust.ssl_context().get_ca_certs()) == base + 1
    row = db.q1("SELECT id, is_ca FROM trusted_cas")
    assert row["is_ca"] == 1
    trust.remove(row["id"])
    assert len(trust.ssl_context().get_ca_certs()) == base
    for junk in (b"", b"hello", b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"):
        try:
            trust.add(junk, "admin")
            raise AssertionError("garbage accepted")
        except ValueError:
            pass


def test_fetch_chain_from_intercepting_server():
    import datetime
    import socket
    import ssl
    import threading
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from app import trust
    root, root_key = make_ca("Proxy Root")
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")]))
            .issuer_name(root.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .sign(root_key, hashes.SHA256()))
    d = tempfile.mkdtemp()
    with open(f"{d}/c.pem", "wb") as f:
        f.write(leaf.public_bytes(serialization.Encoding.PEM) + root.public_bytes(serialization.Encoding.PEM))
    with open(f"{d}/k.pem", "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
    srv = socket.create_server(("127.0.0.1", 0))

    def accept():
        conn, _ = srv.accept()
        try:
            ctx.wrap_socket(conn, server_side=True).close()
        except OSError:
            pass
    threading.Thread(target=accept, daemon=True).start()
    chain = trust.fetch_chain("127.0.0.1", srv.getsockname()[1])
    srv.close()
    assert [c["subject"] for c in chain] == ["CN=localhost", "CN=Proxy Root"]
    assert chain[1].get("recommended") and not chain[0].get("recommended")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")
