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

from app import inventory, crypto, db, ldap_auth, rbac  # noqa: E402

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


def test_scheduler_cron():
    from datetime import datetime
    from app import scheduler as sch
    tz = sch.TZ
    at = lambda *a: datetime(*a, tzinfo=tz).timestamp()  # noqa: E731
    fmt = lambda ts: datetime.fromtimestamp(ts, tz).strftime("%a %Y-%m-%d %H:%M")  # noqa: E731
    base = at(2026, 12, 10, 10, 0)  # Thursday
    assert fmt(sch.next_run("0 3 * * *", base)) == "Fri 2026-12-11 03:00"
    assert fmt(sch.next_run("30 10 * * *", base)) == "Thu 2026-12-10 10:30"
    assert fmt(sch.next_run("0 10 * * *", base)) == "Fri 2026-12-11 10:00"   # strictly after
    assert fmt(sch.next_run("0 4 * * 0", base)) == "Sun 2026-12-13 04:00"
    assert fmt(sch.next_run("0 4 * * 7", base)) == "Sun 2026-12-13 04:00"   # 7 = Sunday too
    assert fmt(sch.next_run("*/15 * * * *", base)) == "Thu 2026-12-10 10:15"
    assert fmt(sch.next_run("0 0 1 1 *", base)) == "Fri 2027-01-01 00:00"
    assert fmt(sch.next_run("0 8 13 * 5", base)) == "Fri 2026-12-11 08:00"   # dom OR dow when both set
    assert fmt(sch.next_run("0 2 29 2 *", base)) == "Tue 2028-02-29 02:00"
    for bad in ["", "* * * *", "60 * * * *", "0 24 * * *", "x * * * *", "5-1 * * * *"]:
        try:
            sch.parse(bad)
            raise AssertionError(bad)
        except ValueError:
            pass
    assert sch.build("daily", "03:05", [], 0, "") == "5 3 * * *"
    assert sch.build("weekly", "22:00", [5, 1, 1], 0, "") == "0 22 * * 1,5"
    assert sch.build("hourly", "", [], 17, "") == "17 * * * *"
    assert sch.build("cron", "", [], 0, " 0  3 * * 1-5 ") == "0 3 * * 1-5"
    assert sch.describe("5 3 * * *") == "täglich um 03:05 Uhr"
    assert sch.describe("0 22 * * 1,5") == "Mo, Fr um 22:00 Uhr"
    assert sch.describe("17 * * * *") == "stündlich zur Minute 17"
    assert sch.describe("0 3 * * 1-5") == "Cron: 0 3 * * 1-5"
    assert sch.form_values("0 22 * * 1,5") == {"mode": "weekly", "time": "22:00", "days": {1, 5}}
    once = "@once 2026-12-24T18:30"
    assert fmt(sch.next_run(once, base)) == "Thu 2026-12-24 18:30" and sch.next_run(once, at(2026, 12, 24, 18, 30)) is None
    assert sch.describe(once) == "einmalig am 24.12.2026 um 18:30 Uhr" and sch.form_values(once)["at"] == "2026-12-24T18:30"
    assert sch.build("once", "", [], 0, "", "2099-01-02T03:04") == "@once 2099-01-02T03:04"
    for bad in ("", "2000-01-01T00:00"):
        try:
            sch.build("once", "", [], 0, "", bad)
            raise AssertionError(bad)
        except ValueError:
            pass


def test_package_search():
    from fastapi.testclient import TestClient
    from app import main
    new = lambda name: db.x("INSERT INTO devices(name, host, username, password_enc, root_username, root_password_enc, "  # noqa: E731
                            "created) VALUES (?, 'h', '', '', 'root', '', 0)", name)
    deb, rhel, hidden = new("pk-deb"), new("pk-rhel"), new("pk-hidden")
    for did, ver in ((deb, "3.0.11-1~deb12u2"), (rhel, "1:3.0.7-27.el9"), (hidden, "1.1.1n-0")):
        db.x("INSERT INTO device_packages(device_id, name, version, arch) VALUES (?, 'openssl', ?, 'x86_64')", did, ver)
    db.x("INSERT INTO device_packages(device_id, name, version, arch) VALUES (?, 'libssl_x', '1', 'x86_64')", deb)
    db.x("UPDATE devices SET facts_json=? WHERE id=?", json.dumps({"upgradable": [
        {"name": "openssl", "from": "3.0.11-1~deb12u2", "to": "3.0.15-1~deb12u1", "source": "s", "security": True}]}), deb)
    g = db.x("INSERT INTO device_groups(name) VALUES ('pk')")
    for did in (deb, rhel):
        db.x("INSERT INTO device_group_members(group_id, device_id) VALUES (?,?)", g, did)
    role = db.x("INSERT INTO roles(name, permissions, all_devices) VALUES ('pk-viewer', ?, 0)", json.dumps(["device.view"]))
    db.x("INSERT INTO role_device_groups(role_id, group_id) VALUES (?,?)", role, g)
    uid = db.x("INSERT INTO users(username, pw_hash, created) VALUES ('pk', ?, 0)", crypto.hash_pw("pk-password"))
    db.x("INSERT INTO user_roles(user_id, role_id) VALUES (?,?)", uid, role)
    with TestClient(main.app) as c:
        assert c.post("/login", data={"username": "pk", "password": "pk-password"}).url.path == "/"
        page = c.get("/packages", params={"q": "openssl"}).text
        assert "pk-deb" in page and "pk-rhel" in page and "pk-hidden" not in page, "device scope must apply"
        assert "3.0.15-1~deb12u1" in page and "chip-rose" in page
        vuln = c.get("/packages", params={"q": "openssl", "op": "lt", "ver": "3.0.13"}).text
        assert "pk-deb" in vuln and "pk-rhel" in vuln  # epoch ignored when the query has none
        assert "pk-rhel" not in c.get("/packages", params={"q": "openssl", "op": "lt", "ver": "0:3.0.0"}).text
        assert "libssl_x" in c.get("/packages", params={"q": "ssl_"}).text
        assert "libssl_x" not in c.get("/packages", params={"q": "l_x%"}).text  # % is literal, not a wildcard
        db.x("UPDATE devices SET facts_json=? WHERE id=?", json.dumps({"upgradable": [
            {"name": "bashx", "from": "5.1", "to": "5.2", "source": "s", "security": False}]}), rhel)
        db.x("UPDATE devices SET facts_json=? WHERE id=?", json.dumps({"upgradable": [
            {"name": "zlibx", "from": "1", "to": "2", "source": "s", "security": True}]}), hidden)
        sec = c.get("/packages", params={"pending": "security"}).text
        assert "3.0.15-1~deb12u1" in sec and "bashx" not in sec and "zlibx" not in sec, "security only, device scope"
        assert "bashx" in c.get("/packages", params={"pending": "all"}).text
        db.x("UPDATE devices SET facts_json=? WHERE id=?", json.dumps({"upgradable": [
            {"name": "openssl", "from": "3.0.11", "to": "3.0.15", "source": "s", "security": True,
             "cves": ["CVE-2024-0727"], "severity": "Important"}]}), deb)
        db.x("INSERT INTO package_changes(device_id, ts, name, arch, old_version, new_version) "
             "VALUES (?, 1, 'curlx', 'amd64', NULL, '8.1')", deb)
        assert "openssl" in c.get("/packages", params={"pending": "security", "q": "cve-2024-0727"}).text
        page = c.get(f"/devices/{deb}").text
        assert "CVE-2024-0727" in page and "Hoch" in page and "curlx" in page and "neu installiert" in page


def test_templates_and_services():
    import shlex
    from fastapi.testclient import TestClient
    from app import jobs, main
    new = lambda name: db.x("INSERT INTO devices(name, host, username, password_enc, root_username, root_password_enc, "  # noqa: E731
                            "created) VALUES (?, '127.0.0.1', '', '', 'root', '', 0)", name)
    mine, other = new("tpl-mine"), new("tpl-other")
    g = db.x("INSERT INTO device_groups(name) VALUES ('tpl')")
    db.x("INSERT INTO device_group_members(group_id, device_id) VALUES (?,?)", g, mine)
    admin = db.x("INSERT INTO users(username, pw_hash, created) VALUES ('tpl-admin', ?, 0)", crypto.hash_pw("tpl-password"))
    db.x("INSERT INTO user_roles(user_id, role_id) VALUES (?,?)", admin, rbac.admin_role_id())
    op = db.x("INSERT INTO users(username, pw_hash, created) VALUES ('tpl-op', ?, 0)", crypto.hash_pw("tpl-password"))
    started = []
    jobs_start, jobs.start = jobs.start, lambda did, kind, cmd, actor, batch=None: started.append((did, kind, cmd)) or len(started)
    try:
        with TestClient(main.app) as c:
            assert c.post("/login", data={"username": "tpl-admin", "password": "tpl-password"}).url.path == "/"
            c.post("/templates", data={"name": "Logs zeigen", "command": "journalctl -u {{dienst}} -n {{ zeilen }}"})
            tid = db.q1("SELECT id FROM command_templates WHERE name='Logs zeigen'")[0]
            key = rbac.template_key(tid)
            c.post("/roles", data={"name": "tpl-runner", "perms": [key, "action.service", "bogus.perm"], "scope": "groups",
                                   "group_ids": [g]})
            role = db.q1("SELECT id, permissions FROM roles WHERE name='tpl-runner'")
            assert json.loads(role[1]) == ["action.service", key]
            db.x("INSERT INTO user_roles(user_id, role_id) VALUES (?,?)", op, role[0])
            for page in ("/templates", "/roles", "/schedules", f"/devices/{mine}", "/"):
                assert c.get(page).status_code == 200, page

            c.post("/schedules", data={"name": "tpl-s", "kind": f"tpl:{tid}", f"param.{tid}.dienst": "cron",
                                       f"param.{tid}.zeilen": "5", "target": "all", "mode": "daily", "time": "03:00"})
            sched = db.q1("SELECT * FROM schedules WHERE name='tpl-s'")
            assert json.loads(sched["command"]) == {"dienst": "cron", "zeilen": "5"}
            assert "Logs zeigen" in c.get("/schedules").text
            main.run_schedule(sched)
            assert started[-1][1:] == ("template", "# Vorlage: Logs zeigen\njournalctl -u cron -n 5")
            # one-time reboot of a single device
            assert "Einzelnes Gerät" in c.get("/schedules").text and "Neustart planen" in c.get(f"/devices/{mine}").text
            c.post("/schedules", data={"name": "once-s", "kind": "reboot", "target": "device", "target_device": mine,
                                       "mode": "once", "at": "2099-05-01T04:30"})
            once = db.q1("SELECT * FROM schedules WHERE name='once-s'")
            assert once["cron"] == "@once 2099-05-01T04:30" and once["target"] == f"device:{mine}" and once["next_run"]
            started.clear()
            main.run_schedule(once)
            assert [s[:2] for s in started] == [(mine, "reboot")]
            assert "einmalig am 01.05.2099 um 04:30 Uhr" in c.get("/schedules").text
            c.post("/schedules", data={"name": "past-s", "kind": "reboot", "target": "all", "mode": "once", "at": "2000-01-01T00:00"})
            assert not db.q1("SELECT 1 FROM schedules WHERE name='past-s'")
            db.x("DELETE FROM schedules WHERE name='once-s'")
            started.clear()
            c.post("/logout")
            assert c.post("/login", data={"username": "tpl-op", "password": "tpl-password"}).url.path == "/"
            evil = "nginx; rm -rf / #"
            c.post("/actions", data={"device_ids": mine, "kind": f"tpl:{tid}", f"param.{tid}.dienst": evil,
                                     f"param.{tid}.zeilen": "50", "command": "id"})
            assert started[-1] == (mine, "template", f"# Vorlage: Logs zeigen\njournalctl -u {shlex.quote(evil)} -n 50")
            n = len(started)
            c.post("/actions", data={"device_ids": other, "kind": f"tpl:{tid}", f"param.{tid}.dienst": "x",
                                     f"param.{tid}.zeilen": "1"})
            c.post("/actions", data={"device_ids": mine, "kind": f"tpl:{tid}", f"param.{tid}.dienst": "x"})  # zeilen missing
            c.post("/actions", data={"device_ids": mine, "kind": "custom", "command": "id"})
            c.post("/actions", data={"device_ids": mine, "kind": "service", "command": "restart a.service; id"})
            assert len(started) == n, "other device, missing placeholder, custom command and bad unit must be refused"
            c.post("/actions", data={"device_ids": mine, "kind": "service", "command": "restart nginx.service"})
            assert started[-1][1] == "service" and started[-1][2].startswith("systemctl restart nginx.service;")
            c.post("/actions", data={"device_ids": mine, "kind": "account", "command": "lock alice"})
            assert len(started) == n + 1, "op has no action.accounts"
            db.x("UPDATE roles SET permissions=? WHERE id=?", json.dumps(["action.service", "action.accounts", key]), role[0])
            pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
            jobs.patch_facts(mine, {"accounts": inventory.account_state(
                f"==acct==\nu\troot\t0\t/root\t/bin/bash\t$:\troot\nk\t{pub} root@x\n"
                "u\talice\t1000\t/home/alice\t/bin/bash\t!:1\talice sudo")})
            c.post("/actions", data={"device_ids": mine, "kind": "account", "acct_op": "add", "acct_user": "bob",
                                     "acct_arg": f"{pub} bob@pc\n"})
            assert started[-1][1] == "account" and "useradd -m -s /bin/bash bob" in started[-1][2]
            c.post("/actions", data={"device_ids": mine, "kind": "account", "acct_op": "addkey", "acct_user": "alice",
                                     "acct_arg": "ssh-ed25519 AAAA; id"})
            c.post("/actions", data={"device_ids": other, "kind": "account", "command": "lock alice"})
            assert started[-1][1] == "account" and "bob" in started[-1][2], "bad key and other device must be refused"
            page = c.get(f"/devices/{mine}").text
            assert "delkey alice" not in page and "delkey root AAAAC3" in page and "unlock alice" in page
            assert "lock root" not in page and 'data-open="acct-add"' in page
            page = c.get(f"/devices/{mine}").text
            assert "Logs zeigen" in page and f"param.{tid}.dienst" in page
            assert c.get("/templates", follow_redirects=False).status_code == 303  # no templates.manage

        jobs.update_service(mine, {"name": "nginx.service", "description": "", "active": "failed", "sub": "failed",
                                   "enabled": "enabled"})
        facts = json.loads(db.q1("SELECT facts_json FROM devices WHERE id=?", mine)[0])
        assert facts["services_failed"] == 1 and facts["services"][0]["name"] == "nginx.service"
    finally:
        jobs.start = jobs_start


def test_backup_restore():
    import sqlite3
    from cryptography.fernet import Fernet
    from fastapi.testclient import TestClient
    from app import main
    uid = db.x("INSERT INTO users(username, pw_hash, created) VALUES ('bk', ?, 0)", crypto.hash_pw("bk-password"))
    db.x("INSERT INTO user_roles(user_id, role_id) VALUES (?,?)", uid, rbac.admin_role_id())
    dev = db.x("INSERT INTO devices(name, host, username, password_enc, root_username, root_password_enc, created) "
               "VALUES ('keep','h','u',?, 'root', ?, 0)", crypto.encrypt("pw"), crypto.encrypt("rootpw"))
    login = {"username": "bk", "password": "bk-password"}
    with TestClient(main.app) as c, TestClient(main.app) as other:
        assert c.post("/login", data=login).url.path == "/"
        assert other.post("/login", data=login).url.path == "/"
        r = c.get("/backup/download")
        assert r.status_code == 200 and r.content.startswith(b"SQLite format 3")
        backup = r.content
        db.x("DELETE FROM devices WHERE id=?", dev)
        db.x("INSERT INTO devices(name, host, username, password_enc, root_username, root_password_enc, created) "
             "VALUES ('after','h','', '', 'root', '', 0)")

        def restore(data):
            return c.post("/backup/restore", files={"file": ("b.db", data)}, follow_redirects=False)

        assert restore(b"not a database").headers["location"] == "/backup"
        path = os.path.join(tempfile.mkdtemp(), "foreign.db")
        open(path, "wb").write(backup)
        con = sqlite3.connect(path)
        con.execute("UPDATE devices SET root_password_enc=?", (Fernet(Fernet.generate_key()).encrypt(b"x").decode(),))
        con.commit()
        con.close()
        r = restore(open(path, "rb").read())
        assert r.headers["location"] == "/backup", "backup from another ROOTPULSE_SECRET must be refused"
        assert db.q1("SELECT 1 FROM devices WHERE name='after'")

        assert restore(backup).headers["location"] == "/login"
        assert crypto.decrypt(db.q1("SELECT root_password_enc FROM devices WHERE id=?", dev)[0]) == "rootpw"
        assert not db.q1("SELECT 1 FROM devices WHERE name='after'")
        assert other.get("/backup", follow_redirects=False).headers["location"] == "/login", "old sessions must end"
        assert c.post("/login", data=login).url.path == "/"
        assert c.get("/backup").status_code == 200


def test_cvss_dashboard():
    from fastapi.testclient import TestClient
    from app import cvss, main
    nvd = {"vulnerabilities": [{"cve": {"metrics": {
        "cvssMetricV31": [{"source": "cna", "type": "Secondary", "cvssData": {"baseScore": 5.5, "baseSeverity": "MEDIUM"}},
                          {"source": "nvd", "type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}],
        "cvssMetricV2": [{"cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}]}}}]}
    assert cvss.parse(nvd) == (9.8, "CRITICAL") and cvss.parse({"vulnerabilities": []}) == (None, "")
    assert cvss.parse({"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV2": nvd["vulnerabilities"][0]["cve"]
                                                                ["metrics"]["cvssMetricV2"]}}}]}) == (5.0, "MEDIUM")

    for cve, score, sev in (("CVE-2099-0001", 9.8, "CRITICAL"), ("CVE-2099-0002", 4.0, "MEDIUM")):
        db.x("INSERT OR REPLACE INTO cve_scores(id, score, severity, fetched) VALUES (?,?,?,0)", cve, score, sev)
    cvss.load()
    assert cvss.level({"cves": ["CVE-2099-0002"], "severity": "Important"}) == "HIGH", "distro rating counts too"
    assert cvss.level({"cves": ["CVE-2099-0002", "CVE-2099-0001"]}) == "CRITICAL"
    assert cvss.level({"cves": ["CVE-2099-0009"]}) == ""
    # the distro's rating wins over the NVD's; NVD only fills in where the distro gave none
    assert cvss.level({"cves": ["CVE-2099-0001"], "severity": "Low"}) == "LOW"
    assert cvss.level({"cves": ["CVE-2099-0001", "CVE-2099-0002"], "severity": "high",
                       "urgency": {"CVE-2099-0001": "low", "CVE-2099-0002": ""}}) == "HIGH"
    assert cvss.cve_level("CVE-2099-0002", {"urgency": {"CVE-2099-0002": ""}}) == "MEDIUM"
    assert [r["id"] for r in main.severe_cves([(1, {"name": "a", "cves": ["CVE-2099-0001"], "urgency": {"CVE-2099-0001": "low"}}),
                                               (2, {"name": "b", "cves": ["CVE-2099-0001"], "urgency": {"CVE-2099-0001": "high"}})])["rows"]] \
        == ["CVE-2099-0001"], "worst distro rating across devices counts"
    assert main.severe_cves([(1, {"name": "a", "cves": ["CVE-2099-0001"], "severity": "Moderate"})])["rows"] == []
    k = lambda *names: main.severe_cves([(1, {"name": n, "cves": ["CVE-2099-0001"]}) for n in names])["kernel"]
    assert k("linux") == k("kernel") == k("linux-azure") == k("linux-hwe-6.8") == k("openssl", "linux") == 1
    assert k("linux-firmware") == k("linux-atm") == k("openssl") == k("kernelshark") == 0

    did = db.x("INSERT INTO devices(name, host, username, password_enc, root_username, root_password_enc, created, "
               "facts_json) VALUES ('cv-host', 'h', '', '', 'root', '', 0, ?)", json.dumps({"upgradable": [
                   {"name": "libfoo", "from": "1", "to": "2", "source": "s", "security": True,
                    "cves": ["CVE-2099-0001", "CVE-2099-0002"]}]}))
    admin_role = db.q1("SELECT id FROM roles WHERE builtin=1")[0]
    uid = db.x("INSERT INTO users(username, pw_hash, created) VALUES ('cv-admin', ?, 0)", crypto.hash_pw("cv-password"))
    db.x("INSERT INTO user_roles(user_id, role_id) VALUES (?,?)", uid, admin_role)
    with TestClient(main.app) as c:
        c.post("/login", data={"username": "cv-admin", "password": "cv-password"})
        page = c.get("/").text
        assert "CVE-2099-0001" in page and "Kritisch" in page and "CVE-2099-0002" not in page, "only high/critical"
        assert "CVE-2099-0001 · 9.8" in c.get(f"/devices/{did}").text
    db.x("DELETE FROM devices WHERE id=?", did)


def test_open_vulns():
    import asyncio
    import bz2
    import zlib
    from fastapi.testclient import TestClient
    from app import cvss, main, secdata
    deb = zlib.compress("\n".join([
        "VERSION 1", "CVE-2099-1000,,unfixed", "CVE-2099-1001,,fixed in unstable", "CVE-2099-1002,,fixed in release",
        "CVE-2099-1003,,binary only", "TEMP-0000000-ABCDEF,,no cve id", "",
        "openssl,0,SH  ,,", "openssl,1,S   ,3.5.0-1,3.0.11-1~deb12u2", "openssl,2,SH F,3.6.0-1,",
        "libfoo1,3,BM  ,,", "openssl,4,S   ,,", "", "openssl,libssl3 openssl", ""]).encode())
    feed = secdata.parse_debian(deb)
    assert [e[0] for e in feed["openssl"]] == ["CVE-2099-1000", "CVE-2099-1001"], "release fixes and TEMP ids skipped"
    pkgs = [("libssl3", "3.0.11-1~deb12u2", "openssl", "3.0.11-1~deb12u2"), ("libfoo1", "1.0", "foo", "1.0"),
            ("openssl", "3.0.11-1~deb12u2", "openssl", "3.0.11-1~deb12u2")]
    assert sorted(secdata.match("debian", feed, pkgs)) == [
        ("libfoo1", "1.0", "foo", "CVE-2099-1003", "medium"),
        ("libssl3", "3.0.11-1~deb12u2", "openssl", "CVE-2099-1000", "high")], "1001 is fixed in exactly that version"
    assert secdata.match("debian", feed, [("libssl3", "3.6.0-1", "openssl", "3.6.0-1")]) == [
        ("libssl3", "3.6.0-1", "openssl", "CVE-2099-1000", "high")], "1001 fixed in unstable 3.5.0-1 <= 3.6.0-1"

    ns = 'xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" ' \
         'xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"'
    oval = f"""<oval_definitions {ns}><definitions>
      <definition id="d1" class="vulnerability"><metadata><reference source="CVE" ref_id="CVE-2099-2000"/>
        <advisory><cve priority="high">CVE-2099-2000</cve></advisory></metadata>
        <criteria><criterion test_ref="t1" comment="bar source package in noble, might be affected and may need fixing."/>
        <criterion test_ref="t2" comment="baz source package in noble, is affected and has been fixed (note: '2')."/></criteria>
      </definition></definitions><tests>
      <linux-def:dpkginfo_test id="t1"><linux-def:object object_ref="o1"/></linux-def:dpkginfo_test>
      <linux-def:dpkginfo_test id="t2"><linux-def:object object_ref="o2"/><linux-def:state state_ref="s2"/></linux-def:dpkginfo_test>
      </tests><objects><linux-def:dpkginfo_object id="o1"><linux-def:name var_ref="v1"/></linux-def:dpkginfo_object>
      <linux-def:dpkginfo_object id="o2"><linux-def:name var_ref="v2"/></linux-def:dpkginfo_object></objects>
      <variables><constant_variable id="v1"><value>libbar1</value><value>bar-utils</value></constant_variable>
      <constant_variable id="v2"><value>baz</value></constant_variable></variables></oval_definitions>"""
    ub = secdata.parse_ubuntu(bz2.compress(oval.encode()))
    assert ub == {"libbar1": [("CVE-2099-2000", "high", "bar")], "bar-utils": [("CVE-2099-2000", "high", "bar")]}
    assert secdata.match("ubuntu", ub, [("bar-utils", "1", "bar", "1"), ("libbar1", "1", "bar", "1"), ("baz", "1", "", "")]) \
        == [("bar-utils", "1", "bar", "CVE-2099-2000", "high")], "one row per source package and CVE"

    rh = f"""<oval_definitions {ns}><definitions>
      <definition id="r1" class="vulnerability"><metadata><reference source="CVE" ref_id="CVE-2099-3000"/>
        <advisory><severity>Important</severity><affected><resolution state="Will not fix">
        <component>lame</component><component>lame-libs</component></resolution></affected></advisory></metadata></definition>
      <definition id="r2" class="patch"><metadata><reference source="CVE" ref_id="CVE-2099-3001"/>
        <advisory><affected><resolution state="Affected"><component>x</component></resolution></affected></advisory></metadata></definition>
      </definitions></oval_definitions>"""
    feed = secdata.parse_rhel(bz2.compress(rh.encode()))
    assert feed == {"lame": [("CVE-2099-3000", "high", None)], "lame-libs": [("CVE-2099-3000", "high", None)]}
    assert secdata.match("rhel", feed, [("lame-libs", "3.100-12.el9", "lame", "3.100-12.el9"), ("lame", "3.100-12.el9", "", "")]) \
        == [("lame", "3.100-12.el9", "lame", "CVE-2099-3000", "high")], "grouped by source package"
    assert secdata.feed_key({"os_id": "rocky", "os_version": "9.4"}) == "rhel/9"
    assert secdata.feed_key({"os_id": "almalinux", "os_version": "8.10"}) == "rhel/8"
    assert secdata.feed_key({"os_id": "rhel", "os_version": "10.0"}) == "rhel/10"
    feed = secdata.parse_debian(deb)
    assert secdata.feed_key({"os_id": "debian", "os_codename": "trixie"}) == "debian/trixie"
    assert secdata.feed_key({"os_id": "fedora", "os_version": "40"}) is None
    assert secdata.feed_key({"os_id": "ubuntu", "os_codename": "x/../y"}) is None
    did = db.x("INSERT INTO devices(name, host, username, password_enc, root_username, root_password_enc, created, "
               "facts_json) VALUES ('ov-host', 'h', '', '', 'root', '', 0, ?)",
               json.dumps({"os_id": "debian", "os_codename": "trixie"}))
    db.conn.executemany("INSERT INTO device_packages(device_id, name, version, arch, source, source_version) "
                        "VALUES (?,?,?,'amd64',?,?)", [(did, *p) for p in pkgs])
    assert "debian/trixie" in secdata._due()

    async def fake_get(self, url, **kw):
        assert url == "https://security-tracker.debian.org/tracker/debsecan/release/1/trixie"
        return httpx.Response(200, content=deb, request=httpx.Request("GET", url))
    import httpx
    orig = httpx.AsyncClient.get
    httpx.AsyncClient.get = fake_get
    try:
        asyncio.run(secdata.refresh())
    finally:
        httpx.AsyncClient.get = orig
    assert db.q1("SELECT vulns_checked FROM devices WHERE id=?", did)[0], "checked"
    assert "debian/trixie" not in secdata._due(), "fresh feed, every device checked"
    v = secdata.open_vulns([did])[did]
    assert [(u["name"], u["cves"], u["severity"]) for u in v] == [("foo", ["CVE-2099-1003"], "medium"),
                                                                  ("openssl", ["CVE-2099-1000"], "high")]
    assert "CVE-2099-1000" in cvss._wanted(), "open CVEs get a CVSS rating too"

    admin_role = db.q1("SELECT id FROM roles WHERE builtin=1")[0]
    uid = db.x("INSERT INTO users(username, pw_hash, created) VALUES ('ov-admin', ?, 0)", crypto.hash_pw("ov-password"))
    db.x("INSERT INTO user_roles(user_id, role_id) VALUES (?,?)", uid, admin_role)
    db.x("UPDATE devices SET facts_json=json_set(COALESCE(facts_json, '{}'), '$.obsolete', json(?)) WHERE id=?",
         json.dumps([{"name": "iceweasel", "version": "24.8.1esr-1~deb7u1", "arch": "amd64"}]), did)
    with TestClient(main.app) as c:
        c.post("/login", data={"username": "ov-admin", "password": "ov-password"})
        page = c.get("/").text
        assert "Veraltete Pakete" in page and "pending=obsolete" in page
        obs = c.get("/packages?pending=obsolete").text
        assert "iceweasel" in obs and "24.8.1esr-1~deb7u1" in obs and "veraltet" in obs
        assert "iceweasel" not in c.get("/packages?pending=obsolete&q=zzz").text
        assert "24.8.1esr-1~deb7u1" in c.get(f"/devices/{did}").text
        assert "1 veraltete(s) Paket(e)" in c.get("/devices").text
        assert "/devices?filter=reboot" in page and "Keine passenden Geräte" in c.get("/devices?filter=reboot").text
        db.x("UPDATE devices SET facts_json=json_set(facts_json, '$.reboot_required', json('true')) WHERE id=?", did)
        assert "1 veraltete(s) Paket(e)" in c.get("/devices?filter=reboot").text
        db.x("UPDATE devices SET facts_json=json_remove(facts_json, '$.reboot_required') WHERE id=?", did)
        dev = c.get(f"/devices/{did}").text
        assert "Kernel:" not in dev and ">2</span> Lücken" in dev
        db.x("INSERT INTO device_packages(device_id, name, version, arch) VALUES (?, 'linux-image-amd64', '6.1.1', 'amd64')", did)
        for cve, urg in (("CVE-2099-2000", "high"), ("CVE-2099-2001", "low")):
            db.x("INSERT INTO device_vulns(device_id, package, version, source, cve, urgency) "
                 "VALUES (?, 'linux-image-amd64', '6.1.1', 'linux', ?, ?)", did, cve, urg)
        dev = c.get(f"/devices/{did}").text
        assert ">4</span> Lücken" in dev and "Kernel: <span" in dev and ">2</span>, davon" in dev
        assert 'chip chip-sky">Kernel<' in dev and "davon 1 im Kernel" not in c.get("/").text
        db.x("DELETE FROM device_vulns WHERE source='linux'")
        db.x("DELETE FROM device_packages WHERE name='linux-image-amd64'")
        assert "noch ohne Update" not in page and "CVE-2099-1000" not in page, "open vulns stay off the dashboard"
        page = c.get("/packages?pending=open").text
        assert "CVE-2099-1000" in page and "CVE-2099-1003" not in page, "default: from HIGH up"
        assert "CVE-2099-1003" in c.get("/packages?pending=open&level=").text
        assert "CVE-2099-1000" in c.get(f"/devices/{did}").text
        # upgraded since the check: the stale row disappears until the next match
        db.x("UPDATE device_packages SET version='3.7' WHERE device_id=? AND name='libssl3'", did)
        assert "CVE-2099-1000" not in c.get("/packages?pending=open").text
    db.x("DELETE FROM devices WHERE id=?", did)


def test_rh10_sync():
    import asyncio
    import httpx
    from app import secdata
    secdata.RH_DELAY = 0
    records = {"CVE-2099-4000": {"threat_severity": "Important", "package_state": [
        {"product_name": "Red Hat Enterprise Linux 10", "fix_state": "Fix deferred", "package_name": "lame"},
        {"product_name": "Red Hat Enterprise Linux 10", "fix_state": "Not affected", "package_name": "x"},
        {"product_name": "Red Hat Enterprise Linux 10", "fix_state": "Affected", "package_name": "rhel10/foo-flatpak"},
        {"product_name": "Red Hat Enterprise Linux 9", "fix_state": "Affected", "package_name": "y"}]},
        "CVE-2099-4001": {"threat_severity": "Low"}}
    calls = []

    class Client:
        async def get(self, url, params=None):
            calls.append(url)
            req = httpx.Request("GET", url)
            if url.endswith("/cve.json"):
                return httpx.Response(200, json=[{"CVE": c} for c in records], request=req)
            if url == secdata.VEX_CHANGES:
                return httpx.Response(200, request=req, text='"2099/cve-2099-4001.json","2099-01-02T00:00:00+00:00"\n'
                                                              '"2099/cve-2099-0001.json","2000-01-01T00:00:00+00:00"\n')
            cve = url.rsplit("/", 1)[-1].removesuffix(".json")
            return httpx.Response(200, json=records[cve], request=req) if cve in records else \
                httpx.Response(404, request=req)

    assert secdata.rh10_feed() is None, "nothing mirrored yet"
    asyncio.run(secdata.rh_sync(Client()))
    assert secdata.rh10_feed() == {"lame": [("CVE-2099-4000", "high", None)]}
    assert secdata.match("rhel", secdata.rh10_feed(), [("lame-libs", "3.100-1.el10", "lame", "3.100-1.el10")]) == \
        [("lame-libs", "3.100-1.el10", "lame", "CVE-2099-4000", "high")], "matched by source package"
    calls.clear()
    records["CVE-2099-4001"]["package_state"] = [{"product_name": "Red Hat Enterprise Linux 10", "fix_state": "Affected",
                                                  "package_name": "curl"}]
    asyncio.run(secdata.rh_sync(Client()))
    assert calls == [secdata.VEX_CHANGES, f"{secdata.HYDRA}/cve/CVE-2099-4001.json"], "only changes after the mark"
    assert secdata.rh10_feed()["curl"] == [("CVE-2099-4001", "low", None)]
    assert db.q1("SELECT value FROM settings WHERE key='rh10_changes'")[0] == "2099-01-02T00:00:00+00:00"
    db.x("DELETE FROM rh_cves")
    db.x("DELETE FROM settings WHERE key='rh10_changes'")


def test_follow_up_inventory():
    import asyncio
    from app import jobs
    did = db.x("INSERT INTO devices(name, host, port, username, password_enc, root_username, root_password_enc, "
               "created) VALUES ('fu-host', '127.0.0.1', 0, '', '', 'root', '', 0)")
    started = []
    orig = (jobs.POLL, jobs.SETTLE, jobs.start)
    jobs.POLL, jobs.SETTLE = 0.05, 0
    jobs.start = lambda device_id, kind, *a: started.append((device_id, kind))

    async def scenario():
        srv = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        dev = {"id": did, "host": "127.0.0.1", "port": port}
        task = asyncio.create_task(jobs._follow_up(dev, reboot=True))
        await asyncio.sleep(0.3)
        assert not started, "must wait until the host went down and came back"
        srv.close()
        await srv.wait_closed()
        await asyncio.sleep(0.3)
        assert not started, "host is down"
        srv = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", port)
        await asyncio.wait_for(task, 5)
        srv.close()
        assert started == [(did, "inventory")]
    try:
        asyncio.run(scenario())
    finally:
        jobs.POLL, jobs.SETTLE, jobs.start = orig
        db.x("DELETE FROM devices WHERE id=?", did)


def test_totp():
    import time
    from fastapi.testclient import TestClient
    from app import main
    # RFC 6238 appendix B (SHA-1, truncated to 6 digits)
    rfc = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert crypto.totp_at(rfc, 59 // 30) == "287082" and crypto.totp_at(rfc, 1111111109 // 30) == "081804"
    assert crypto.totp_verify(rfc, "287 082", now=59) == 1 and crypto.totp_verify(rfc, "287082", last=1, now=59) is None

    uid = db.x("INSERT INTO users(username, pw_hash, created) VALUES ('mfa', ?, 0)", crypto.hash_pw("mfa-password"))
    login = {"username": "mfa", "password": "mfa-password"}
    code = lambda secret, d=0: crypto.totp_at(secret, int(time.time() // 30) + d)  # noqa: E731
    with TestClient(main.app) as c:
        assert c.post("/login", data=login).url.path == "/"
        page = c.get("/account").text
        secret = page.split("secret=")[1].split("&")[0]
        assert c.post("/account/totp", data={"code": "000000" if code(secret) != "000000" else "111111"}).url.path \
            == "/account" and not db.q1("SELECT totp_enc FROM users WHERE id=?", uid)[0]
        c.post("/account/totp", data={"code": code(secret)})
        assert crypto.decrypt(db.q1("SELECT totp_enc FROM users WHERE id=?", uid)[0]) == secret

        c.post("/logout")
        assert c.post("/login", data=login).url.path == "/login/totp"
        assert c.get("/", follow_redirects=False).headers["location"] == "/login", "no access before the 2nd factor"
        assert c.post("/login/totp", data={"code": code(secret, 1)}).url.path == "/login", "pending login was dropped"
        assert c.post("/login", data=login).url.path == "/login/totp"
        assert c.post("/login/totp", data={"code": code(secret)}).url.path == "/login/totp", "code was used already"
        assert c.post("/login/totp", data={"code": code(secret, 1)}).url.path == "/"

        c.post("/logout")
        db.x("UPDATE users SET totp_last=0 WHERE id=?", uid)
        c.post("/login", data=login)
        for _ in range(main.MFA_MAX_FAILS):
            c.post("/login/totp", data={"code": "abcdef"})
        assert c.post("/login/totp", data={"code": code(secret)}).url.path == "/login/totp", "locked after failures"
        main._mfa_fails.clear()

        # admin reset (lost phone): password alone is enough again
        c.post("/logout")
        admin_role = db.q1("SELECT id FROM roles WHERE builtin=1")[0]
        aid = db.x("INSERT INTO users(username, pw_hash, created) VALUES ('mfa-admin', ?, 0)", crypto.hash_pw("adm-password"))
        db.x("INSERT INTO user_roles(user_id, role_id) VALUES (?,?)", aid, admin_role)
        assert c.post("/login", data={"username": "mfa-admin", "password": "adm-password"}).url.path == "/"
        c.post(f"/users/{uid}", data={"reset_totp": "1"})
        c.post("/logout")
        assert c.post("/login", data=login).url.path == "/"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")
