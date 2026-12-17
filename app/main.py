import asyncio
import json
import os
import re
import secrets
import shlex
import sqlite3
import tempfile
import time
from datetime import datetime
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from urllib.parse import quote, urlparse

from cryptography.fernet import InvalidToken
from fastapi import Depends, FastAPI, File, Form, Request, UploadFile, WebSocket
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import crypto, cvss, db, inventory, jobs, ldap_auth, rbac, scheduler, secdata, trust, updater

BASE = Path(__file__).parent
templates = Jinja2Templates(directory=BASE / "templates")
templates.env.globals.update(STATUS=jobs.STATUS, KINDS=jobs.KIND_LABELS, PARALLEL=jobs.PARALLEL,
                              PERMISSIONS=rbac.PERMISSIONS, PERMISSION_SECTIONS=rbac.PERMISSION_SECTIONS,
                              CVSS=cvss.SCORES, CVSS_LABELS=cvss.LABELS, cvss_level=cvss.level,
                              cve_level=cvss.cve_level, TZ=str(scheduler.TZ))


def _bytes(n):
    if n is None:
        return "–"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


templates.env.filters["bytes"] = _bytes


@asynccontextmanager
async def lifespan(app):
    prepare_db()
    tasks = [asyncio.create_task(updater.check_loop()), asyncio.create_task(scheduler.loop(run_schedule)),
             asyncio.create_task(cvss.loop()), asyncio.create_task(secdata.loop()),
             asyncio.create_task(secdata.rh_loop())]
    yield
    for t in tasks:
        t.cancel()


def prepare_db():
    """Startup and after a restore: migrate, end leftover actions, ensure an admin, recompute schedules."""
    db.init()
    db.x(f"UPDATE actions SET status='interrupted', finished=? WHERE status IN {jobs.ACTIVE_SQL}",
         time.time())
    created = None
    if not db.q1("SELECT 1 FROM users WHERE source='local'"):
        user = os.environ.get("ROOTPULSE_ADMIN_USER") or "admin"
        pw = os.environ.get("ROOTPULSE_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        created = db.x("INSERT INTO users(username, pw_hash, created) VALUES (?,?,?)", user, crypto.hash_pw(pw), time.time())
        if not os.environ.get("ROOTPULSE_ADMIN_PASSWORD"):
            print(f"*** Initialer Admin-Zugang: {user} / {pw} ***", flush=True)
    rbac.seed()  # first start after the upgrade: every existing user becomes Administrator
    if created:
        db.x("INSERT OR IGNORE INTO user_roles(user_id, role_id) VALUES (?,?)", created, rbac.admin_role_id())
    for s in db.q("SELECT id FROM schedules"):  # runs missed while down are skipped
        scheduler.reschedule(s["id"])
    trust.reset()
    cvss.load()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=crypto.SESSION_KEY, same_site="strict",
                   max_age=12 * 3600, https_only=os.environ.get("ROOTPULSE_HTTPS") == "1")
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")


# ---------- helpers ----------

class LoginRequired(Exception):
    pass


@app.exception_handler(LoginRequired)
async def _login_required(request, exc):
    return RedirectResponse("/login", 303)


class Forbidden(Exception):
    pass


@app.exception_handler(Forbidden)
async def _forbidden(request, exc):
    flash(request, "Dafür fehlt dir die Berechtigung.", "error")
    return RedirectResponse("/", 303)


def load_user(uid) -> dict | None:
    """Session user with effective permissions, or None if deleted, disabled or LDAP was switched off."""
    u = uid and db.q1("SELECT * FROM users WHERE id=?", uid)
    if not u or u["disabled"] or (u["source"] == "ldap" and not ldap_auth.load()["enabled"]):
        return None
    return {"id": u["id"], "username": u["username"], "display_name": u["display_name"], "source": u["source"],
            "acc": rbac.Access(rbac.user_role_ids(u))}


def session_epoch() -> str:
    """Changed by a restore: user ids in old session cookies may then belong to someone else."""
    row = db.q1("SELECT value FROM settings WHERE key='session_epoch'")
    return row[0] if row else ""


def session_user(session) -> dict | None:
    return load_user(session.get("uid")) if session.get("epoch", "") == session_epoch() else None


async def current_user(request: Request):
    user = session_user(request.session)
    if not user:
        request.session.clear()
        raise LoginRequired()
    return user


def require(perm: str):
    async def dep(user=Depends(current_user)):
        if not user["acc"].has(perm):
            raise Forbidden()
        return user
    return dep


def check(user, perm: str, device_id=None):
    if not user["acc"].can(perm, device_id):
        raise Forbidden()


def flash(request: Request, msg: str, kind: str = "success"):
    request.session.setdefault("flash", []).append([kind, msg])


def back(path: str):
    return RedirectResponse(path, 303)


def render(request: Request, name: str, user=None, **ctx):
    acc = user["acc"] if user else rbac.Access([])
    return templates.TemplateResponse(request, name, {
        "user": user, "flashes": request.session.pop("flash", []), "can": acc.can, "has": acc.has,
        "waiting": jobs.waiting_count(acc.devices("device.view")) if user else 0, "path": request.url.path,
        "version": updater.VERSION, "update_available": updater.update_available(), "TPLS": command_templates(), **ctx})


def device_view(row, active: dict, last_status: dict) -> dict:
    d = {k: row[k] for k in ("id", "name", "host", "port", "username", "root_username", "use_sudo", "host_key", "last_seen",
                                "vulns_checked")}
    d["has_root_pw"] = bool(row["root_password_enc"])
    d["facts"] = json.loads(row["facts_json"] or "{}")
    if row["id"] in active:
        d["state"] = jobs.STATUS[active[row["id"]]]
    elif last_status.get(row["id"]) in ("failed", "interrupted"):
        d["state"] = ["Fehler", "failed"]
    elif row["last_seen"] and time.time() - row["last_seen"] < 86400:
        d["state"] = ["Erreichbar", "success"]
    else:
        d["state"] = ["Unbekannt", "muted"]
    return d


def devices_view(acc: rbac.Access, where: str = "", *args) -> list[dict]:
    """Devices the user may see, with state and facts."""
    active = {}
    prio = {"waiting_input": 3, "running": 2, "queued": 1}
    for r in db.q(f"SELECT device_id, status FROM actions WHERE status IN {jobs.ACTIVE_SQL}"):
        if prio[r["status"]] > prio.get(active.get(r["device_id"]), 0):
            active[r["device_id"]] = r["status"]
    last = {r["device_id"]: r["status"] for r in db.q(
        "SELECT device_id, status FROM actions WHERE id IN "
        f"(SELECT MAX(id) FROM actions WHERE status NOT IN {jobs.ACTIVE_SQL} GROUP BY device_id)")}
    return [device_view(r, active, last) for r in db.q(f"SELECT * FROM devices {where} ORDER BY name", *args)
            if acc.can("device.view", r["id"])]


# ---------- auth ----------

@app.get("/login")
async def login_page(request: Request):
    if request.session.get("uid"):
        return back("/")
    return render(request, "login.html")


@app.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    username = username.strip()
    u = db.q1("SELECT * FROM users WHERE username=? AND source='local'", username)
    if u:  # local accounts always win over a directory account with the same name
        uid = u["id"] if not u["disabled"] and crypto.verify_pw(password, u["pw_hash"]) else None
    else:
        uid = await ldap_login(username, password)
    if not uid:
        flash(request, "Benutzername oder Passwort falsch – oder kein Zugriff freigegeben.", "error")
        return back("/login")
    request.session.clear()
    if u and u["totp_enc"]:  # password ok, second factor still missing: no "uid" in the session yet
        request.session.update(mfa_uid=uid, mfa_at=time.time(), epoch=session_epoch())
        return back("/login/totp")
    return _finish_login(request, uid)


def _finish_login(request: Request, uid: int):
    db.x("UPDATE users SET last_login=? WHERE id=?", time.time(), uid)
    request.session.clear()
    request.session["uid"] = uid
    request.session["epoch"] = session_epoch()
    return back("/")


# ponytail: in-memory, per process; resets on restart. Limits guessing after a leaked password.
_mfa_fails: dict[int, list[float]] = {}
MFA_MAX_FAILS, MFA_WINDOW = 5, 300


def _mfa_pending(request: Request):
    """The user row waiting for its second factor, or None if the pending login expired or is invalid."""
    s = request.session
    if not s.get("mfa_uid") or time.time() - s.get("mfa_at", 0) > MFA_WINDOW or s.get("epoch", "") != session_epoch():
        return None
    u = db.q1("SELECT * FROM users WHERE id=? AND source='local' AND disabled=0", s["mfa_uid"])
    return u if u and u["totp_enc"] else None


@app.get("/login/totp")
async def login_totp_page(request: Request):
    if not _mfa_pending(request):
        request.session.clear()
        return back("/login")
    return render(request, "login.html", totp=True)


@app.post("/login/totp")
async def login_totp(request: Request, code: str = Form(...)):
    u = _mfa_pending(request)
    if not u:
        request.session.clear()
        flash(request, "Anmeldung abgelaufen – bitte erneut anmelden.", "error")
        return back("/login")
    now = time.time()
    fails = _mfa_fails[u["id"]] = [t for t in _mfa_fails.get(u["id"], []) if now - t < MFA_WINDOW]
    step = None if len(fails) >= MFA_MAX_FAILS else \
        crypto.totp_verify(crypto.decrypt(u["totp_enc"]), code, u["totp_last"])
    if step is None:
        fails.append(now)
        print(f"2FA-Code für „{u['username']}“ abgelehnt.", flush=True)
        flash(request, "Zu viele Fehlversuche – bitte einige Minuten warten." if len(fails) > MFA_MAX_FAILS
              else "Code ungültig.", "error")
        return back("/login/totp")
    _mfa_fails.pop(u["id"], None)
    db.x("UPDATE users SET totp_last=? WHERE id=?", step, u["id"])
    return _finish_login(request, u["id"])


async def ldap_login(username: str, password: str) -> int | None:
    """Directory login. Allowed if the user is in a group mapped to a role or was released directly with roles."""
    cfg = ldap_auth.load()
    if not cfg["enabled"] or not username or not password:
        return None
    try:
        info = await asyncio.to_thread(ldap_auth.authenticate, cfg, username, password)
    except ldap_auth.LDAPError as e:
        print(f"LDAP-Login „{username}“ abgelehnt: {e}", flush=True)
        return None
    name = info["username"]
    if db.q1("SELECT 1 FROM users WHERE source='local' AND lower(username)=lower(?)", name):
        print(f"LDAP-Login „{name}“ abgelehnt: gleichnamiger lokaler Benutzer existiert.", flush=True)
        return None
    row = db.q1("SELECT * FROM users WHERE source='ldap' AND lower(username)=lower(?)", name)
    roles = ldap_auth.mapped_roles(info["groups"])
    direct = row and db.q1("SELECT 1 FROM user_roles WHERE user_id=?", row["id"])
    if (row and row["disabled"]) or not (roles or direct):
        print(f"LDAP-Login „{name}“ abgelehnt: gesperrt oder in keiner freigegebenen Gruppe.", flush=True)
        return None
    if row:
        db.x("UPDATE users SET username=?, display_name=?, ldap_dn=?, ldap_role_ids=? WHERE id=?",
             name, info["display_name"], info["dn"], json.dumps(sorted(roles)), row["id"])
        return row["id"]
    return db.x("INSERT INTO users(username, pw_hash, created, source, display_name, ldap_dn, ldap_role_ids) "
                "VALUES (?, '', ?, 'ldap', ?, ?, ?)", name, time.time(), info["display_name"], info["dn"],
                json.dumps(sorted(roles)))


@app.post("/logout")
async def logout(request: Request):
    request.session.clear()
    return back("/login")


# ---------- own account (2FA) ----------

@app.get("/account")
async def account_page(request: Request, user=Depends(current_user)):
    u = db.q1("SELECT totp_enc FROM users WHERE id=?", user["id"])
    secret = None
    if user["source"] == "local" and not u["totp_enc"]:
        # the new secret waits in the (signed) session until a code from the app confirms it
        secret = request.session.setdefault("totp_new", crypto.totp_secret())
    uri = secret and ("otpauth://totp/RootPulse:" + quote(user["username"]) +
                      f"?secret={secret}&issuer=RootPulse")
    return render(request, "account.html", user, enabled=bool(u["totp_enc"]), secret=secret, uri=uri)


@app.post("/account/totp")
async def account_totp_enable(request: Request, user=Depends(current_user), code: str = Form(...)):
    secret = request.session.get("totp_new")
    step = secret and user["source"] == "local" and crypto.totp_verify(secret, code)
    if not step:
        flash(request, "Code ungültig – Uhrzeit von Telefon und Server prüfen.", "error")
        return back("/account")
    db.x("UPDATE users SET totp_enc=?, totp_last=? WHERE id=?", crypto.encrypt(secret), step, user["id"])
    request.session.pop("totp_new", None)
    flash(request, "Zwei-Faktor-Anmeldung aktiviert.")
    return back("/account")


@app.post("/account/totp/disable")
async def account_totp_disable(request: Request, user=Depends(current_user), code: str = Form(...)):
    u = db.q1("SELECT totp_enc, totp_last FROM users WHERE id=?", user["id"])
    if not u["totp_enc"] or crypto.totp_verify(crypto.decrypt(u["totp_enc"]), code, u["totp_last"]) is None:
        flash(request, "Code ungültig.", "error")
        return back("/account")
    db.x("UPDATE users SET totp_enc='', totp_last=0 WHERE id=?", user["id"])
    flash(request, "Zwei-Faktor-Anmeldung deaktiviert.")
    return back("/account")


# ---------- dashboard ----------

@app.get("/")
async def dashboard(request: Request, user=Depends(current_user)):
    acc = user["acc"]
    devices = devices_view(acc)
    stats = {
        "devices": len(devices),
        "reachable": sum(1 for d in devices if d["state"][1] == "success"),
        "updates": sum(d["facts"].get("updates") or 0 for d in devices),
        "security": sum(d["facts"].get("security_updates") or 0 for d in devices),
        "reboot": sum(1 for d in devices if d["facts"].get("reboot_required")),
        "obsolete": sum(len(d["facts"].get("obsolete") or []) for d in devices),
    }
    attention = [d for d in devices if d["state"][1] in ("waiting", "failed") or d["facts"].get("services_failed")
                 or d["facts"].get("updates") or d["facts"].get("reboot_required")]
    cond, args = acc.sql_filter("device.view")
    recent = db.q(f"SELECT * FROM actions WHERE {cond} ORDER BY id DESC LIMIT 8", *args)
    vulns = severe_cves((d["id"], u) for d in devices for u in d["facts"].get("upgradable") or [])
    return render(request, "dashboard.html", user, stats=stats, attention=attention, recent=recent,
                  vulns=vulns, **mass_ctx(devices))


# kernel source packages: Debian/Ubuntu "linux" and Ubuntu's flavours (linux-azure, linux-hwe-6.8, …), RHEL "kernel"/"kernel-rt"
KERNEL_RE = re.compile(r"(linux|kernel)(-(?!firmware$|atm$|base$|tools-common$)[\w.+-]+)?")


def severe_cves(entries) -> dict:
    """CVEs rated high or critical in (device id, update-like entry) pairs (cvss.cve_level: distro rating
    before NVD); a CVE rated differently by two distros counts with its worst rating."""
    found: dict[str, dict] = {}
    for did, u in entries:
        for c in u.get("cves") or []:
            sev = cvss.cve_level(c, u)
            if sev in ("CRITICAL", "HIGH"):
                v = found.setdefault(c, {"id": c, "score": cvss.SCORES.get(c, (None, ""))[0], "sev": sev,
                                         "devices": set(), "pkgs": set()})
                v["sev"] = min(v["sev"], sev, key=cvss.LEVELS.index)
                v["devices"].add(did)
                v["pkgs"].add(u["name"])
    rows = sorted(found.values(), key=lambda v: (cvss.LEVELS.index(v["sev"]), -(v["score"] or 0), v["id"]))
    return {"rows": rows, "devices": len(set().union(*(v["devices"] for v in rows))) if rows else 0,
            "kernel": sum(any(KERNEL_RE.fullmatch(p) for p in v["pkgs"]) for v in rows)}


# ---------- devices ----------

def _device_fields(name, host, port, username, root_username, use_sudo, password, root_password, old=None):
    """Validate the device form. On edit `old` is the stored row: blank passwords keep the stored ones.
    Modes: no username = direct root SSH · username + sudo = `sudo -i` · username = `su -` with root password."""
    name, host, username, root_username = (s.strip() for s in (name, host, username, root_username))
    if not (name and host and root_username) or not 1 <= port <= 65535:
        raise ValueError("Bitte alle Pflichtfelder korrekt ausfüllen.")
    if use_sudo and not username:
        raise ValueError("Für sudo wird ein SSH-Benutzer gebraucht.")
    if username and not (password or (old and old["password_enc"])):
        raise ValueError("Für den SSH-Benutzer fehlt das Passwort (oder Benutzer leer lassen für direkten Root-Login).")
    if not use_sudo and not (root_password or (old and old["root_password_enc"])):
        raise ValueError("Root-Passwort fehlt (oder „Benutzer hat sudo-Rechte“ aktivieren).")
    return name, host, port, username, root_username


@app.get("/devices")
async def devices_page(request: Request, filter: str = "", user=Depends(current_user)):
    devices = devices_view(user["acc"])
    label, pred = TARGETS.get(filter, (None, None))
    shown = [d for d in devices if pred(d)] if pred else devices
    return render(request, "devices.html", user, devices=shown, filter_label=label, **mass_ctx(devices))


@app.post("/devices")
async def device_create(request: Request, user=Depends(require("device.create")),
                        name: str = Form(...), host: str = Form(...), port: int = Form(22),
                        username: str = Form(""), password: str = Form(""), use_sudo: bool = Form(False),
                        root_username: str = Form("root"), root_password: str = Form("")):
    try:
        fields = _device_fields(name, host, port, username, root_username, use_sudo, password, root_password)
    except ValueError as e:
        flash(request, str(e), "error")
        return back("/devices")
    did = db.x("INSERT INTO devices(name, host, port, username, password_enc, root_username, root_password_enc, "
               "use_sudo, created) VALUES (?,?,?,?,?,?,?,?,?)",
               fields[0], fields[1], fields[2], fields[3], crypto.encrypt(password) if fields[3] else "",
               fields[4], crypto.encrypt(root_password) if root_password else "", int(use_sudo), time.time())
    aid = jobs.start(did, "inventory", None, user["username"])
    flash(request, f"Gerät „{fields[0]}“ angelegt – Verbindung wird getestet.")
    return back(f"/actions/{aid}")


VERSION_OPS = {"lt": ("<", lambda c: c < 0), "le": ("≤", lambda c: c <= 0), "eq": ("=", lambda c: c == 0),
               "ge": ("≥", lambda c: c >= 0), "gt": (">", lambda c: c > 0)}


@app.get("/packages")
async def packages_page(request: Request, user=Depends(current_user), q: str = "", op: str = "", ver: str = "",
                        pending: str = "", level: str = "HIGH"):
    """Search the stored package lists of all visible devices, optionally filtered by version.
    pending=all|security lists the pending updates from the devices' facts instead, pending=obsolete the installed
    packages no repository offers any more,
    pending=open the known vulnerabilities without a fix (secdata), from `level` up ('' = all)."""
    q, ver = q.strip(), ver.strip()
    pending = pending if pending in ("all", "security", "open", "obsolete") else ""
    level = level if level in cvss.LEVELS else ""
    groups: dict[str, list] = {}
    truncated = False
    if pending == "open":
        devices = {d["id"]: d["name"] for d in devices_view(user["acc"])}
        for did, us in secdata.open_vulns(list(devices)).items():
            for u in us:
                lvl = cvss.level(u)
                if (not level or lvl and cvss.LEVELS.index(lvl) <= cvss.LEVELS.index(level)) and \
                        q.lower() in " ".join([u["name"], *u["cves"]]).lower():
                    groups.setdefault(u["name"], []).append(
                        {"name": u["name"], "version": u["from"], "arch": "", "device_id": did,
                         "device": devices[did], "pending": u, "level": lvl})
    elif pending == "obsolete":
        for d in devices_view(user["acc"]):
            for o in d["facts"].get("obsolete") or []:
                if q.lower() in o["name"].lower():
                    groups.setdefault(o["name"], []).append({**o, "device_id": d["id"], "device": d["name"], "pending": None})
    elif pending:
        for d in devices_view(user["acc"]):
            for u in d["facts"].get("upgradable") or []:
                if (pending == "all" or u["security"]) and q.lower() in " ".join([u["name"], *u.get("cves", [])]).lower():
                    groups.setdefault(u["name"], []).append(
                        {"name": u["name"], "version": u["from"] or "–", "arch": "", "device_id": d["id"],
                         "device": d["name"], "pending": u})
    elif q:
        cond, args = user["acc"].sql_filter("device.view", "p.device_id")
        like = "%" + q.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
        rows = db.q(f"SELECT p.name, p.version, p.arch, d.id AS device_id, d.name AS device, d.facts_json "
                    f"FROM device_packages p JOIN devices d ON d.id = p.device_id "
                    f"WHERE {cond} AND p.name LIKE ? ESCAPE '!' ORDER BY p.name, d.name LIMIT 5001", *args, like)
        truncated = len(rows) > 5000
        test = VERSION_OPS[op][1] if op in VERSION_OPS and ver else None
        updates: dict[int, dict] = {}
        for r in rows[:5000]:
            # a version typed without epoch ("3.0.13") is compared against the package version without its epoch
            if test and not test(inventory.vercmp(r["version"] if ":" in ver else r["version"].split(":", 1)[-1], ver)):
                continue
            if r["device_id"] not in updates:
                updates[r["device_id"]] = {u["name"]: u for u in json.loads(r["facts_json"] or "{}").get("upgradable", [])}
            groups.setdefault(r["name"], []).append({**dict(r), "pending": updates[r["device_id"]].get(r["name"])})
    worst = lambda rows: min((cvss.LEVELS.index(r["level"]) if r.get("level") else 9) for r in rows)
    ordered = sorted(groups.items(), key=lambda g: (worst(g[1]) if pending == "open" else 0, g[0] != q, g[0]))
    return render(request, "packages.html", user, q=q, op=op, ver=ver, ops=VERSION_OPS, groups=ordered, pending=pending,
                  level=level, levels=cvss.LEVELS[:3],
                  devices=len({r["device_id"] for _, rs in ordered for r in rs}), truncated=truncated)


@app.get("/devices/{did}")
async def device_page(request: Request, did: int, user=Depends(current_user)):
    devs = devices_view(user["acc"], "WHERE id=?", did)
    if not devs:
        return back("/devices")
    groups = db.q("SELECT g.name FROM device_groups g JOIN device_group_members m ON m.group_id=g.id "
                  "WHERE m.device_id=? ORDER BY g.name", did)
    actions = db.q("SELECT * FROM actions WHERE device_id=? ORDER BY id DESC LIMIT 50", did)
    packages = db.q("SELECT name, version, arch, size_kb, summary FROM device_packages WHERE device_id=? ORDER BY name", did)
    upgradable = {u["name"]: u["to"] for u in devs[0]["facts"].get("upgradable") or []}
    changes = db.q("SELECT * FROM package_changes WHERE device_id=? ORDER BY ts DESC, name LIMIT 500", did)
    vulns = sorted(secdata.open_vulns([did]).get(did, []),
                   key=lambda u: (cvss.LEVELS.index(cvss.level(u)) if cvss.level(u) else 9, u["name"]))
    kernel = {u["name"] for u in vulns if KERNEL_RE.fullmatch(u["name"])}
    severe = severe_cves((did, u) for u in vulns)
    vuln_counts = {"total": len({c for u in vulns for c in u["cves"]}), "severe": len(severe["rows"]),
                   "kernel": len({c for u in vulns if u["name"] in kernel for c in u["cves"]}),
                   "kernel_severe": severe["kernel"]}
    return render(request, "device.html", user, d=devs[0], actions=actions, packages=packages, upgradable=upgradable,
                  groups=[g[0] for g in groups], changes=changes, vulns=vulns, kernel=kernel, vuln_counts=vuln_counts,
                  vulns_supported=bool(secdata.feed_key(devs[0]["facts"])))


@app.post("/devices/{did}")
async def device_update(request: Request, did: int, user=Depends(current_user),
                        name: str = Form(...), host: str = Form(...), port: int = Form(22),
                        username: str = Form(""), password: str = Form(""), use_sudo: bool = Form(False),
                        root_username: str = Form("root"), root_password: str = Form("")):
    check(user, "device.edit", did)
    old = db.q1("SELECT password_enc, root_password_enc FROM devices WHERE id=?", did)
    try:
        fields = _device_fields(name, host, port, username, root_username, use_sudo, password, root_password, old)
    except ValueError as e:
        flash(request, str(e), "error")
        return back(f"/devices/{did}")
    db.x("UPDATE devices SET name=?, host=?, port=?, username=?, root_username=?, use_sudo=? WHERE id=?",
         *fields, int(use_sudo), did)
    if not fields[3]:
        db.x("UPDATE devices SET password_enc='' WHERE id=?", did)  # direct root login
    elif password:
        db.x("UPDATE devices SET password_enc=? WHERE id=?", crypto.encrypt(password), did)
    if root_password:
        db.x("UPDATE devices SET root_password_enc=? WHERE id=?", crypto.encrypt(root_password), did)
    flash(request, "Gerät gespeichert.")
    return back(f"/devices/{did}")


@app.post("/devices/{did}/delete")
async def device_delete(request: Request, did: int, user=Depends(current_user)):
    check(user, "device.edit", did)
    db.x("DELETE FROM devices WHERE id=?", did)
    flash(request, "Gerät gelöscht. Das Aktionslog bleibt erhalten.")
    return back("/devices")


@app.post("/devices/{did}/reset-hostkey")
async def device_reset_hostkey(request: Request, did: int, user=Depends(current_user)):
    check(user, "device.edit", did)
    db.x("UPDATE devices SET host_key=NULL WHERE id=?", did)
    flash(request, "Host-Key zurückgesetzt. Der nächste Kontakt speichert den neuen Key.")
    return back(f"/devices/{did}")


# ---------- actions ----------

# Targets for mass actions: label + predicate on a devices_view() entry.
TARGETS = {
    "all": ("Alle Geräte", lambda d: True),
    "updates": ("Mit ausstehenden Updates", lambda d: (d["facts"].get("updates") or 0) > 0),
    "security": ("Mit Sicherheits-Updates", lambda d: (d["facts"].get("security_updates") or 0) > 0),
    "reboot": ("Neustart erforderlich", lambda d: bool(d["facts"].get("reboot_required"))),
    "failed": ("Fehler beim letzten Lauf", lambda d: d["state"][1] == "failed"),
}


def all_targets() -> dict:
    """TARGETS plus one target per device group ("group:<id>")."""
    targets, members = dict(TARGETS), {}
    for r in db.q("SELECT group_id, device_id FROM device_group_members"):
        members.setdefault(r[0], set()).add(r[1])
    for g in db.q("SELECT id, name FROM device_groups ORDER BY name"):
        ids = members.get(g["id"], set())
        targets[f"group:{g['id']}"] = (f"Gruppe „{g['name']}“", lambda d, ids=ids: d["id"] in ids)
    for d in db.q("SELECT id, name FROM devices ORDER BY name"):  # single device, used by schedules
        targets[f"device:{d['id']}"] = (d["name"], lambda x, i=d["id"]: x["id"] == i)
    return targets


def mass_ctx(devices: list[dict]) -> dict:
    """Targets and device counts for the mass action dialog, over the devices the user can see."""
    targets = all_targets()
    counts = {key: sum(1 for d in devices if pred(d)) for key, (_, pred) in targets.items()}
    targets = {k: v for k, v in targets.items() if not k.startswith("device:") and (not k.startswith("group:") or counts[k])}
    return {"targets": targets, "counts": counts}


@app.post("/actions")
async def action_start(request: Request, user=Depends(current_user), device_ids: list[int] = Form([]),
                       target: str = Form(""), kind: str = Form(...), command: str = Form("")):
    ref = urlparse(request.headers.get("referer", "")).path or "/devices"
    form = await request.form()
    if kind == "account" and "acct_op" in form:  # modal forms send the parts separately
        command = " ".join(str(form.get(k, "")).strip() for k in ("acct_op", "acct_user", "acct_arg"))
    res = launch(user, kind, command, device_ids, target, params=form_params(form, kind))
    if "error" in res:
        flash(request, res["error"], "error")
        return back(ref)
    if "aid" in res:
        return back(f"/actions/{res['aid']}")
    flash(request, res["summary"])
    return back(f"/actions?batch={res['batch']}")


PLACEHOLDER_RE = re.compile(r"\{\{\s*(\w+)\s*\}\}")


def template_params(command: str) -> list[str]:
    return list(dict.fromkeys(PLACEHOLDER_RE.findall(command)))


def command_templates() -> list[dict]:
    return [{**dict(t), "key": rbac.template_key(t["id"]), "params": template_params(t["command"])}
            for t in db.q("SELECT * FROM command_templates ORDER BY name")]


def fill_template(tpl, values: dict) -> str:
    """Fill {{name}} placeholders. Every value is shell-quoted, so whoever may only run the template
    cannot smuggle in commands of their own."""
    missing = [p for p in template_params(tpl["command"]) if not str(values.get(p, "")).strip()]
    if missing:
        raise ValueError(f"Bitte ausfüllen: {', '.join(missing)}.")
    body = PLACEHOLDER_RE.sub(lambda m: shlex.quote(str(values[m.group(1)]).strip()), tpl["command"])
    return f"# Vorlage: {' '.join(tpl['name'].split())}\n{body}"


def form_params(form, kind: str) -> dict | None:
    """Placeholder values of the chosen template; the fields are named param.<template id>.<placeholder>."""
    if not kind.startswith("tpl:"):
        return None
    prefix = f"param.{kind[4:]}."
    return {k[len(prefix):]: str(v) for k, v in form.items() if k.startswith(prefix)}


def resolve_action(kind: str, command: str, params: dict | None = None) -> tuple[str, str, str, str]:
    """UI/schedule kind -> (stored kind, label, permission, command). Raises ValueError with a user message."""
    if kind.startswith("tpl:"):
        tpl = db.q1("SELECT * FROM command_templates WHERE id=?", int(kind[4:])) if kind[4:].isdigit() else None
        if not tpl:
            raise ValueError("Diese Befehlsvorlage gibt es nicht mehr.")
        return "template", f"Vorlage „{tpl['name']}“", kind, fill_template(tpl, params or {})
    if kind == "service":
        cmd = inventory.service_command(command)
        if not cmd:
            raise ValueError("Ungültige Dienst-Aktion.")
        return "service", "Dienst", "action.service", cmd
    if kind == "account":
        cmd = inventory.account_command(command)
        if not cmd:
            raise ValueError("Ungültige Benutzer-Aktion (Benutzername oder SSH-Schlüssel prüfen).")
        return "account", "Benutzerverwaltung", "action.accounts", cmd
    command = command.strip()
    if kind not in jobs.COMMANDS or kind == "template" or (kind == "custom" and not command):
        raise ValueError("Bitte eine Aktion wählen (bei „Eigener Befehl“ mit Befehl).")
    return kind, jobs.KIND_LABELS[kind], f"action.{kind}", command


def kind_label(kind: str) -> str:
    try:
        return resolve_action(kind, "", None)[1]
    except ValueError as e:
        return str(e) if kind.startswith("tpl:") else jobs.KIND_LABELS.get(kind, kind)


def launch(user, kind: str, command: str, device_ids: list[int], target: str = "", skip_busy: bool = False,
           actor: str | None = None, params: dict | None = None) -> dict:
    """Start an action on devices (or a target key) with the user's permissions. Shared by the UI and schedules.
    Returns {"error"} or {"aid"} (single device) or {"batch", "count", "summary"}."""
    try:
        kind, label, perm, command = resolve_action(kind, command, params)
    except ValueError as e:
        return {"error": str(e)}
    acc = user["acc"]
    targets = all_targets()
    if target in targets:
        device_ids = [d["id"] for d in devices_view(acc) if targets[target][1](d)]
    existing = {r[0] for r in db.q("SELECT id FROM devices")}
    device_ids = [d for d in dict.fromkeys(device_ids) if d in existing]
    denied = sum(1 for d in device_ids if not acc.can(perm, d))
    device_ids = [d for d in device_ids if acc.can(perm, d)]
    if denied and not device_ids:
        return {"error": f"Keine Berechtigung für „{label}“ auf diesen Geräten."}
    skipped = 0
    if len(device_ids) > 1 or skip_busy:  # mass action: don't stack a second action onto busy devices
        busy = jobs.active_device_ids()
        skipped = sum(1 for d in device_ids if d in busy)
        device_ids = [d for d in device_ids if d not in busy]
    if not device_ids:
        return {"error": "Keine passenden Geräte" + (f" ({skipped} sind noch beschäftigt)." if skipped else ".")}
    actor = actor or user["username"]
    if len(device_ids) == 1 and not skip_busy:
        return {"aid": jobs.start(device_ids[0], kind, command, actor)}
    batch = secrets.token_hex(4)
    for did in device_ids:
        jobs.start(did, kind, command, actor, batch)
    return {"batch": batch, "count": len(device_ids),
            "summary": f"{label} auf {len(device_ids)} Gerät(en) gestartet"
                       + (f", {skipped} beschäftigte übersprungen" if skipped else "")
                       + (f", {denied} ohne Berechtigung übersprungen" if denied else "") + "."}


@app.post("/actions/batch/{batch}/cancel")
async def batch_cancel(request: Request, batch: str, user=Depends(current_user)):
    ids = [r[0] for r in db.q(f"SELECT id, device_id FROM actions WHERE batch_id=? AND status IN {jobs.ACTIVE_SQL}", batch)
           if user["acc"].can("action.cancel", r[1])]
    n = sum(jobs.cancel(aid, user["username"]) for aid in ids)
    flash(request, f"{n} Aktion(en) abgebrochen.")
    return back(f"/actions?batch={batch}")


@app.get("/actions")
async def actions_page(request: Request, user=Depends(current_user), device: int | None = None, status: str = "",
                       batch: str = ""):
    cond, args = user["acc"].sql_filter("device.view")
    sql = f"SELECT * FROM actions WHERE {cond}"
    if batch:
        sql += " AND batch_id=?"
        args.append(batch)
    if device:
        sql += " AND device_id=?"
        args.append(device)
    if status:
        sql += " AND status=?"
        args.append(status)
    actions = db.q(sql + " ORDER BY id DESC LIMIT 300", *args)
    devices = [d for d in db.q("SELECT id, name FROM devices ORDER BY name") if user["acc"].can("device.view", d["id"])]
    batch_state = {r["id"]: r["status"] for r in actions} if batch else None
    return render(request, "actions.html", user, actions=actions, devices=devices, f_device=device, f_status=status,
                  batch=batch, batch_state=batch_state)


@app.get("/actions/{aid}")
async def action_page(request: Request, aid: int, user=Depends(current_user)):
    a = db.q1("SELECT * FROM actions WHERE id=?", aid)
    if not a or not user["acc"].can("device.view", a["device_id"]):
        return back("/actions")
    return render(request, "action.html", user, a=a)


@app.post("/actions/{aid}/input")
async def action_input(aid: int, user=Depends(current_user), text: str = Form("")):
    a = db.q1("SELECT device_id FROM actions WHERE id=?", aid)
    if not a or not user["acc"].can("action.answer", a["device_id"]):
        return Response(status_code=403)
    return Response(status_code=204 if jobs.send_input(aid, text, user["username"]) else 409)


@app.post("/actions/{aid}/cancel")
async def action_cancel(request: Request, aid: int, user=Depends(current_user)):
    a = db.q1("SELECT device_id FROM actions WHERE id=?", aid)
    check(user, "action.cancel", a and a["device_id"])
    if not jobs.cancel(aid, user["username"]):
        flash(request, "Aktion läuft nicht mehr.", "error")
    return back(f"/actions/{aid}")


# ---------- schedules ----------

def run_schedule(s, user=None) -> tuple[str, str | None]:
    """Run a schedule with its owner's current permissions (or `user` for "run now")."""
    user = user or load_user(s["owner_id"])
    if not user:
        return "Übersprungen: Besitzer gelöscht oder gesperrt – Zeitplan neu speichern.", None
    params = json.loads(s["command"] or "{}") if s["kind"].startswith("tpl:") else None
    res = launch(user, s["kind"], s["command"], [], s["target"], skip_busy=True, actor=f"Zeitplan „{s['name']}“",
                 params=params)
    if "error" in res:
        return f"Übersprungen: {res['error']}", None
    return res["summary"], f"/actions?batch={res['batch']}"


@app.get("/schedules")
async def schedules_page(request: Request, user=Depends(require("schedules.manage"))):
    targets = all_targets()
    devices = devices_view(user["acc"])
    counts = {key: sum(1 for d in devices if pred(d)) for key, (_, pred) in targets.items()}
    targets = {k: v for k, v in targets.items() if not k.startswith("device:") or counts[k]}
    owners = {u["id"]: u["username"] for u in db.q("SELECT id, username FROM users")}
    schedules = [{**dict(s), "when": scheduler.describe(s["cron"]), "form": scheduler.form_values(s["cron"]),
                  "kind_label": kind_label(s["kind"]),
                  "params": json.loads(s["command"] or "{}") if s["kind"].startswith("tpl:") else {},
                  "owner": owners.get(s["owner_id"]), "target_label": targets.get(s["target"], ("(gelöschtes Ziel)",))[0]}
                 for s in db.q("SELECT * FROM schedules ORDER BY enabled DESC, next_run")]
    return render(request, "schedules.html", user, schedules=schedules, targets=targets, counts=counts,
                  tz=str(scheduler.TZ))


async def _schedule_form(request: Request):
    f = await request.form()
    return {"name": str(f.get("name", "")).strip(), "kind": str(f.get("kind", "")), "command": str(f.get("command", "")).strip(),
            "target": f"device:{f.get('target_device', '')}" if f.get("target") == "device" else str(f.get("target", "all")),
            "mode": str(f.get("mode", "daily")), "time": str(f.get("time", "")), "at": str(f.get("at", "")),
            "days": [int(d) for d in f.getlist("days") if str(d).isdigit()], "minute": int(f.get("minute") or 0),
            "cron": str(f.get("cron", "")), "params": form_params(f, str(f.get("kind", "")))}


def _save_schedule(user, sid, f):
    if not f["name"]:
        raise ValueError("Name fehlt.")
    _, label, perm, _ = resolve_action(f["kind"], f["command"], f["params"])
    if not user["acc"].has(perm):
        raise ValueError(f"Du darfst „{label}“ selbst nicht ausführen.")
    if f["target"] not in all_targets():
        raise ValueError("Unbekanntes Ziel.")
    if f["target"].startswith("device:") and not any(f"device:{d['id']}" == f["target"] for d in devices_view(user["acc"])):
        raise ValueError("Bitte ein Gerät wählen.")
    cron = scheduler.build(f["mode"], f["time"], f["days"], f["minute"], f["cron"], f["at"])
    command = f["command"] if f["kind"] in ("custom", "service", "account") else json.dumps(f["params"]) if f["params"] is not None else ""
    if sid is None:
        sid = db.x("INSERT INTO schedules(name, kind, command, target, cron, owner_id, created) VALUES (?,?,?,?,?,?,?)",
                   f["name"], f["kind"], command, f["target"], cron, user["id"], time.time())
    else:  # the editor becomes the owner: a schedule never runs with more rights than whoever saved it last
        db.x("UPDATE schedules SET name=?, kind=?, command=?, target=?, cron=?, owner_id=? WHERE id=?",
             f["name"], f["kind"], command, f["target"], cron, user["id"], sid)
    scheduler.reschedule(sid)


@app.post("/schedules")
async def schedule_create(request: Request, user=Depends(require("schedules.manage"))):
    try:
        _save_schedule(user, None, await _schedule_form(request))
        flash(request, "Zeitplan angelegt.")
    except ValueError as e:
        flash(request, str(e), "error")
    return back("/schedules")


@app.post("/schedules/{sid}")
async def schedule_update(request: Request, sid: int, user=Depends(require("schedules.manage"))):
    try:
        _save_schedule(user, sid, await _schedule_form(request))
        flash(request, "Zeitplan gespeichert.")
    except ValueError as e:
        flash(request, str(e), "error")
    return back("/schedules")


@app.post("/schedules/{sid}/toggle")
async def schedule_toggle(request: Request, sid: int, user=Depends(require("schedules.manage"))):
    db.x("UPDATE schedules SET enabled=1-enabled WHERE id=?", sid)
    scheduler.reschedule(sid)
    return back("/schedules")


@app.post("/schedules/{sid}/run")
async def schedule_run(request: Request, sid: int, user=Depends(require("schedules.manage"))):
    s = db.q1("SELECT * FROM schedules WHERE id=?", sid)
    if not s:
        return back("/schedules")
    result, link = run_schedule(s, user)  # "run now" uses the clicking user's rights
    db.x("UPDATE schedules SET last_run=?, last_result=?, last_link=? WHERE id=?", time.time(), result, link, sid)
    flash(request, result, "success" if link else "error")
    return back(link or "/schedules")


@app.post("/schedules/{sid}/delete")
async def schedule_delete(request: Request, sid: int, user=Depends(require("schedules.manage"))):
    db.x("DELETE FROM schedules WHERE id=?", sid)
    flash(request, "Zeitplan gelöscht.")
    return back("/schedules")


# ---------- users ----------

@contextmanager
def admin_guard():
    """Run user changes in a transaction and roll back if no enabled local Administrator would remain."""
    db.conn.execute("BEGIN")
    try:
        yield
        if not rbac.has_local_admin():
            raise ValueError("Mindestens ein aktiver lokaler Benutzer muss Administrator bleiben.")
        db.conn.execute("COMMIT")
    except BaseException:
        db.conn.execute("ROLLBACK")
        raise


def _set_user_roles(uid: int, role_ids: list[int]):
    valid = {r[0] for r in db.q("SELECT id FROM roles")}
    db.x("DELETE FROM user_roles WHERE user_id=?", uid)
    for rid in set(role_ids) & valid:
        db.x("INSERT INTO user_roles(user_id, role_id) VALUES (?,?)", uid, rid)


@app.get("/users")
async def users_page(request: Request, user=Depends(require("users.manage"))):
    roles = db.q("SELECT id, name, builtin FROM roles ORDER BY builtin DESC, name")
    direct: dict[int, set] = {}
    for r in db.q("SELECT user_id, role_id FROM user_roles"):
        direct.setdefault(r[0], set()).add(r[1])
    users = [{**dict(u), "roles": direct.get(u["id"], set()), "ldap_roles": set(json.loads(u["ldap_role_ids"] or "[]"))}
             for u in db.q("SELECT * FROM users ORDER BY source, username")]
    return render(request, "users.html", user, users=users, roles=roles, role_names={r["id"]: r["name"] for r in roles},
                  ldap_enabled=ldap_auth.load()["enabled"])


@app.post("/users")
async def user_create(request: Request, user=Depends(require("users.manage")), source: str = Form("local"),
                      username: str = Form(...), password: str = Form(""), role_ids: list[int] = Form([])):
    username = username.strip()
    if not username or (source == "local" and len(password) < 8):
        flash(request, "Benutzername angeben, Passwort mindestens 8 Zeichen.", "error")
    elif db.q1("SELECT 1 FROM users WHERE lower(username)=lower(?)", username):
        flash(request, "Benutzername existiert bereits.", "error")
    elif source == "ldap" and not role_ids:
        flash(request, "LDAP-Benutzer brauchen mindestens eine Rolle, sonst ist die Freigabe wirkungslos.", "error")
    else:
        uid = db.x("INSERT INTO users(username, pw_hash, created, source) VALUES (?,?,?,?)", username,
                   crypto.hash_pw(password) if source == "local" else "", time.time(),
                   "ldap" if source == "ldap" else "local")
        _set_user_roles(uid, role_ids)
        flash(request, f"Benutzer „{username}“ angelegt." if source == "local"
              else f"LDAP-Benutzer „{username}“ freigegeben – Anmeldung mit dem Verzeichnis-Passwort.")
    return back("/users")


@app.post("/users/{uid}")
async def user_update(request: Request, uid: int, user=Depends(require("users.manage")),
                      role_ids: list[int] = Form([]), disabled: bool = Form(False), password: str = Form(""),
                      reset_totp: bool = Form(False)):
    u = db.q1("SELECT * FROM users WHERE id=?", uid)
    if not u:
        return back("/users")
    if uid == user["id"] and disabled:
        flash(request, "Du kannst dich nicht selbst sperren.", "error")
        return back("/users")
    if password and (u["source"] != "local" or len(password) < 8):
        flash(request, "Passwort mindestens 8 Zeichen (nur für lokale Benutzer).", "error")
        return back("/users")
    try:
        with admin_guard():
            _set_user_roles(uid, role_ids)
            db.x("UPDATE users SET disabled=? WHERE id=?", int(disabled), uid)
            if password:
                db.x("UPDATE users SET pw_hash=? WHERE id=?", crypto.hash_pw(password), uid)
            if reset_totp:  # lost phone: the user signs in with the password alone and sets up 2FA again
                db.x("UPDATE users SET totp_enc='', totp_last=0 WHERE id=?", uid)
    except ValueError as e:
        flash(request, str(e), "error")
        return back("/users")
    flash(request, f"Benutzer „{u['username']}“ gespeichert.")
    return back("/users")


@app.post("/users/{uid}/delete")
async def user_delete(request: Request, uid: int, user=Depends(require("users.manage"))):
    if uid == user["id"]:
        flash(request, "Du kannst dich nicht selbst löschen.", "error")
        return back("/users")
    try:
        with admin_guard():
            db.x("DELETE FROM users WHERE id=?", uid)
    except ValueError as e:
        flash(request, str(e), "error")
        return back("/users")
    flash(request, "Benutzer gelöscht.")
    return back("/users")


# ---------- roles ----------

@app.get("/roles")
async def roles_page(request: Request, user=Depends(require("users.manage"))):
    groups = db.q("SELECT id, name FROM device_groups ORDER BY name")
    role_groups: dict[int, set] = {}
    for r in db.q("SELECT role_id, group_id FROM role_device_groups"):
        role_groups.setdefault(r[0], set()).add(r[1])
    ldap_map: dict[int, list] = {}
    for r in db.q("SELECT role_id, group_dn FROM ldap_group_roles ORDER BY group_dn"):
        ldap_map.setdefault(r[0], []).append(r[1])
    users = {}
    for r in db.q("SELECT role_id, COUNT(*) FROM user_roles GROUP BY role_id"):
        users[r[0]] = r[1]
    roles = [{**dict(r), "perms": list(rbac.PERMISSIONS) if r["builtin"] else json.loads(r["permissions"]),
              "groups": role_groups.get(r["id"], set()), "ldap": ldap_map.get(r["id"], []), "users": users.get(r["id"], 0)}
             for r in db.q("SELECT * FROM roles ORDER BY builtin DESC, name")]
    tpl_labels = {t["key"]: f"Vorlage „{t['name']}“" for t in command_templates()}
    return render(request, "roles.html", user, roles=roles, groups=groups, tpl_labels=tpl_labels,
                  group_names={g["id"]: g["name"] for g in groups})


def _save_role(rid, name, description, perms, scope, group_ids, ldap_groups):
    name = name.strip()
    if not name:
        raise ValueError("Name fehlt.")
    if db.q1("SELECT 1 FROM roles WHERE lower(name)=lower(?) AND id IS NOT ?", name, rid):
        raise ValueError("Eine Rolle mit diesem Namen existiert bereits.")
    perms = [p for p in rbac.PERMISSIONS if p in perms] + [t["key"] for t in command_templates() if t["key"] in perms]
    all_devices = int(scope != "groups")
    if rid is None:
        rid = db.x("INSERT INTO roles(name, description, permissions, all_devices) VALUES (?,?,?,?)",
                   name, description.strip(), json.dumps(perms), all_devices)
    else:
        db.x("UPDATE roles SET name=?, description=?, permissions=?, all_devices=? WHERE id=? AND builtin=0",
             name, description.strip(), json.dumps(perms), all_devices, rid)
    db.x("DELETE FROM role_device_groups WHERE role_id=?", rid)
    if not all_devices:
        valid = {r[0] for r in db.q("SELECT id FROM device_groups")}
        for gid in set(group_ids) & valid:
            db.x("INSERT INTO role_device_groups(role_id, group_id) VALUES (?,?)", rid, gid)
    db.x("DELETE FROM ldap_group_roles WHERE role_id=?", rid)
    for dn in {line.strip() for line in ldap_groups.splitlines() if line.strip()}:
        db.x("INSERT OR IGNORE INTO ldap_group_roles(group_dn, role_id) VALUES (?,?)", dn, rid)


@app.post("/roles")
async def role_create(request: Request, user=Depends(require("users.manage")), name: str = Form(...),
                      description: str = Form(""), perms: list[str] = Form([]), scope: str = Form("all"),
                      group_ids: list[int] = Form([]), ldap_groups: str = Form("")):
    try:
        _save_role(None, name, description, perms, scope, group_ids, ldap_groups)
        flash(request, f"Rolle „{name.strip()}“ angelegt.")
    except ValueError as e:
        flash(request, str(e), "error")
    return back("/roles")


@app.post("/roles/{rid}")
async def role_update(request: Request, rid: int, user=Depends(require("users.manage")), name: str = Form(...),
                      description: str = Form(""), perms: list[str] = Form([]), scope: str = Form("all"),
                      group_ids: list[int] = Form([]), ldap_groups: str = Form("")):
    r = db.q1("SELECT builtin FROM roles WHERE id=?", rid)
    if not r:
        return back("/roles")
    try:
        if r["builtin"]:  # Administrator: only the LDAP mapping is editable
            db.x("DELETE FROM ldap_group_roles WHERE role_id=?", rid)
            for dn in {line.strip() for line in ldap_groups.splitlines() if line.strip()}:
                db.x("INSERT OR IGNORE INTO ldap_group_roles(group_dn, role_id) VALUES (?,?)", dn, rid)
        else:
            _save_role(rid, name, description, perms, scope, group_ids, ldap_groups)
        flash(request, "Rolle gespeichert.")
    except ValueError as e:
        flash(request, str(e), "error")
    return back("/roles")


@app.post("/roles/{rid}/delete")
async def role_delete(request: Request, rid: int, user=Depends(require("users.manage"))):
    db.x("DELETE FROM roles WHERE id=? AND builtin=0", rid)
    flash(request, "Rolle gelöscht.")
    return back("/roles")


# ---------- command templates ----------

@app.get("/templates")
async def templates_page(request: Request, user=Depends(require("templates.manage"))):
    return render(request, "command_templates.html", user)


def _save_template(tid, name, description, command, user):
    name, command = " ".join(name.split()), command.strip().replace("\r\n", "\n")
    if not name or not command:
        raise ValueError("Name und Befehl angeben.")
    if tid is None:
        return db.x("INSERT INTO command_templates(name, description, command, updated_by, updated) VALUES (?,?,?,?,?)",
                    name, description.strip(), command, user["username"], time.time())
    db.x("UPDATE command_templates SET name=?, description=?, command=?, updated_by=?, updated=? WHERE id=?",
         name, description.strip(), command, user["username"], time.time(), tid)
    return tid


@app.post("/templates")
async def template_create(request: Request, user=Depends(require("templates.manage")), name: str = Form(""),
                          description: str = Form(""), command: str = Form("")):
    try:
        _save_template(None, name, description, command, user)
        flash(request, f"Vorlage „{name.strip()}“ angelegt. Unter Rollen freigeben, wer sie ausführen darf.")
    except ValueError as e:
        flash(request, str(e), "error")
    return back("/templates")


@app.post("/templates/{tid}")
async def template_update(request: Request, tid: int, user=Depends(require("templates.manage")), name: str = Form(""),
                          description: str = Form(""), command: str = Form("")):
    try:
        _save_template(tid, name, description, command, user)
        flash(request, "Vorlage gespeichert.")
    except ValueError as e:
        flash(request, str(e), "error")
    return back("/templates")


@app.post("/templates/{tid}/delete")
async def template_delete(request: Request, tid: int, user=Depends(require("templates.manage"))):
    db.x("DELETE FROM command_templates WHERE id=?", tid)
    flash(request, "Vorlage gelöscht.")
    return back("/templates")


# ---------- device groups ----------

@app.get("/groups")
async def groups_page(request: Request, user=Depends(require("groups.manage"))):
    devices = db.q("SELECT id, name, host FROM devices ORDER BY name")
    members: dict[int, set] = {}
    for r in db.q("SELECT group_id, device_id FROM device_group_members"):
        members.setdefault(r[0], set()).add(r[1])
    groups = [{**dict(g), "members": members.get(g["id"], set())}
              for g in db.q("SELECT * FROM device_groups ORDER BY name")]
    return render(request, "groups.html", user, groups=groups, devices=devices,
                  device_names={d["id"]: d["name"] for d in devices})


def _save_group(gid, name, description, device_ids):
    name = name.strip()
    if not name:
        raise ValueError("Name fehlt.")
    if db.q1("SELECT 1 FROM device_groups WHERE lower(name)=lower(?) AND id IS NOT ?", name, gid):
        raise ValueError("Eine Gruppe mit diesem Namen existiert bereits.")
    if gid is None:
        gid = db.x("INSERT INTO device_groups(name, description) VALUES (?,?)", name, description.strip())
    else:
        db.x("UPDATE device_groups SET name=?, description=? WHERE id=?", name, description.strip(), gid)
    db.x("DELETE FROM device_group_members WHERE group_id=?", gid)
    valid = {r[0] for r in db.q("SELECT id FROM devices")}
    for did in set(device_ids) & valid:
        db.x("INSERT INTO device_group_members(group_id, device_id) VALUES (?,?)", gid, did)


@app.post("/groups")
async def group_create(request: Request, user=Depends(require("groups.manage")), name: str = Form(...),
                       description: str = Form(""), device_ids: list[int] = Form([])):
    try:
        _save_group(None, name, description, device_ids)
        flash(request, f"Gruppe „{name.strip()}“ angelegt.")
    except ValueError as e:
        flash(request, str(e), "error")
    return back("/groups")


@app.post("/groups/{gid}")
async def group_update(request: Request, gid: int, user=Depends(require("groups.manage")), name: str = Form(...),
                       description: str = Form(""), device_ids: list[int] = Form([])):
    try:
        _save_group(gid, name, description, device_ids)
        flash(request, "Gruppe gespeichert.")
    except ValueError as e:
        flash(request, str(e), "error")
    return back("/groups")


@app.post("/groups/{gid}/delete")
async def group_delete(request: Request, gid: int, user=Depends(require("groups.manage"))):
    db.x("DELETE FROM device_groups WHERE id=?", gid)
    flash(request, "Gruppe gelöscht. Rollen mit dieser Gruppe verlieren den Zugriff auf deren Geräte.")
    return back("/groups")


# ---------- LDAP ----------

def _ldap_page(request, user, result=None):
    cfg = ldap_auth.load()
    mappings = db.q("SELECT m.group_dn, r.name FROM ldap_group_roles m JOIN roles r ON r.id=m.role_id ORDER BY r.name")
    return render(request, "ldap.html", user, cfg=cfg, has_bind_pw=bool(cfg["bind_pw_enc"]), mappings=mappings,
                  result=result)


@app.get("/ldap")
async def ldap_page(request: Request, user=Depends(require("ldap.manage"))):
    return _ldap_page(request, user)


@app.post("/ldap")
async def ldap_save(request: Request, user=Depends(require("ldap.manage")), enabled: bool = Form(False),
                    url: str = Form(""), start_tls: bool = Form(False), verify_cert: bool = Form(False),
                    bind_dn: str = Form(""), bind_password: str = Form(""), base_dn: str = Form(""),
                    user_filter: str = Form(""), login_attr: str = Form("sAMAccountName"), nested: bool = Form(False),
                    timeout: int = Form(10)):
    cfg = ldap_auth.load()
    cfg.update(enabled=enabled, url=url.strip(), start_tls=start_tls, verify_cert=verify_cert, bind_dn=bind_dn.strip(),
               base_dn=base_dn.strip(), user_filter=user_filter.strip() or ldap_auth.DEFAULTS["user_filter"],
               login_attr=login_attr.strip() or "sAMAccountName", nested=nested, timeout=max(1, min(timeout, 60)))
    if bind_password:
        cfg["bind_pw_enc"] = crypto.encrypt(bind_password)
    if not cfg["bind_dn"]:
        cfg["bind_pw_enc"] = ""
    urls = cfg["url"].split()
    if enabled and not (urls and all(u.startswith(("ldap://", "ldaps://")) for u in urls) and cfg["base_dn"]):
        flash(request, "Server-URL (ldap:// oder ldaps://) und Base-DN sind Pflicht.", "error")
        return back("/ldap")
    if "{username}" not in cfg["user_filter"]:
        flash(request, "Der Benutzerfilter muss {username} enthalten.", "error")
        return back("/ldap")
    ldap_auth.save(cfg)
    flash(request, "LDAP-Einstellungen gespeichert." + ("" if enabled else " LDAP-Login ist deaktiviert."))
    return back("/ldap")


@app.post("/ldap/test")
async def ldap_test(request: Request, user=Depends(require("ldap.manage")), test_user: str = Form(""),
                    test_password: str = Form("")):
    cfg = ldap_auth.load()
    result = {"ok": True, "lines": []}
    try:
        result["lines"].append(await asyncio.to_thread(ldap_auth.test_connection, cfg))
        if test_user.strip():
            info = await asyncio.to_thread(ldap_auth.authenticate, cfg, test_user.strip(), test_password)
            roles = ldap_auth.mapped_roles(info["groups"])
            names = [r["name"] for r in db.q("SELECT id, name FROM roles ORDER BY name") if r["id"] in roles]
            result.update(info=info, roles=names)
            result["lines"].append(f"Anmeldung als {info['username']} erfolgreich.")
            if not names:
                result["ok"] = False
                result["lines"].append("Keine der Gruppen ist einer Rolle zugeordnet – Login würde abgelehnt "
                                       "(außer der Benutzer ist direkt freigegeben).")
    except ldap_auth.LDAPError as e:
        result["ok"] = False
        result["lines"].append(str(e))
    return _ldap_page(request, user, result)


# ---------- system / self-update ----------

@app.get("/system")
async def system_page(request: Request, user=Depends(require("system.update")), updating: int = 0):
    return render(request, "system.html", user, latest=updater.latest, repo=updater.REPO,
                  docker=updater.docker_available(),
                  last_log=await updater.last_log(), updating=updating, busy=len(jobs.running),
                  cas=db.q("SELECT * FROM trusted_cas ORDER BY added"), now=time.time())


@app.post("/system/check")
async def system_check(request: Request, user=Depends(require("system.update"))):
    await updater.check()
    flash(request, updater.latest.get("error") or "Nach Updates gesucht.",
          "error" if updater.latest.get("error") else "success")
    return back("/system")


@app.post("/system/update")
async def system_update(request: Request, user=Depends(require("system.update"))):
    if jobs.running:
        flash(request, f"{len(jobs.running)} Aktion(en) laufen noch – Update erst danach möglich.", "error")
        return back("/system")
    try:
        await updater.apply()
    except (updater.UpdateError, OSError) as e:
        flash(request, f"Update fehlgeschlagen: {e}", "error")
        return back("/system")
    print(f"*** Update angestoßen von {user['username']} (aktuell {updater.VERSION}) ***", flush=True)
    return back("/system?updating=1")


@app.get("/backup")
async def backup_page(request: Request, user=Depends(require("system.backup"))):
    counts = {t: db.q1(f"SELECT COUNT(*) FROM {t}")[0] for t in ("devices", "users", "actions", "schedules")}
    size = db.q1("PRAGMA page_count")[0] * db.q1("PRAGMA page_size")[0]
    return render(request, "backup.html", user, counts=counts, size=size)


@app.get("/backup/download")
async def backup_download(user=Depends(require("system.backup"))):
    name = datetime.now(scheduler.TZ).strftime("rootpulse-%Y%m%d-%H%M.db")
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        dst = sqlite3.connect(path)
        db.conn.backup(dst)  # consistent snapshot, includes WAL content
        dst.close()
        data = Path(path).read_bytes()
    finally:
        os.unlink(path)
    return Response(data, media_type="application/vnd.sqlite3",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


def restore_db(data: bytes):
    """Validate an uploaded backup and copy it over the live database. Raises ValueError with a user message."""
    fd, path = tempfile.mkstemp(suffix=".db")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    src = sqlite3.connect(path)
    try:
        try:
            tables = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            ok = src.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        except sqlite3.DatabaseError:
            tables, ok = set(), False
        if not ok or not {"users", "devices", "actions"} <= tables:
            raise ValueError("Die Datei ist keine gültige RootPulse-Sicherung.")
        secret = next((v for row in src.execute("SELECT password_enc, root_password_enc FROM devices") for v in row if v), None)
        if secret:
            try:
                crypto.decrypt(secret)
            except InvalidToken:
                raise ValueError("Die Sicherung stammt von einer Instanz mit anderem ROOTPULSE_SECRET – "
                                 "die Geräte-Passwörter wären nicht lesbar. Gleiches Secret setzen und erneut versuchen.")
        try:
            src.backup(db.conn)
        except sqlite3.Error as e:
            raise ValueError(f"Wiederherstellung fehlgeschlagen: {e}")
    finally:
        src.close()
        for p in (path, path + "-wal", path + "-shm"):
            if os.path.exists(p):
                os.unlink(p)
    prepare_db()
    db.x("INSERT OR REPLACE INTO settings(key, value) VALUES ('session_epoch', ?)", secrets.token_hex(8))


@app.post("/backup/restore")
async def backup_restore(request: Request, user=Depends(require("system.backup")), file: UploadFile = File(...)):
    data = await file.read()
    if jobs.running:
        flash(request, f"{len(jobs.running)} Aktion(en) laufen noch – Wiederherstellung erst danach möglich.", "error")
        return back("/backup")
    try:
        restore_db(data)
    except ValueError as e:
        flash(request, str(e), "error")
        return back("/backup")
    print(f"*** Sicherung „{file.filename}“ wiederhergestellt von {user['username']} ***", flush=True)
    request.session.clear()
    flash(request, "Sicherung wiederhergestellt. Bitte mit einem Konto aus der Sicherung anmelden.")
    return back("/login")


@app.post("/system/cas")
async def ca_add(request: Request, user=Depends(require("system.update")), pem: str = Form(""),
                 file: UploadFile | None = File(None)):
    data = (await file.read(1_000_000)) if file and file.filename else pem.strip().encode()
    if not data:
        flash(request, "Bitte eine Zertifikatsdatei wählen oder PEM einfügen.", "error")
        return back("/system")
    try:
        added = trust.add(data, user["username"])
    except ValueError as e:
        flash(request, str(e), "error")
        return back("/system")
    print(f"*** {user['username']} vertraut jetzt: {added} ***", flush=True)
    await updater.check()  # immediate feedback whether GitHub is reachable now
    status = updater.latest.get("error") or "GitHub ist jetzt erreichbar."
    flash(request, (f"{len(added)} Zertifikat(e) hinzugefügt. " if added else "Zertifikat war bereits vertraut. ") + status,
          "error" if updater.latest.get("error") else "success")
    return back("/system")


@app.post("/system/cas/{cid}/delete")
async def ca_delete(request: Request, cid: int, user=Depends(require("system.update"))):
    row = db.q1("SELECT subject FROM trusted_cas WHERE id=?", cid)
    if row:
        trust.remove(cid)
        print(f"*** {user['username']} vertraut nicht mehr: {row[0]} ***", flush=True)
        flash(request, "Zertifikat entfernt – RootPulse vertraut dieser CA nicht mehr.")
    return back("/system")


@app.get("/api/version")
async def api_version(user=Depends(current_user)):
    return {"version": updater.VERSION}


# ---------- live events ----------

@app.websocket("/ws")
async def ws(websocket: WebSocket, action: int = 0):
    origin = websocket.headers.get("origin")
    user = session_user(websocket.session)
    a = action and db.q1("SELECT device_id FROM actions WHERE id=?", action)
    if (origin and urlparse(origin).netloc != websocket.headers.get("host")) or not user \
            or (action and not (a and user["acc"].can("device.view", a["device_id"]))):
        await websocket.close(code=4401)
        return
    await websocket.accept()
    client = jobs.Client(action, user["acc"].devices("device.view"))
    jobs.clients.add(client)  # register before reading the backlog so nothing is missed
    try:
        last = 0
        if action:
            items = [jobs.log_event(r) for r in db.q("SELECT * FROM action_log WHERE action_id=? ORDER BY id", action)]
            last = items[-1]["id"] if items else 0
            a = db.q1("SELECT status FROM actions WHERE id=?", action)
            await websocket.send_json({"t": "backlog", "items": items, "status": a and a["status"]})
        while True:
            ev = await client.queue.get()
            if ev["t"] == "log" and ev["id"] <= last:
                continue
            await websocket.send_json(ev)
    except Exception:
        pass  # client went away
    finally:
        jobs.clients.discard(client)
