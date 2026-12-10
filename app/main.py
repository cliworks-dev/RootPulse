import asyncio
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Form, Request, WebSocket
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import crypto, db, jobs, updater

BASE = Path(__file__).parent
templates = Jinja2Templates(directory=BASE / "templates")
templates.env.globals.update(STATUS=jobs.STATUS, KINDS=jobs.KIND_LABELS, PARALLEL=jobs.PARALLEL)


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
    db.init()
    db.x(f"UPDATE actions SET status='interrupted', finished=? WHERE status IN {jobs.ACTIVE_SQL}",
         time.time())
    if not db.q1("SELECT 1 FROM users"):
        user = os.environ.get("ROOTPULSE_ADMIN_USER") or "admin"
        pw = os.environ.get("ROOTPULSE_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        db.x("INSERT INTO users(username, pw_hash, created) VALUES (?,?,?)", user, crypto.hash_pw(pw), time.time())
        if not os.environ.get("ROOTPULSE_ADMIN_PASSWORD"):
            print(f"*** Initialer Admin-Zugang: {user} / {pw} ***", flush=True)
    check_task = asyncio.create_task(updater.check_loop())
    yield
    check_task.cancel()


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


async def current_user(request: Request):
    uid = request.session.get("uid")
    user = uid and db.q1("SELECT id, username FROM users WHERE id=?", uid)
    if not user:
        request.session.clear()
        raise LoginRequired()
    return user


def flash(request: Request, msg: str, kind: str = "success"):
    request.session.setdefault("flash", []).append([kind, msg])


def back(path: str):
    return RedirectResponse(path, 303)


def render(request: Request, name: str, user=None, **ctx):
    return templates.TemplateResponse(request, name, {
        "user": user, "flashes": request.session.pop("flash", []),
        "waiting": jobs.waiting_count() if user else 0, "path": request.url.path,
        "version": updater.VERSION, "update_available": updater.update_available(), **ctx})


def device_view(row, active: dict, last_status: dict) -> dict:
    d = {k: row[k] for k in ("id", "name", "host", "port", "username", "root_username", "use_sudo", "host_key", "last_seen")}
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


def devices_view(where: str = "", *args) -> list[dict]:
    active = {}
    prio = {"waiting_input": 3, "running": 2, "queued": 1}
    for r in db.q(f"SELECT device_id, status FROM actions WHERE status IN {jobs.ACTIVE_SQL}"):
        if prio[r["status"]] > prio.get(active.get(r["device_id"]), 0):
            active[r["device_id"]] = r["status"]
    last = {r["device_id"]: r["status"] for r in db.q(
        "SELECT device_id, status FROM actions WHERE id IN "
        f"(SELECT MAX(id) FROM actions WHERE status NOT IN {jobs.ACTIVE_SQL} GROUP BY device_id)")}
    return [device_view(r, active, last) for r in db.q(f"SELECT * FROM devices {where} ORDER BY name", *args)]


# ---------- auth ----------

@app.get("/login")
async def login_page(request: Request):
    if request.session.get("uid"):
        return back("/")
    return render(request, "login.html")


@app.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    u = db.q1("SELECT * FROM users WHERE username=?", username.strip())
    if not u or not crypto.verify_pw(password, u["pw_hash"]):
        flash(request, "Benutzername oder Passwort falsch.", "error")
        return back("/login")
    request.session.clear()
    request.session["uid"] = u["id"]
    return back("/")


@app.post("/logout")
async def logout(request: Request):
    request.session.clear()
    return back("/login")


# ---------- dashboard ----------

@app.get("/")
async def dashboard(request: Request, user=Depends(current_user)):
    devices = devices_view()
    stats = {
        "devices": len(devices),
        "reachable": sum(1 for d in devices if d["state"][1] == "success"),
        "updates": sum(d["facts"].get("updates") or 0 for d in devices),
        "security": sum(d["facts"].get("security_updates") or 0 for d in devices),
        "reboot": sum(1 for d in devices if d["facts"].get("reboot_required")),
    }
    attention = [d for d in devices if d["state"][1] in ("waiting", "failed")
                 or d["facts"].get("updates") or d["facts"].get("reboot_required")]
    recent = db.q("SELECT * FROM actions ORDER BY id DESC LIMIT 8")
    return render(request, "dashboard.html", user, stats=stats, attention=attention, recent=recent,
                  targets=TARGETS, counts=target_counts(devices))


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
async def devices_page(request: Request, user=Depends(current_user)):
    devices = devices_view()
    return render(request, "devices.html", user, devices=devices, targets=TARGETS, counts=target_counts(devices))


@app.post("/devices")
async def device_create(request: Request, user=Depends(current_user),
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


@app.get("/devices/{did}")
async def device_page(request: Request, did: int, user=Depends(current_user)):
    devs = devices_view("WHERE id=?", did)
    if not devs:
        return back("/devices")
    actions = db.q("SELECT * FROM actions WHERE device_id=? ORDER BY id DESC LIMIT 50", did)
    packages = db.q("SELECT name, version, arch, size_kb, summary FROM device_packages WHERE device_id=? ORDER BY name", did)
    upgradable = {u["name"]: u["to"] for u in devs[0]["facts"].get("upgradable") or []}
    return render(request, "device.html", user, d=devs[0], actions=actions, packages=packages, upgradable=upgradable)


@app.post("/devices/{did}")
async def device_update(request: Request, did: int, user=Depends(current_user),
                        name: str = Form(...), host: str = Form(...), port: int = Form(22),
                        username: str = Form(""), password: str = Form(""), use_sudo: bool = Form(False),
                        root_username: str = Form("root"), root_password: str = Form("")):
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
    db.x("DELETE FROM devices WHERE id=?", did)
    flash(request, "Gerät gelöscht. Das Aktionslog bleibt erhalten.")
    return back("/devices")


@app.post("/devices/{did}/reset-hostkey")
async def device_reset_hostkey(request: Request, did: int, user=Depends(current_user)):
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


def target_counts(devices: list[dict]) -> dict:
    return {key: sum(1 for d in devices if pred(d)) for key, (_, pred) in TARGETS.items()}


@app.post("/actions")
async def action_start(request: Request, user=Depends(current_user), device_ids: list[int] = Form([]),
                       target: str = Form(""), kind: str = Form(...), command: str = Form("")):
    ref = urlparse(request.headers.get("referer", "")).path or "/devices"
    if target in TARGETS:
        device_ids = [d["id"] for d in devices_view() if TARGETS[target][1](d)]
    if kind not in jobs.COMMANDS or (kind == "custom" and not command.strip()):
        flash(request, "Bitte eine Aktion wählen (bei „Eigener Befehl“ mit Befehl).", "error")
        return back(ref)
    existing = {r[0] for r in db.q("SELECT id FROM devices")}
    device_ids = [d for d in dict.fromkeys(device_ids) if d in existing]
    skipped = 0
    if len(device_ids) > 1:  # mass action: don't stack a second action onto busy devices
        busy = jobs.active_device_ids()
        skipped = sum(1 for d in device_ids if d in busy)
        device_ids = [d for d in device_ids if d not in busy]
    if not device_ids:
        flash(request, "Keine passenden Geräte" + (f" ({skipped} sind noch beschäftigt)." if skipped else "."), "error")
        return back(ref)
    if len(device_ids) == 1:
        return back(f"/actions/{jobs.start(device_ids[0], kind, command.strip(), user['username'])}")
    batch = secrets.token_hex(4)
    for did in device_ids:
        jobs.start(did, kind, command.strip(), user["username"], batch)
    flash(request, f"{jobs.KIND_LABELS[kind]} auf {len(device_ids)} Geräten gestartet"
          + (f", {skipped} beschäftigte Geräte übersprungen." if skipped else "."))
    return back(f"/actions?batch={batch}")


@app.post("/actions/batch/{batch}/cancel")
async def batch_cancel(request: Request, batch: str, user=Depends(current_user)):
    ids = [r[0] for r in db.q(f"SELECT id FROM actions WHERE batch_id=? AND status IN {jobs.ACTIVE_SQL}", batch)]
    n = sum(jobs.cancel(aid, user["username"]) for aid in ids)
    flash(request, f"{n} Aktion(en) abgebrochen.")
    return back(f"/actions?batch={batch}")


@app.get("/actions")
async def actions_page(request: Request, user=Depends(current_user), device: int | None = None, status: str = "",
                       batch: str = ""):
    sql, args = "SELECT * FROM actions WHERE 1=1", []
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
    devices = db.q("SELECT id, name FROM devices ORDER BY name")
    batch_state = {r["id"]: r["status"] for r in actions} if batch else None
    return render(request, "actions.html", user, actions=actions, devices=devices, f_device=device, f_status=status,
                  batch=batch, batch_state=batch_state)


@app.get("/actions/{aid}")
async def action_page(request: Request, aid: int, user=Depends(current_user)):
    a = db.q1("SELECT * FROM actions WHERE id=?", aid)
    if not a:
        return back("/actions")
    return render(request, "action.html", user, a=a)


@app.post("/actions/{aid}/input")
async def action_input(aid: int, user=Depends(current_user), text: str = Form("")):
    return Response(status_code=204 if jobs.send_input(aid, text, user["username"]) else 409)


@app.post("/actions/{aid}/cancel")
async def action_cancel(request: Request, aid: int, user=Depends(current_user)):
    if not jobs.cancel(aid, user["username"]):
        flash(request, "Aktion läuft nicht mehr.", "error")
    return back(f"/actions/{aid}")


# ---------- users ----------

@app.get("/users")
async def users_page(request: Request, user=Depends(current_user)):
    return render(request, "users.html", user, users=db.q("SELECT id, username, created FROM users ORDER BY username"))


@app.post("/users")
async def user_create(request: Request, user=Depends(current_user),
                      username: str = Form(...), password: str = Form(...)):
    username = username.strip()
    if not username or len(password) < 8:
        flash(request, "Benutzername angeben, Passwort mindestens 8 Zeichen.", "error")
    elif db.q1("SELECT 1 FROM users WHERE username=?", username):
        flash(request, "Benutzername existiert bereits.", "error")
    else:
        db.x("INSERT INTO users(username, pw_hash, created) VALUES (?,?,?)", username, crypto.hash_pw(password), time.time())
        flash(request, f"Benutzer „{username}“ angelegt.")
    return back("/users")


@app.post("/users/{uid}/password")
async def user_password(request: Request, uid: int, user=Depends(current_user), password: str = Form(...)):
    if len(password) < 8:
        flash(request, "Passwort mindestens 8 Zeichen.", "error")
    else:
        db.x("UPDATE users SET pw_hash=? WHERE id=?", crypto.hash_pw(password), uid)
        flash(request, "Passwort geändert.")
    return back("/users")


@app.post("/users/{uid}/delete")
async def user_delete(request: Request, uid: int, user=Depends(current_user)):
    if uid == user["id"]:
        flash(request, "Du kannst dich nicht selbst löschen.", "error")
    else:
        db.x("DELETE FROM users WHERE id=?", uid)
        flash(request, "Benutzer gelöscht.")
    return back("/users")


# ---------- system / self-update ----------

@app.get("/system")
async def system_page(request: Request, user=Depends(current_user), updating: int = 0):
    return render(request, "system.html", user, latest=updater.latest, repo=updater.REPO,
                  docker=updater.docker_available(), has_token=bool(updater.TOKEN),
                  last_log=await updater.last_log(), updating=updating, busy=len(jobs.running))


@app.post("/system/check")
async def system_check(request: Request, user=Depends(current_user)):
    await updater.check()
    flash(request, updater.latest.get("error") or "Nach Updates gesucht.",
          "error" if updater.latest.get("error") else "success")
    return back("/system")


@app.post("/system/update")
async def system_update(request: Request, user=Depends(current_user)):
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


@app.get("/api/version")
async def api_version(user=Depends(current_user)):
    return {"version": updater.VERSION}


# ---------- live events ----------

@app.websocket("/ws")
async def ws(websocket: WebSocket, action: int = 0):
    origin = websocket.headers.get("origin")
    uid = websocket.session.get("uid")
    if (origin and urlparse(origin).netloc != websocket.headers.get("host")) \
            or not uid or not db.q1("SELECT 1 FROM users WHERE id=?", uid):
        await websocket.close(code=4401)
        return
    await websocket.accept()
    client = jobs.Client(action)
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
