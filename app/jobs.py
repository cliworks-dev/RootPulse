"""Action execution, live event fan-out and the server action log."""
import asyncio
import json
import os
import time

import asyncssh

from . import crypto, db, inventory, ssh

COMMANDS = {
    "inventory": ("Inventar aktualisieren", inventory.SCRIPT),
    "update": ("Paketlisten aktualisieren",
               "if command -v apt-get >/dev/null 2>&1; then apt-get update; else dnf makecache --refresh; fi"),
    # -y only confirms the main question; dpkg conffile prompts still reach the UI on purpose
    # (dnf keeps changed configs and writes .rpmnew instead of asking).
    "upgrade": ("System-Upgrade", "if command -v apt-get >/dev/null 2>&1; then apt-get update && apt-get -y dist-upgrade; "
                                  "else dnf -y upgrade --refresh; fi"),
    "reboot": ("Neustart", "nohup sh -c 'sleep 2; systemctl reboot' >/dev/null 2>&1 &"),
    "service": ("Dienst", None),
    "account": ("Benutzerverwaltung", None),
    "custom": ("Eigener Befehl", None),
    "template": ("Vorlage", None),
}
KIND_LABELS = {k: v[0] for k, v in COMMANDS.items()}

STATUS = {
    "queued": ["In Warteschlange", "muted"],
    "running": ["Läuft", "running"],
    "waiting_input": ["Wartet auf Eingabe", "waiting"],
    "success": ["Erfolgreich", "success"],
    "failed": ["Fehlgeschlagen", "failed"],
    "interrupted": ["Unterbrochen", "muted"],
}
ACTIVE = ("queued", "running", "waiting_input")
ACTIVE_SQL = "('queued','running','waiting_input')"
# Max. parallel SSH sessions; further actions wait as "queued".
PARALLEL = int(os.environ.get("ROOTPULSE_PARALLEL", "10"))
_slots = asyncio.Semaphore(PARALLEL)

running: dict[int, tuple[asyncio.Task, asyncio.Queue]] = {}
clients: set["Client"] = set()


class Client:
    def __init__(self, action_id: int, visible: set | None):
        self.action_id = action_id
        self.visible = visible  # device ids this user may see, None = all
        self.queue: asyncio.Queue = asyncio.Queue()

    def sees(self, device_id) -> bool:
        return self.visible is None or device_id in self.visible


def broadcast(ev: dict, waiting_devices: list | None = None):
    for c in clients:
        if ev["t"] == "log":
            if ev["action_id"] == c.action_id:
                c.queue.put_nowait(ev)
        elif c.sees(ev["device_id"]):  # status events: only for devices the user may see
            c.queue.put_nowait({**ev, "waiting": sum(1 for d in waiting_devices or [] if c.sees(d))})


def log_event(row) -> dict:
    return {"t": "log", "id": row["id"], "action_id": row["action_id"], "ts": row["ts"],
            "stream": row["stream"], "data": row["data"], "user": row["username"]}


def log(action_id: int, stream: str, data: str, user: str | None = None):
    ts = time.time()
    lid = db.x("INSERT INTO action_log(action_id, ts, stream, data, username) VALUES (?,?,?,?,?)",
               action_id, ts, stream, data, user)
    broadcast({"t": "log", "id": lid, "action_id": action_id, "ts": ts,
               "stream": stream, "data": data, "user": user})


def waiting_count(visible: set | None = None) -> int:
    return sum(1 for r in db.q("SELECT device_id FROM actions WHERE status='waiting_input'")
               if visible is None or r[0] in visible)


def set_status(action_id: int, status: str, exit_code: int | None = None):
    finished = None if status in ACTIVE else time.time()
    db.x("UPDATE actions SET status=?, exit_code=COALESCE(?, exit_code), finished=? WHERE id=?",
         status, exit_code, finished, action_id)
    a = db.q1("SELECT device_id, device_name, kind, batch_id FROM actions WHERE id=?", action_id)
    broadcast({"t": "status", "action_id": action_id, "status": status, "device_id": a["device_id"],
               "batch": a["batch_id"],
               "device_name": a["device_name"], "kind": KIND_LABELS.get(a["kind"], a["kind"])},
              [r[0] for r in db.q("SELECT device_id FROM actions WHERE status='waiting_input'")])


# Follow-up inventory after an upgrade or reboot. Waits on the SSH port (TCP only, no login attempts), so the
# inventory does not fail while services restart or the host boots and leave the device marked as failed.
POLL, SETTLE = 5, 10        # seconds between port checks; grace after the port opens (sshd may not take logins yet)
DOWN_WAIT, UP_WAIT = 180, 900  # reboot: how long to wait for the host to go down, then to come back
_followups: set = set()     # references, so pending tasks are not garbage-collected


async def _port_open(host: str, port: int) -> bool:
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), POLL)
        w.close()
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def _wait_port(host: str, port: int, up: bool, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if await _port_open(host, port) == up:
            return True
        await asyncio.sleep(POLL)
    return False


async def _follow_up(dev: dict, reboot: bool):
    if reboot:
        await _wait_port(dev["host"], dev["port"], up=False, timeout=DOWN_WAIT)
    await asyncio.sleep(SETTLE)
    # even if the host stays unreachable, the inventory then runs and shows that truthfully
    await _wait_port(dev["host"], dev["port"], up=True, timeout=UP_WAIT)
    await asyncio.sleep(SETTLE)
    if db.q1("SELECT 1 FROM devices WHERE id=?", dev["id"]) and dev["id"] not in active_device_ids():
        start(dev["id"], "inventory", None, "system")


def follow_up(aid: int, dev: dict, reboot: bool):
    log(aid, "sys", "Inventar folgt, sobald das Gerät wieder per SSH erreichbar ist.")
    task = asyncio.create_task(_follow_up(dev, reboot))
    _followups.add(task)
    task.add_done_callback(_followups.discard)


def start(device_id: int, kind: str, command: str | None, username: str, batch: str | None = None) -> int:
    dev = db.q1("SELECT * FROM devices WHERE id=?", device_id)
    if not dev:
        raise ValueError("Gerät nicht gefunden")
    command = COMMANDS[kind][1] or command
    aid = db.x("INSERT INTO actions(device_id, device_name, username, kind, command, status, batch_id, started) "
               "VALUES (?,?,?,?,?, 'queued', ?, ?)", device_id, dev["name"], username, kind, command, batch, time.time())
    queue: asyncio.Queue = asyncio.Queue()
    running[aid] = (asyncio.create_task(_run(aid, dict(dev), kind, command, queue)), queue)
    set_status(aid, "queued")
    return aid


def active_device_ids() -> set[int]:
    return {r[0] for r in db.q(f"SELECT DISTINCT device_id FROM actions WHERE status IN {ACTIVE_SQL}")}


def send_input(action_id: int, text: str, username: str) -> bool:
    if action_id not in running:
        return False
    log(action_id, "in", text, username)
    running[action_id][1].put_nowait(text)
    return True


def cancel(action_id: int, username: str) -> bool:
    if action_id not in running:
        return False
    log(action_id, "sys", f"Abbruch angefordert von {username}.")
    running[action_id][0].cancel()
    return True


def patch_facts(device_id: int, changes: dict):
    """Overwrite some keys of the stored facts after a targeted action, without a full inventory."""
    row = db.q1("SELECT facts_json FROM devices WHERE id=?", device_id)
    if row:
        db.x("UPDATE devices SET facts_json=? WHERE id=?", json.dumps({**json.loads(row[0] or "{}"), **changes}), device_id)


def update_service(device_id: int, svc: dict):
    row = db.q1("SELECT facts_json FROM devices WHERE id=?", device_id)
    if not row:
        return
    services = [s for s in json.loads(row[0] or "{}").get("services") or [] if s["name"] != svc["name"]] + [svc]
    patch_facts(device_id, {"services": sorted(services, key=lambda s: s["name"]),
                            "services_failed": sum(s["active"] == "failed" for s in services)})


async def _run(aid: int, dev: dict, kind: str, command: str, queue: asyncio.Queue):
    output: list[str] = []

    def emit(stream, text):
        if stream == "out":
            output.append(text)
        log(aid, stream, text)

    try:
        creds = {
            "host": dev["host"], "port": dev["port"], "host_key": dev["host_key"],
            "username": dev["username"],
            "password": crypto.decrypt(dev["password_enc"]) if dev["password_enc"] else "",
            "root_username": dev["root_username"], "use_sudo": bool(dev["use_sudo"]),
            "root_password": crypto.decrypt(dev["root_password_enc"]) if dev["root_password_enc"] else "",
        }
        async with _slots:
            set_status(aid, "running")
            code, new_key = await ssh.run_as_root(
                creds, command, emit,
                lambda w: set_status(aid, "waiting_input" if w else "running"), queue)
        if new_key:
            db.x("UPDATE devices SET host_key=? WHERE id=?", new_key, dev["id"])
            log(aid, "sys", f"Host-Key beim ersten Kontakt gespeichert: {new_key[:60]}…")
        db.x("UPDATE devices SET last_seen=? WHERE id=?", time.time(), dev["id"])
        if kind == "inventory" and code == 0:
            facts = inventory.parse("".join(output))
            installed = facts.pop("installed")
            if installed:  # keep the old list if dpkg-query produced nothing
                db.conn.execute("BEGIN")  # one transaction: autocommit per row would be thousands of fsyncs
                old = {(r[0], r[1]): r[2] for r in db.conn.execute(
                    "SELECT name, arch, version FROM device_packages WHERE device_id=?", (dev["id"],))}
                if old:  # the first inventory is the baseline, not a change
                    now = time.time()
                    db.conn.executemany(
                        "INSERT INTO package_changes(device_id, action_id, ts, name, arch, old_version, new_version) "
                        "VALUES (?,?,?,?,?,?,?)",
                        [(dev["id"], aid, now, *c) for c in inventory.package_changes(old, installed)])
                db.conn.execute("DELETE FROM device_packages WHERE device_id=?", (dev["id"],))
                db.conn.executemany(
                    "INSERT OR REPLACE INTO device_packages(device_id, name, version, arch, size_kb, summary, source, "
                    "source_version) VALUES (?,?,?,?,?,?,?,?)",
                    [(dev["id"], p["name"], p["version"], p["arch"], p["size_kb"], p["summary"], p["source"],
                      p["source_version"]) for p in installed])
                db.conn.execute("COMMIT")
            db.x("UPDATE devices SET facts_json=? WHERE id=?", json.dumps(facts), dev["id"])
            log(aid, "sys", "Gerätedaten aktualisiert.")
        log(aid, "sys", f"Beendet mit Exit-Code {code}.")
        set_status(aid, "success" if code == 0 else "failed", code)
        if kind == "service" and (svc := inventory.service_state("".join(output))):
            update_service(dev["id"], svc)
        if kind == "account" and (accounts := inventory.account_state("".join(output))) is not None:
            patch_facts(dev["id"], {"accounts": accounts})
        if kind == "upgrade" and code == 0 or kind == "reboot":
            follow_up(aid, dev, reboot=kind == "reboot")
    except asyncio.CancelledError:
        log(aid, "sys", "Aktion abgebrochen.")
        set_status(aid, "failed")
    except (ssh.SSHError, asyncssh.Error, OSError, asyncio.TimeoutError, ValueError) as e:
        log(aid, "sys", f"Fehler: {e}")
        set_status(aid, "failed")
        if kind == "reboot":  # usually the host went down before the command could report back
            follow_up(aid, dev, reboot=True)
    except Exception as e:  # never leave an action stuck in "running"
        log(aid, "sys", f"Interner Fehler: {type(e).__name__}: {e}")
        set_status(aid, "failed")
    finally:
        running.pop(aid, None)
