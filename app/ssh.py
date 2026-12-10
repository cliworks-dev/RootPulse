"""Run a command as root on a remote host: SSH login as normal user, then `su -` inside a PTY.

Output is streamed via `emit(stream, text)`. When the remote side goes quiet with an
unterminated line (a prompt like "Weiter? [Y/n] "), `set_waiting(True)` is called and
answers from the `inputs` queue are written to the PTY.
"""
import asyncio
import re
import shlex

import asyncssh

IDLE_SECONDS = 2.0
CONNECT_TIMEOUT = 20
SU_TIMEOUT = 20

MARKER = "__RP_END_"
_END_RE = re.compile(r"__RP_END_(\d+)__(\r?\n)?")
_READY_RE = re.compile(r"__RP_READY_\d+__\r?\n?")
_PW_PROMPT_RE = re.compile(r"(?i)(password|passwort|kennwort)[^\n]*:\s*$")


class SSHError(Exception):
    pass


def split_marker(buf: str) -> tuple[str, str, int | None]:
    """Split stream buffer into (text safe to emit, held-back rest, exit code if end marker seen)."""
    m = _END_RE.search(buf)
    if m:
        return buf[: m.start()], "", int(m.group(1))
    idx = buf.rfind(MARKER)
    if idx != -1:
        return buf[:idx], buf[idx:], None
    for k in range(len(MARKER) - 1, 0, -1):
        if buf.endswith(MARKER[:k]):
            return buf[:-k], buf[-k:], None
    return buf, "", None


def is_waiting(tail: str) -> bool:
    """True if the last output line is unterminated, i.e. the remote side is likely prompting."""
    last = tail.rsplit("\n", 1)[-1].split("\r")[-1]
    # ponytail: heuristic; a silent progress line (no trailing \n) also counts as "waiting"
    # until more output arrives. Add per-tool patterns if this gets noisy.
    return bool(last.strip())


def mask(text: str, secrets: list[str]) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "***")
    return text


async def _read_until(proc, pattern: re.Pattern, timeout: float) -> str:
    async def read():
        buf = ""
        while not pattern.search(buf):
            data = await proc.stdout.read(4096)
            if not data:
                raise SSHError(f"Sitzung beendet: {buf.strip()[-300:] or 'keine Ausgabe'}")
            buf += data
        return buf
    return await asyncio.wait_for(read(), timeout)


async def run_as_root(dev: dict, command: str, emit, set_waiting, inputs: asyncio.Queue,
                      timeout: float = 7200) -> tuple[int, str | None]:
    """Returns (exit_code, host_key_to_store_or_None).

    Without dev["username"] the device allows direct root SSH: log in as root_username, no su step.
    """
    secrets = [dev["password"], dev["root_password"]]
    direct = not dev["username"]
    login_user, login_pw = ((dev["root_username"], dev["root_password"]) if direct
                            else (dev["username"], dev["password"]))
    known_hosts = None
    if dev.get("host_key"):
        known_hosts = ([asyncssh.import_public_key(dev["host_key"])], [], [])

    emit("sys", f"Verbinde mit {login_user}@{dev['host']}:{dev['port']}{' (direkt als root)' if direct else ''} …")
    try:
        conn = await asyncio.wait_for(asyncssh.connect(
            dev["host"], port=dev["port"], username=login_user, password=login_pw,
            known_hosts=known_hosts, client_keys=None, agent_path=None,
        ), CONNECT_TIMEOUT)
    except asyncssh.HostKeyNotVerifiable:
        raise SSHError("Host-Key stimmt NICHT mit dem gespeicherten Key überein – möglicher MITM! "
                       "Wenn das Gerät neu installiert wurde: Host-Key in den Geräte-Details zurücksetzen.")
    except asyncssh.PermissionDenied:
        raise SSHError("SSH-Login abgelehnt (Benutzername/Passwort prüfen"
                       + (", ist Root-Login per SSH erlaubt?)." if direct else ")."))
    except asyncio.TimeoutError:
        raise SSHError("Zeitüberschreitung beim Verbindungsaufbau.")

    new_key = None
    if not known_hosts:
        new_key = conn.get_server_host_key().export_public_key("openssh").decode().strip()

    async with conn:
        root = dev["root_username"]
        pty = {"term_type": "dumb", "term_size": (160, 48), "encoding": "utf-8", "errors": "replace"}
        sudo = not direct and dev.get("use_sudo")
        via = "Root-Shell" if direct else "sudo" if sudo else "su"
        if direct:
            proc = await conn.create_process(**pty)  # interactive login shell, already root
        elif sudo:
            # -k: always ask for the password (unless NOPASSWD), so the prompt handling is deterministic
            cmd = "sudo -k -i" + (f" -u {shlex.quote(root)}" if root != "root" else "")
            emit("cmd", cmd)
            proc = await conn.create_process(cmd, **pty)
            try:
                await _read_until(proc, _PW_PROMPT_RE, 5)
                proc.stdin.write(dev["password"] + "\n")
                emit("in", "***")
            except asyncio.TimeoutError:
                emit("sys", "sudo ohne Passwortabfrage (NOPASSWD).")
            except SSHError as e:
                raise SSHError(f"sudo fehlgeschlagen – steht der Benutzer in der sudoers-Datei? ({mask(str(e), secrets)})")
        else:
            emit("cmd", f"su - {root}")
            proc = await conn.create_process(f"su - {shlex.quote(root)}", **pty)
            try:
                await _read_until(proc, _PW_PROMPT_RE, SU_TIMEOUT)
            except asyncio.TimeoutError:
                raise SSHError("su hat nicht nach einem Passwort gefragt.")
            proc.stdin.write(dev["root_password"] + "\n")
            emit("in", "***")

        # Some su/PAM versions flush typeahead after the password, so retry the init line
        # until the shell answers. The marker is split by "" so the echoed command never matches.
        loop = asyncio.get_running_loop()
        su_deadline = loop.time() + SU_TIMEOUT
        attempt = 0
        while True:
            attempt += 1
            proc.stdin.write("stty -echo; export PS1= PS2= TERM=dumb LANG=C.UTF-8 "
                             f"DEBIAN_FRONTEND=readline; echo __RP_\"\"READY_{attempt}__\n")
            try:
                await _read_until(proc, re.compile(r"__RP_READY_\d+__"), 3)
                break
            except asyncio.TimeoutError:
                if loop.time() > su_deadline:
                    raise SSHError(f"{via} antwortet nicht (keine Root-Shell).")
            except SSHError as e:
                hint = {"Root-Shell": "Root-Shell beendet", "sudo": "sudo fehlgeschlagen – Passwort/sudo-Rechte korrekt?",
                        "su": "su fehlgeschlagen – Root-Passwort korrekt?"}[via]
                raise SSHError(f"{hint} ({mask(str(e), secrets)})")
        emit("sys", f"Root-Shell als {root} geöffnet ({via}).")

        emit("cmd", command)
        proc.stdin.write(f"bash -c {shlex.quote(command)}; echo \"__RP_\"\"END_$?__\"\n")

        deadline = loop.time() + timeout
        buf, tail, waiting = "", "", False
        read_t = inp_t = None
        try:
            while True:
                read_t = read_t or asyncio.ensure_future(proc.stdout.read(4096))
                inp_t = inp_t or asyncio.ensure_future(inputs.get())
                done, _ = await asyncio.wait({read_t, inp_t}, timeout=IDLE_SECONDS,
                                             return_when=asyncio.FIRST_COMPLETED)
                if loop.time() > deadline:
                    raise SSHError(f"Zeitlimit von {int(timeout)} s überschritten.")
                if not done:
                    if not waiting and is_waiting(tail):
                        waiting = True
                        set_waiting(True)
                    continue
                if inp_t in done:
                    proc.stdin.write(inp_t.result() + "\n")
                    inp_t = None
                if read_t in done:
                    data = read_t.result()
                    read_t = None
                    if not data:
                        raise SSHError("Verbindung unerwartet beendet.")
                    if waiting:
                        waiting = False
                        set_waiting(False)
                    text, buf, code = split_marker(_READY_RE.sub("", buf + data))
                    if text:
                        emit("out", mask(text, secrets))
                        tail = (tail + text)[-500:]
                    if code is not None:
                        proc.stdin.write("exit\n")
                        return code, new_key
        finally:
            for t in (read_t, inp_t):
                if t:
                    t.cancel()
            proc.close()
