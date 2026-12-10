"""Self-update: check GitHub releases, then let a helper container `docker compose pull && up -d` this service."""
import asyncio
import os
import re
import shlex
import socket
import time

import httpx

VERSION = os.environ.get("ROOTPULSE_VERSION", "dev")
REPO = os.environ.get("ROOTPULSE_REPO", "cliworks-dev/RootPulse")
TOKEN = os.environ.get("ROOTPULSE_GITHUB_TOKEN", "")
SOCK = "/var/run/docker.sock"
HELPER = "rootpulse-updater"
HELPER_IMAGE = ("docker", "cli")

latest: dict = {}  # tag, notes, url, published, checked | error, checked


class UpdateError(Exception):
    pass


def _ver(tag: str | None) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", tag or "")[:3])


def update_available() -> bool:
    return bool(latest.get("tag")) and _ver(latest["tag"]) > _ver(VERSION)


def docker_available() -> bool:
    return os.path.exists(SOCK)


async def check():
    headers = {"Accept": "application/vnd.github+json"}
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    try:
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.get(f"https://api.github.com/repos/{REPO}/releases/latest", headers=headers)
        if r.status_code == 404:
            latest.clear()
            latest.update(error="Kein Release gefunden – oder Token fehlt/hat keinen Zugriff auf das Repo.",
                          checked=time.time())
            return
        r.raise_for_status()
        j = r.json()
        latest.clear()
        latest.update(tag=j["tag_name"], notes=j.get("body") or "", url=j["html_url"],
                      published=j.get("published_at"), checked=time.time())
    except httpx.HTTPError as e:
        latest.clear()
        latest.update(error=f"GitHub nicht erreichbar: {e or type(e).__name__}", checked=time.time())


async def check_loop():
    while True:
        await check()
        await asyncio.sleep(6 * 3600)


def _docker():
    return httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=SOCK), base_url="http://docker", timeout=600)


async def last_log() -> str | None:
    if not docker_available():
        return None
    try:
        async with _docker() as c:
            r = await c.get(f"/containers/{HELPER}/logs", params={"stdout": 1, "stderr": 1, "tail": 200})
            return r.text if r.status_code == 200 else None
    except httpx.HTTPError:
        return None


async def apply():
    if not docker_available():
        raise UpdateError("Docker-Socket ist nicht in den Container gemountet.")
    async with _docker() as c:
        r = await c.get(f"/containers/{socket.gethostname()}/json")
        if r.status_code != 200:
            raise UpdateError("Eigener Container nicht gefunden (hostname überschrieben?).")
        labels = r.json()["Config"]["Labels"] or {}
        keys = ["project", "project.working_dir", "project.config_files", "service"]
        if any(f"com.docker.compose.{k}" not in labels for k in keys):
            raise UpdateError("RootPulse wurde nicht mit docker compose gestartet.")
        project, workdir, files, service = (labels[f"com.docker.compose.{k}"] for k in keys)

        r = await c.post("/images/create", params={"fromImage": HELPER_IMAGE[0], "tag": HELPER_IMAGE[1]})
        if r.status_code != 200 or '"error"' in r.text:
            raise UpdateError(f"Helfer-Image konnte nicht geladen werden: {r.text[-300:]}")
        await c.delete(f"/containers/{HELPER}", params={"force": "true"})  # log of the previous run

        compose = f"docker compose -p {shlex.quote(project)} " + " ".join(
            f"-f {shlex.quote(f)}" for f in files.split(","))
        script = (
            'set -e; echo "== Update gestartet: $(date)"; '
            'if [ -n "$GH_TOKEN" ]; then echo "$GH_TOKEN" | docker login ghcr.io -u rootpulse --password-stdin; fi; '
            f"{compose} pull {shlex.quote(service)}; "
            f"{compose} up -d {shlex.quote(service)}; "
            'echo "== Fertig: $(date)"'
        )
        r = await c.post("/containers/create", params={"name": HELPER}, json={
            "Image": ":".join(HELPER_IMAGE), "Cmd": ["sh", "-c", script], "Tty": True,
            "WorkingDir": workdir, "Env": [f"GH_TOKEN={TOKEN}"],
            "HostConfig": {"Binds": [f"{SOCK}:{SOCK}", f"{workdir}:{workdir}"]},
        })
        if r.status_code != 201:
            raise UpdateError(f"Helfer-Container konnte nicht erstellt werden: {r.text[-300:]}")
        r = await c.post(f"/containers/{r.json()['Id']}/start")
        if r.status_code not in (204, 304):
            raise UpdateError(f"Helfer-Container konnte nicht starten: {r.text[-300:]}")
