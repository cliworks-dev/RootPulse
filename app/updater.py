"""Self-update: check GitHub releases, pull the new image, then let a helper container
started from that image swap this container (see selfupdate.py)."""
import asyncio
import base64
import json
import os
import re
import socket
import time

from urllib.parse import urlparse

import httpx

VERSION = os.environ.get("ROOTPULSE_VERSION", "dev")
REPO = os.environ.get("ROOTPULSE_REPO", "cliworks-dev/RootPulse")
# The project moved accounts; installs still running the old image switch over on their next update.
MOVED_IMAGES = {"ghcr.io/cliworks-dev/rootpulse": "ghcr.io/cliworks-dev/rootpulse"}
GITHUB_API = "https://api.github.com"
TOKEN = os.environ.get("ROOTPULSE_GITHUB_TOKEN", "")
SOCK = "/var/run/docker.sock"
GITHUB_USER = os.environ.get("ROOTPULSE_GITHUB_USER") or REPO.split("/")[0]
HELPER = "rootpulse-updater"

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
    from . import trust  # lazy: this module is also imported by the self-update helper, which has no DB
    headers = {"Accept": "application/vnd.github+json"}
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    try:
        async with httpx.AsyncClient(timeout=15, verify=trust.ssl_context()) as c:
            r = await c.get(f"{GITHUB_API}/repos/{REPO}/releases/latest", headers=headers)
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
        if "CERTIFICATE_VERIFY_FAILED" in str(e):  # likely a TLS-inspecting proxy: offer its CA for import
            url = urlparse(GITHUB_API)
            try:
                latest["chain"] = await asyncio.to_thread(trust.fetch_chain, url.hostname, url.port or 443)
            except (OSError, ValueError):
                pass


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


def split_image(image: str) -> tuple[str, str]:
    repo, sep, tag = image.rpartition(":")
    if not sep or "/" in tag:
        return image, "latest"
    return repo, tag


async def apply():
    if not docker_available():
        raise UpdateError("Docker-Socket ist nicht in den Container gemountet.")
    async with _docker() as c:
        r = await c.get(f"/containers/{socket.gethostname()}/json")
        if r.status_code != 200:
            raise UpdateError("Eigener Container nicht gefunden (hostname überschrieben?).")
        me = r.json()
        repo, tag = split_image(me["Config"]["Image"])
        repo = MOVED_IMAGES.get(repo, repo)
        image = f"{repo}:{tag}"

        headers = {}
        if TOKEN and image.startswith("ghcr.io/"):
            auth = {"username": GITHUB_USER, "password": TOKEN, "serveraddress": "ghcr.io"}
            headers["X-Registry-Auth"] = base64.urlsafe_b64encode(json.dumps(auth).encode()).decode()
        r = await c.post("/images/create", params={"fromImage": repo, "tag": tag}, headers=headers)
        if r.status_code != 200 or '"error"' in r.text:
            raise UpdateError(f"Neues Image konnte nicht geladen werden: {r.text[-300:]}")

        await c.delete(f"/containers/{HELPER}", params={"force": "true"})  # log of the previous run
        r = await c.post("/containers/create", params={"name": HELPER}, json={
            "Image": image, "Cmd": ["python", "-m", "app.selfupdate", me["Id"], image], "Tty": True,
            "Labels": {"rootpulse.role": "updater"},
            "HostConfig": {"Binds": [f"{SOCK}:{SOCK}"]},
        })
        if r.status_code != 201:
            raise UpdateError(f"Helfer-Container konnte nicht erstellt werden: {r.text[-300:]}")
        r = await c.post(f"/containers/{r.json()['Id']}/start")
        if r.status_code not in (204, 304):
            raise UpdateError(f"Helfer-Container konnte nicht starten: {r.text[-300:]}")
