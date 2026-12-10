"""Runs in a short-lived helper container started from the NEW image:
replaces the RootPulse container with one from the freshly pulled image, same configuration.
Works for Portainer, docker compose and plain `docker run`. Rolls back if the new container won't start.

Usage: python -m app.selfupdate <old-container-id>
"""
import sys
import time

import httpx

SOCK = "/var/run/docker.sock"


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def check(r, what, ok=(200, 201, 204, 304)):
    if r.status_code not in ok:
        raise RuntimeError(f"{what}: HTTP {r.status_code} {r.text[:300]}")
    return r


def container_config(old: dict, old_image_cfg: dict) -> dict:
    """Old container config minus everything that only came from the old image (so the new image's defaults,
    e.g. ROOTPULSE_VERSION or CMD, take effect)."""
    cfg = dict(old["Config"])
    for key in ("Cmd", "Entrypoint", "WorkingDir", "User", "StopSignal", "ExposedPorts", "Volumes", "Healthcheck"):
        if key in cfg and cfg[key] == old_image_cfg.get(key):
            cfg.pop(key)
    image_env = set(old_image_cfg.get("Env") or [])
    cfg["Env"] = [e for e in cfg.get("Env") or [] if e not in image_env]
    image_labels = old_image_cfg.get("Labels") or {}
    cfg["Labels"] = {k: v for k, v in (cfg.get("Labels") or {}).items() if image_labels.get(k) != v}
    if cfg.get("Hostname") == old["Id"][:12]:
        cfg.pop("Hostname")
    cfg["HostConfig"] = old["HostConfig"]
    return cfg


def main(cid: str, image: str | None = None) -> int:
    """`image`: the image to switch to (differs from the current one when the project moved registries)."""
    c = httpx.Client(transport=httpx.HTTPTransport(uds=SOCK), base_url="http://docker", timeout=120)
    old = check(c.get(f"/containers/{cid}/json"), "Container lesen").json()
    name, image = old["Name"].lstrip("/"), image or old["Config"]["Image"]
    new_image_id = check(c.get(f"/images/{image}/json"), "Neues Image lesen").json()["Id"]
    if new_image_id == old["Image"]:
        log(f"{image} ist unverändert – nichts zu tun.")
        return 0
    old_image_cfg = check(c.get(f"/images/{old['Image']}/json"), "Altes Image lesen").json()["Config"]

    cfg = container_config(old, old_image_cfg)
    cfg["Image"] = image
    endpoints = {
        net: {"Aliases": [a for a in (ep.get("Aliases") or []) if a != old["Id"][:12]] or None,
              "IPAMConfig": ep.get("IPAMConfig")}
        for net, ep in (old["NetworkSettings"]["Networks"] or {}).items()
    }
    first = next(iter(endpoints), None)
    if first:
        cfg["NetworkingConfig"] = {"EndpointsConfig": {first: endpoints[first]}}

    backup = f"{name}-old-{int(time.time())}"
    log(f"Stoppe {name} …")
    check(c.post(f"/containers/{cid}/stop", params={"t": 30}), "Stoppen")
    check(c.post(f"/containers/{cid}/rename", params={"name": backup}), "Umbenennen")
    new = None
    try:
        log(f"Erstelle {name} aus {image} …")
        new = check(c.post("/containers/create", params={"name": name}, json=cfg), "Erstellen").json()["Id"]
        for net, ep in endpoints.items():
            if net != first:
                check(c.post(f"/networks/{net}/connect", json={"Container": new, "EndpointConfig": ep}), f"Netzwerk {net}")
        check(c.post(f"/containers/{new}/start"), "Starten")
        time.sleep(10)
        if not c.get(f"/containers/{new}/json").json()["State"]["Running"]:
            tail = c.get(f"/containers/{new}/logs", params={"stdout": 1, "stderr": 1, "tail": 20}).text
            raise RuntimeError(f"Neuer Container läuft nach 10 s nicht mehr:\n{tail}")
    except Exception as e:
        log(f"FEHLER: {e}")
        log("Rollback auf die alte Version …")
        if new:
            c.delete(f"/containers/{new}", params={"force": "true"})
        c.post(f"/containers/{cid}/rename", params={"name": name})
        c.post(f"/containers/{cid}/start")
        log("Alte Version läuft wieder.")
        return 1
    c.delete(f"/containers/{cid}")
    log("Update erfolgreich – alte Version entfernt.")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
