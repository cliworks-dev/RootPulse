"""Known vulnerabilities without a fix in the distribution, matched against the stored package lists.
The distro's security data is downloaded once per release and compared locally: only the release name
leaves RootPulse. Debian: the security tracker's debsecan feed. Ubuntu: the CVE OVAL file. RHEL and its
rebuilds Rocky/Alma (same package names): Red Hat's OVAL "including unpatched" per major release (8, 9);
RHEL 10 has no OVAL, so `rh_loop` mirrors the package states from Red Hat's security data API per CVE
(only CVE ids leave RootPulse) into `rh_cves`.
Updates that fix a CVE are not listed here; they appear as pending updates with their CVEs."""
import asyncio
import bz2
import io
import json
import time
import xml.etree.ElementTree as ET
import zlib

import httpx

from . import db, inventory, trust

FEEDS = {
    "debian": "https://security-tracker.debian.org/tracker/debsecan/release/1/{}",
    "ubuntu": "https://security-metadata.canonical.com/oval/com.ubuntu.{}.cve.oval.xml.bz2",
    "rhel": "https://security.access.redhat.com/data/oval/v2/RHEL{0}/rhel-{0}-including-unpatched.oval.xml.bz2",
}
RHEL_LIKE = ("rhel", "rocky", "almalinux")
RHEL_MAJORS = ("8", "9", "10")
HYDRA = "https://access.redhat.com/hydra/rest/securitydata"
VEX_CHANGES = "https://security.access.redhat.com/data/csaf/v2/vex/changes.csv"
RH10 = "Red Hat Enterprise Linux 10"
RH_OPEN = {"Affected", "Fix deferred", "Will not fix", "Out of support scope", "Under investigation"}
RH_DELAY = 0.3
RH_SEVERITY = {"Critical": "critical", "Important": "high", "Moderate": "medium", "Low": "low"}
REFRESH, RETRY = 86400, 3600
URGENCY = {"L": "low", "M": "medium", "H": "high"}  # debsecan flag -> distro rating (cvss.DISTRO)
_tried: dict[str, float] = {}


def feed_key(facts: dict) -> str | None:
    os_id, codename = facts.get("os_id"), facts.get("os_codename")
    if os_id in RHEL_LIKE:
        major = (facts.get("os_version") or "").split(".")[0]
        return f"rhel/{major}" if major in RHEL_MAJORS else None
    return f"{os_id}/{codename}" if os_id in FEEDS and codename and codename.isalnum() else None


def parse_debian(raw: bytes) -> dict:
    """debsecan format (see debsecan's Vulnerability class): `VERSION 1`, CVE lines `name,flags,desc`,
    a blank line, then `package,cve-index,flags,unstable-fixed,other-fixed-versions`. Flags: [0] 'B' =
    binary package, else source; [1] urgency; [3] 'F' = fixed in this release (then it is a pending update).
    Returns package -> [(cve, urgency, binary?, unstable_fixed, other_fixed)] for issues not fixed in the release."""
    lines = zlib.decompress(raw).decode().split("\n")
    if lines[0] != "VERSION 1":
        raise ValueError("unbekanntes debsecan-Format")
    end = lines.index("", 1)
    names = [l.split(",", 1)[0] for l in lines[1:end]]
    out: dict[str, list] = {}
    for line in lines[end + 1:]:
        if not line:
            break
        pkg, num, flags, unstable, other = line.split(",", 4)
        if flags[3] != "F" and names[int(num)].startswith("CVE-"):
            out.setdefault(pkg, []).append((names[int(num)], URGENCY.get(flags[1], ""), flags[0] == "B",
                                            unstable, other.split()))
    return out


def _oval_items(raw: bytes):
    """Streams the entries of an OVAL file (definitions, tests, objects, variables: depth 2) and frees each one,
    so a 300-700 MB XML never sits in memory."""
    stack = []
    for event, el in ET.iterparse(bz2.BZ2File(io.BytesIO(raw)), ("start", "end")):
        if event == "start":
            stack.append(el)
            continue
        stack.pop()
        if len(stack) == 2:  # <oval_definitions><definitions><definition>
            yield el.tag.rsplit("}", 1)[-1], el
            stack[-1].clear()  # drops this and every earlier entry of the section


def parse_ubuntu(raw: bytes) -> dict:
    """OVAL: a criterion whose dpkginfo test has no version state means "might be affected", no fix released.
    Returns binary package -> [(cve, priority, source)]."""
    crit: dict[str, tuple] = {}  # test id -> (cve, priority, source)
    unfixed: dict[str, str] = {}  # test id -> object id
    objects: dict[str, str] = {}  # object id -> variable id
    variables: dict[str, list] = {}
    for tag, el in _oval_items(raw):
        if tag == "definition":
            if el.get("class") == "vulnerability":
                ref = next((r.get("ref_id") for r in el.iter() if r.tag.endswith("}reference")
                            and r.get("source") == "CVE"), None)
                prio = next((c.get("priority", "") for c in el.iter() if c.tag.endswith("}cve")), "")
                for c in el.iter():
                    if ref and c.tag.endswith("}criterion") and " source package in " in c.get("comment", ""):
                        crit[c.get("test_ref")] = (ref, prio, c.get("comment").split(" ", 1)[0])
        elif tag == "dpkginfo_test":
            if not any(c.tag.endswith("}state") for c in el):
                unfixed[el.get("id")] = next(c.get("object_ref") for c in el if c.tag.endswith("}object"))
        elif tag == "dpkginfo_object":
            objects[el.get("id")] = next((c.get("var_ref") for c in el if c.tag.endswith("}name")), "")
        elif tag == "constant_variable":
            variables[el.get("id")] = [v.text for v in el]
    out: dict[str, list] = {}
    for test, obj in unfixed.items():
        if test in crit:
            for name in variables.get(objects.get(obj), []):
                out.setdefault(name, []).append(crit[test])
    return out


def parse_rhel(raw: bytes) -> dict:
    """Red Hat OVAL: CVE definitions list the not yet fixed binary packages under
    <resolution state="Affected|Fix deferred|Will not fix|...">. Returns binary package -> [(cve, severity, None)]."""
    out: dict[str, list] = {}
    for tag, el in _oval_items(raw):
        if tag == "definition" and el.get("class") == "vulnerability":
            cve = next((r.get("ref_id") for r in el.iter() if r.tag.endswith("}reference")
                        and r.get("source") == "CVE"), None)
            sev = next((RH_SEVERITY.get(s.text, "") for s in el.iter() if s.tag.endswith("}severity")), "")
            for c in el.iter():
                if cve and c.tag.endswith("}component") and c.text:
                    out.setdefault(c.text.strip(), []).append((cve, sev, None))
    return out


PARSERS = {"debian": parse_debian, "ubuntu": parse_ubuntu, "rhel": parse_rhel}


def match(kind: str, feed: dict, packages: list) -> list:
    """packages: rows (name, version, source, source_version). Returns (package, version, source, cve, urgency);
    one row per source package and CVE, `package` is the first affected binary (to notice a later upgrade)."""
    found: dict[tuple, tuple] = {}
    for name, version, source, src_ver in sorted(packages):
        if kind != "debian":  # name lists, no version: no fix released for any version. Red Hat's API names
            # source packages, its OVAL binary ones
            hits = [(cve, prio, src or source or name) for key in {name, source or name}
                    for cve, prio, src in feed.get(key, [])]
        else:  # debsecan's is_vulnerable
            source, src_ver = source or name, src_ver or version
            hits = []
            for pkg, ver, binary in ((name, version, True), (source, src_ver, False)):
                for cve, urg, is_bin, unstable, other in feed.get(pkg, []):
                    if is_bin == binary and not (unstable and inventory.vercmp(ver, unstable) >= 0) and \
                            (binary or not any(inventory.vercmp(ver, o) == 0 for o in other)):
                        hits.append((cve, urg, source))
        for cve, urg, src in hits:
            found.setdefault((src, cve), (name, version, src, cve, urg))
    return list(found.values())


def _due() -> dict[str, list]:
    """feed key -> device ids, for feeds older than a day or with a device that was never checked."""
    now, groups, unchecked = time.time(), {}, set()
    for r in db.q("SELECT id, facts_json, vulns_checked FROM devices WHERE id IN (SELECT device_id FROM device_packages)"):
        if key := feed_key(json.loads(r["facts_json"] or "{}")):
            groups.setdefault(key, []).append(r["id"])
            if r["vulns_checked"] is None:
                unchecked.add(key)
    due = {}
    for key, ids in groups.items():
        row = db.q1("SELECT value FROM settings WHERE key=?", "vulnfeed:" + key)
        if (key in unchecked or not row or now - float(row["value"]) > REFRESH) and now - _tried.get(key, 0) > RETRY:
            due[key] = ids
    return due


async def refresh():
    for key, ids in _due().items():
        _tried[key] = time.time()
        kind, release = key.split("/")
        try:
            if key == "rhel/10":
                if not (feed := rh10_feed()):
                    continue  # rh_loop has not mirrored everything yet
            else:
                async with httpx.AsyncClient(timeout=120, verify=trust.ssl_context(), follow_redirects=True) as c:
                    r = await c.get(FEEDS[kind].format(release))
                    r.raise_for_status()
                feed = await asyncio.to_thread(PARSERS[kind], r.content)
        except (httpx.HTTPError, ValueError, OSError, EOFError, ET.ParseError) as e:
            print(f"Sicherheitsdaten {key} nicht geladen: {e or type(e).__name__}", flush=True)
            continue
        now = time.time()
        for dev in ids:
            pkgs = [tuple(p) for p in db.q(
                "SELECT name, version, source, source_version FROM device_packages WHERE device_id=?", dev)]
            rows = match(kind, feed, pkgs)
            db.conn.execute("BEGIN")
            db.conn.execute("DELETE FROM device_vulns WHERE device_id=?", (dev,))
            db.conn.executemany("INSERT INTO device_vulns(device_id, package, version, source, cve, urgency) "
                                "VALUES (?,?,?,?,?,?)", [(dev, *r) for r in rows])
            db.conn.execute("UPDATE devices SET vulns_checked=? WHERE id=?", (now, dev))
            db.conn.execute("COMMIT")
            await asyncio.sleep(0)
        db.x("INSERT OR REPLACE INTO settings(key, value) VALUES (?,?)", "vulnfeed:" + key, str(now))
        del feed


def open_vulns(device_ids: list | None = None) -> dict[int, list]:
    """device id -> pending-update-like entries {name, from, cves, severity} per source package.
    Rows whose package was upgraded or removed since the check are dropped (matched again on the next refresh)."""
    cond = f"AND v.device_id IN ({','.join('?' * len(device_ids))})" if device_ids is not None else ""
    out: dict[int, dict] = {}
    for r in db.q("SELECT v.device_id, v.source, v.version, v.cve, v.urgency FROM device_vulns v "
                  "JOIN device_packages p ON p.device_id=v.device_id AND p.name=v.package AND p.version=v.version "
                  f"WHERE 1 {cond} GROUP BY v.device_id, v.source, v.cve", *(device_ids or [])):
        e = out.setdefault(r["device_id"], {}).setdefault(
            r["source"], {"name": r["source"], "from": r["version"], "cves": [], "severity": "", "urgency": {}})
        e["cves"].append(r["cve"])
        e["urgency"][r["cve"]] = r["urgency"]
        if RANK.get(r["urgency"], 9) < RANK.get(e["severity"], 9):
            e["severity"] = r["urgency"]
    for d in out.values():
        for e in d.values():
            e["cves"].sort(reverse=True)
    return {k: sorted(v.values(), key=lambda e: e["name"]) for k, v in out.items()}


RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "negligible": 4}


def rh_parse(data: dict) -> tuple[str, list]:
    """Red Hat API CVE record -> (severity, source packages without a fix in RHEL 10)."""
    pkgs = {p["package_name"] for p in data.get("package_state") or []
            if p.get("product_name") == RH10 and p.get("fix_state") in RH_OPEN and "/" not in p["package_name"]}
    return RH_SEVERITY.get(data.get("threat_severity") or "", ""), sorted(pkgs)


def rh10_feed() -> dict | None:
    """source package -> [(cve, severity, None)], or None while CVEs are still waiting to be fetched."""
    if not db.q1("SELECT 1 FROM rh_cves") or db.q1("SELECT 1 FROM rh_cves WHERE fetched IS NULL"):
        return None
    out: dict[str, list] = {}
    for r in db.q("SELECT id, severity, packages FROM rh_cves WHERE packages != '[]'"):
        for p in json.loads(r["packages"]):
            out.setdefault(p, []).append((r["id"], r["severity"], None))
    return out


async def rh_sync(c: httpx.AsyncClient):
    """First run: every CVE the API lists for RHEL 10 (~25,000). Later: the CVEs in Red Hat's VEX change log since
    the last sync. Queued as fetched=NULL, so an interrupted run continues where it stopped."""
    mark = db.q1("SELECT value FROM settings WHERE key='rh10_changes'")
    if not mark:
        ids, page = [], 1
        while True:
            r = await c.get(f"{HYDRA}/cve.json", params={"product": RH10, "per_page": 1000, "page": page})
            r.raise_for_status()
            ids += [x["CVE"] for x in r.json()]
            if len(r.json()) < 1000:
                break
            page += 1
        since = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() - 86400))
    else:
        r = await c.get(VEX_CHANGES)
        r.raise_for_status()
        ids, since = [], mark["value"]
        for line in r.text.splitlines():
            path, _, ts = line.replace('"', "").partition(",")
            if ts > mark["value"]:
                ids.append(path.rsplit("/", 1)[-1].removesuffix(".json").upper())
                since = max(since, ts)
    db.conn.executemany("INSERT INTO rh_cves(id) VALUES (?) ON CONFLICT(id) DO UPDATE SET fetched=NULL",
                        [(i,) for i in ids if i.startswith("CVE-")])
    db.x("INSERT OR REPLACE INTO settings(key, value) VALUES ('rh10_changes', ?)", since)
    for (cve,) in db.q("SELECT id FROM rh_cves WHERE fetched IS NULL ORDER BY id DESC"):
        r = await c.get(f"{HYDRA}/cve/{cve}.json")
        if r.status_code == 404:  # withdrawn or not yet published
            sev, pkgs = "", []
        else:
            r.raise_for_status()
            sev, pkgs = rh_parse(r.json())
        db.x("UPDATE rh_cves SET severity=?, packages=?, fetched=? WHERE id=?", sev, json.dumps(pkgs), time.time(), cve)
        await asyncio.sleep(RH_DELAY)


async def rh_loop():
    """Mirrors RHEL 10 package states every 6 hours, only while a RHEL 10 (Rocky, Alma) device exists."""
    await asyncio.sleep(90)
    while True:
        if any(feed_key(json.loads(f or "{}")) == "rhel/10" for (f,) in db.q("SELECT facts_json FROM devices")):
            try:
                async with httpx.AsyncClient(timeout=60, verify=trust.ssl_context(), follow_redirects=True,
                                             headers={"User-Agent": "RootPulse"}) as c:
                    await rh_sync(c)
            except (httpx.HTTPError, ValueError) as e:  # 403/429 included: continue in the next round
                print(f"Red-Hat-Sicherheitsdaten (RHEL 10) unvollständig: {e or type(e).__name__}", flush=True)
        await asyncio.sleep(6 * 3600)


async def loop():
    await asyncio.sleep(90)  # not within a short test run
    while True:
        try:
            await refresh()
        except Exception as e:  # keep the loop alive; one bad feed must not stop the others for good
            print(f"Sicherheitsdaten-Abgleich fehlgeschlagen: {e!r}", flush=True)
        await asyncio.sleep(600)
