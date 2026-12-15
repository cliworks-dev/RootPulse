"""CVSS scores for the CVE ids found on the devices, fetched from the NVD and cached in `cve_scores`.
Only CVE ids leave RootPulse – no host names, no package lists."""
import asyncio
import json
import os
import time

import httpx

from . import db, trust

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
API_KEY = os.environ.get("ROOTPULSE_NVD_API_KEY", "")
DELAY = 0.7 if API_KEY else 6.5  # NVD limits: 50 requests / 30 s with a key, 5 / 30 s without
LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]
DISTRO = {"Critical": "CRITICAL", "Important": "HIGH", "Moderate": "MEDIUM", "Low": "LOW",  # Red Hat ratings
          "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "negligible": "LOW"}  # Debian/Ubuntu
LABELS = {"CRITICAL": "Kritisch", "HIGH": "Hoch", "MEDIUM": "Mittel", "LOW": "Niedrig", "NONE": "Keine"}

SCORES: dict[str, tuple[float | None, str]] = {}  # cve -> (base score, NVD severity); '' = not rated yet


def load():
    SCORES.clear()
    SCORES.update({r["id"]: (r["score"], r["severity"]) for r in db.q("SELECT * FROM cve_scores")})


def parse(data: dict) -> tuple[float | None, str]:
    """Newest CVSS version wins; within it the NVD's own (Primary) rating before a CNA's."""
    for vuln in data.get("vulnerabilities", [])[:1]:
        metrics = vuln["cve"].get("metrics", {})
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if entries := metrics.get(key):
                m = next((e for e in entries if e.get("type") == "Primary"), entries[0])
                sev = (m["cvssData"].get("baseSeverity") or m.get("baseSeverity") or "").upper()
                return m["cvssData"].get("baseScore"), sev if sev in LEVELS else ""
    return None, ""


def cve_level(c: str, u: dict) -> str:
    """Severity of CVE `c` in update-like entry `u`: the distro's own rating first (per CVE for open
    vulnerabilities, per advisory for pending updates), the NVD's only where the distro gave none."""
    return DISTRO.get((u.get("urgency") or {}).get(c, u.get("severity")), "") or SCORES.get(c, (None, ""))[1]


def level(u: dict) -> str:
    """Worst severity of one update-like entry (see cve_level)."""
    sevs = [cve_level(c, u) for c in u.get("cves", [])] + [DISTRO.get(u.get("severity"), "")]
    return min((s for s in sevs if s), key=LEVELS.index, default="")


def _wanted() -> list[str]:
    """CVE ids of pending updates, then of open vulnerabilities without a fix (worst distro rating first),
    that have no score or a stale one (rated: 30 days, unrated: 1 day)."""
    now = time.time()
    fetched = {r["id"]: (r["fetched"], r["severity"]) for r in db.q("SELECT id, fetched, severity FROM cve_scores")}
    ids = set()
    for (facts,) in db.q("SELECT facts_json FROM devices"):
        for u in json.loads(facts or "{}").get("upgradable") or []:
            ids.update(u.get("cves") or [])
    stale = lambda c: c not in fetched or now - fetched[c][0] > (30 if fetched[c][1] else 1) * 86400
    open_ = [r[0] for r in db.q("SELECT cve FROM device_vulns GROUP BY cve ORDER BY MIN(CASE urgency WHEN 'critical' "
                                "THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN '' THEN 3 ELSE 4 END), cve DESC")]
    return sorted(filter(stale, ids), reverse=True) + [c for c in open_ if c not in ids and stale(c)]


async def loop():
    load()
    headers = {"apiKey": API_KEY} if API_KEY else {}
    while True:
        await asyncio.sleep(60)  # first run a minute after startup (and never within a short test run)
        try:
            async with httpx.AsyncClient(timeout=30, verify=trust.ssl_context(), headers=headers) as c:
                for cve in _wanted():
                    r = await c.get(NVD, params={"cveId": cve})
                    if r.status_code in (403, 429, 503):  # rate limited or busy: try again later
                        break
                    r.raise_for_status()
                    score, sev = parse(r.json())
                    db.x("INSERT OR REPLACE INTO cve_scores(id, score, severity, fetched) VALUES (?,?,?,?)",
                         cve, score, sev, time.time())
                    SCORES[cve] = (score, sev)
                    await asyncio.sleep(DELAY)
        except (httpx.HTTPError, ValueError) as e:
            print(f"NVD-Abfrage fehlgeschlagen: {e or type(e).__name__}", flush=True)
