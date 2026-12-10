"""Shell snippet that collects device facts, and its parser."""
import re

SCRIPT = r"""
echo "==os=="; cat /etc/os-release 2>/dev/null
echo "==kernel=="; uname -r
echo "==kernel_latest=="; ls /boot/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1
echo "==arch=="; uname -m
echo "==hostname=="; hostname
echo "==uptime=="; uptime -p 2>/dev/null
echo "==cpus=="; nproc
echo "==mem=="; free -b 2>/dev/null | awk '/^Mem:/{print $2" "$7}'
echo "==disk=="; df -B1 --output=size,avail / 2>/dev/null | tail -1
echo "==ip=="; ip -brief addr 2>/dev/null | grep -v '^lo '
echo "==services=="; systemctl list-units --type=service --all --no-legend --plain --no-pager 2>/dev/null
echo "==service_files=="; systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null
if command -v apt-get >/dev/null 2>&1; then
echo "==installed=="; dpkg-query -W -f '${Package}\t${Version}\t${Architecture}\t${Installed-Size}\t${binary:Summary}\n' 2>/dev/null
echo "==upgradable=="; apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep '^Inst '
echo "==held=="; apt-mark showhold 2>/dev/null
echo "==reboot=="; [ -f /var/run/reboot-required ] && echo yes || echo no
echo "==reboot_pkgs=="; cat /var/run/reboot-required.pkgs 2>/dev/null
echo "==needrestart=="; command -v needrestart >/dev/null && needrestart -b 2>/dev/null
elif command -v dnf >/dev/null 2>&1; then
export LC_ALL=C
echo "==installed=="; rpm -qa --qf '%{NAME}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SIZE}\t%{SUMMARY}\n' 2>/dev/null | grep -v '^gpg-pubkey' | awk -F'\t' -v OFS='\t' '{$4=int($4/1024)}1'
echo "==rpm_updates=="; dnf -q check-update 2>/dev/null; echo "rc=$?"
echo "==rpm_security=="; dnf -q updateinfo list --security 2>/dev/null
echo "==rpm_held=="; dnf -q versionlock list 2>/dev/null
echo "==rpm_reboot=="; dnf -q needs-restarting -r 2>/dev/null
echo "==rpm_services=="; dnf -q needs-restarting -s 2>/dev/null
fi
true
""".strip()

# Inst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])
_INST_RE = re.compile(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (.*?)(?: \[[^\]]*\])?\)")
KSTA = {2: "ABI-kompatibles Kernel-Update ausstehend", 3: "Neue Kernel-Version installiert"}


def _rpm_name(nevra: str) -> str:
    """'openssl-1:3.0.7-27.el9.x86_64' or 'openssl-1:3.0.7-27.el9.*' -> 'openssl'."""
    return nevra.rsplit(".", 1)[0].rsplit("-", 2)[0]


def _rpm_updates(lines, installed) -> list | None:
    """`dnf -q check-update` (exit 100 = updates, 0 = none). Long names wrap onto their own line."""
    if not any(l in ("rc=0", "rc=100") for l in lines):
        return None  # dnf failed (e.g. no network): unknown, not "0 updates"
    current = {p["name"]: p["version"] for p in installed}
    updates, pending = [], None
    for line in lines:
        if line.startswith("Obsoleting"):
            break
        t = line.split()
        if len(t) == 1 and not line.startswith("rc="):
            pending = t[0]
            continue
        if pending and len(t) == 2:
            t = [pending] + t
        pending = None
        if len(t) == 3 and "." in t[0] and not line.startswith("Security:"):
            name = t[0].rsplit(".", 1)[0]
            updates.append({"name": name, "from": current.get(name), "to": t[1], "source": t[2], "security": False})
    return updates


def _order(s: str, i: int) -> int:
    if i >= len(s) or s[i].isdigit():
        return 0
    return -1 if s[i] == "~" else ord(s[i]) if s[i].isalpha() else ord(s[i]) + 256


def vercmp(a: str, b: str) -> int:
    """dpkg version ordering (epoch, then digit/non-digit runs, '~' sorts first). Returns <0, 0 or >0.
    ponytail: rpm uses rpmvercmp, which differs only in rare corner cases (e.g. '^', letter vs. digit runs)."""
    ea, _, a = a.rpartition(":")
    eb, _, b = b.rpartition(":")
    if ea != eb:
        return int(ea or 0) - int(eb or 0)
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            d = _order(a, i) - _order(b, j)
            if d:
                return d
            i, j = i + 1, j + 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first = 0
        while i < len(a) and j < len(b) and a[i].isdigit() and b[j].isdigit():
            first = first or ord(a[i]) - ord(b[j])
            i, j = i + 1, j + 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first:
            return first
    return 0


SERVICE_RE = re.compile(r"^[A-Za-z0-9@._:\-]+\.service$")
SERVICE_OPS = {"start": "Starten", "stop": "Stoppen", "restart": "Neu starten", "enable": "Aktivieren (Autostart)",
               "disable": "Deaktivieren (kein Autostart)"}


def service_command(spec: str) -> str | None:
    """'restart nginx.service' -> shell command, or None if invalid. Only whitelisted ops on a plain unit name,
    so action.service never allows arbitrary commands. Ends with `systemctl show` for service_state()."""
    op, _, unit = spec.strip().partition(" ")
    if op not in SERVICE_OPS or not SERVICE_RE.match(unit) or unit.startswith("-"):
        return None
    return (f"systemctl {op} {unit}; rc=$?; systemctl status {unit} --no-pager -l -n 15; "
            f"echo ==svc==; systemctl show -p Id -p Description -p ActiveState -p SubState -p UnitFileState {unit}; exit $rc")


def _service(name, description="", active="inactive", sub="dead", enabled=""):
    return {"name": name, "description": description, "active": active, "sub": sub, "enabled": enabled}


def service_state(output: str) -> dict | None:
    """Parse the `systemctl show` block that service_command() prints last."""
    _, sep, block = output.replace("\r", "").rpartition("==svc==")
    kv = dict(l.split("=", 1) for l in block.splitlines() if "=" in l) if sep else {}
    if not SERVICE_RE.match(kv.get("Id", "")):
        return None
    return _service(kv["Id"], kv.get("Description", ""), kv.get("ActiveState", ""), kv.get("SubState", ""),
                    kv.get("UnitFileState", ""))


def _services(units, files) -> list | None:
    if not units and not files:
        return None  # no systemd (or no data)
    enabled = {}
    for line in files:
        t = line.split()
        if len(t) >= 2 and SERVICE_RE.match(t[0]):
            enabled[t[0]] = t[1]
    services = {}
    for line in units:
        t = line.lstrip("●* ").split(None, 4)
        if len(t) >= 4 and SERVICE_RE.match(t[0]) and t[1] != "not-found":
            services[t[0]] = _service(t[0], t[4] if len(t) > 4 else "", t[2], t[3], enabled.get(t[0], ""))
    for name, state in enabled.items():  # installed but never loaded since boot (e.g. disabled)
        if name not in services and "@" not in name and state in ("enabled", "disabled"):
            services[name] = _service(name, enabled=state)
    return sorted(services.values(), key=lambda s: s["name"])


def _int(lines, idx=0):
    try:
        return int(lines[0].split()[idx])
    except (IndexError, ValueError):
        return None


def parse(text: str) -> dict:
    """Returns the facts dict; the full package list is under "installed" (stored separately by the caller)."""
    sections: dict[str, list[str]] = {}
    current = None
    for line in text.replace("\r", "").split("\n"):
        m = re.fullmatch(r"==(\w+)==", line.strip())
        if m:
            current = sections.setdefault(m.group(1), [])
        elif current is not None and line.strip():
            current.append(line.strip())

    osr = {}
    for line in sections.get("os", []):
        if "=" in line:
            k, v = line.split("=", 1)
            osr[k] = v.strip('"')
    first = lambda key: (sections.get(key) or [None])[0]

    installed = []
    for line in sections.get("installed", []):
        parts = line.split("\t")
        if len(parts) >= 2:
            parts += [""] * (5 - len(parts))
            installed.append({"name": parts[0], "version": parts[1], "arch": parts[2],
                              "size_kb": int(parts[3]) if parts[3].isdigit() else None, "summary": parts[4]})

    upgradable = _rpm_updates(sections["rpm_updates"], installed) if "rpm_updates" in sections else None
    security = {_rpm_name(l.split()[-1]) for l in sections.get("rpm_security", [])}
    for u in upgradable or []:
        u["security"] = u["name"] in security
    if "upgradable" in sections:
        upgradable = []
    for line in sections.get("upgradable", []):
        m = _INST_RE.match(line)
        if m:
            upgradable.append({"name": m.group(1), "from": m.group(2), "to": m.group(3), "source": m.group(4),
                               "security": "security" in m.group(4).lower()})

    # Why a reboot is needed: flag file (+ package list), running vs. newest installed kernel, needrestart.
    kernel, kernel_latest = first("kernel"), first("kernel_latest")
    nr = dict(l.split(": ", 1) for l in sections.get("needrestart", []) if ": " in l)
    rpm_reboot = sections.get("rpm_reboot", [])
    reboot_pkgs = sorted(set(sections.get("reboot_pkgs", []) + [l[2:] for l in rpm_reboot if l.startswith("* ")]))
    reasons = []
    if first("reboot") == "yes":
        reasons.append("Das System hat einen Neustart angefordert (/var/run/reboot-required)"
                       + (f", ausgelöst durch: {', '.join(reboot_pkgs)}" if reboot_pkgs else "") + ".")
    if any("Reboot is required" in l for l in rpm_reboot):
        reasons.append("needs-restarting: Seit dem Start aktualisiert"
                       + (f": {', '.join(reboot_pkgs)}" if reboot_pkgs else "") + ".")
    if kernel and kernel_latest and kernel != kernel_latest:
        reasons.append(f"Es läuft Kernel {kernel}, installiert ist aber bereits {kernel_latest}.")
    ksta = int(nr["NEEDRESTART-KSTA"]) if nr.get("NEEDRESTART-KSTA", "").isdigit() else 0
    if ksta in KSTA and not (kernel_latest and kernel != kernel_latest):
        reasons.append(f"needrestart: {KSTA[ksta]} (läuft {nr.get('NEEDRESTART-KCUR', '?')}, "
                       f"erwartet {nr.get('NEEDRESTART-KEXP', '?')}).")

    return {
        "os": osr.get("PRETTY_NAME"),
        "os_id": osr.get("ID"),
        "os_version": osr.get("VERSION_ID"),
        "kernel": kernel,
        "kernel_latest": kernel_latest,
        "arch": first("arch"),
        "hostname": first("hostname"),
        "uptime": first("uptime"),
        "cpus": _int(sections.get("cpus", [])),
        "mem_total": _int(sections.get("mem", []), 0),
        "mem_avail": _int(sections.get("mem", []), 1),
        "disk_total": _int(sections.get("disk", []), 0),
        "disk_avail": _int(sections.get("disk", []), 1),
        "ips": [" ".join(l.split()[2:]) for l in sections.get("ip", []) if len(l.split()) > 2],
        "packages": len(installed) if "installed" in sections else None,
        "installed": installed,
        "services": (services := _services(sections.get("services", []), sections.get("service_files", []))),
        "services_failed": sum(s["active"] == "failed" for s in services) if services is not None else None,
        "pkg_manager": "dnf" if "rpm_updates" in sections else "apt" if "upgradable" in sections else None,
        "upgradable": upgradable or [],
        "updates": len(upgradable) if upgradable is not None else None,
        "security_updates": sum(u["security"] for u in upgradable) if upgradable is not None else None,
        "held": sections.get("held", []) + [l.split(":", 1)[1].strip() if l.startswith("Package name:") else _rpm_name(l)
                                            for l in sections.get("rpm_held", [])
                                            if not l.startswith(("!", "#")) and ("-" in l or l.startswith("Package name:"))],
        "reboot_required": bool(reasons),
        "reboot_reasons": reasons,
        "reboot_pkgs": reboot_pkgs,
        "services_restart": [l.split(": ", 1)[1] for l in sections.get("needrestart", [])
                             if l.startswith("NEEDRESTART-SVC: ")]
                            + [l for l in sections.get("rpm_services", []) if l.endswith(".service")],
    }
