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
echo "==installed=="; dpkg-query -W -f '${Package}\t${Version}\t${Architecture}\t${Installed-Size}\t${binary:Summary}\n' 2>/dev/null
echo "==upgradable=="; apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep '^Inst '
echo "==held=="; apt-mark showhold 2>/dev/null
echo "==reboot=="; [ -f /var/run/reboot-required ] && echo yes || echo no
echo "==reboot_pkgs=="; cat /var/run/reboot-required.pkgs 2>/dev/null
echo "==needrestart=="; command -v needrestart >/dev/null && needrestart -b 2>/dev/null
true
""".strip()

# Inst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])
_INST_RE = re.compile(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (.*?)(?: \[[^\]]*\])?\)")
KSTA = {2: "ABI-kompatibles Kernel-Update ausstehend", 3: "Neue Kernel-Version installiert"}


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

    upgradable = []
    for line in sections.get("upgradable", []):
        m = _INST_RE.match(line)
        if m:
            upgradable.append({"name": m.group(1), "from": m.group(2), "to": m.group(3), "source": m.group(4),
                               "security": "security" in m.group(4).lower()})

    # Why a reboot is needed: flag file (+ package list), running vs. newest installed kernel, needrestart.
    kernel, kernel_latest = first("kernel"), first("kernel_latest")
    nr = dict(l.split(": ", 1) for l in sections.get("needrestart", []) if ": " in l)
    reboot_pkgs = sorted(set(sections.get("reboot_pkgs", [])))
    reasons = []
    if first("reboot") == "yes":
        reasons.append("Das System hat einen Neustart angefordert (/var/run/reboot-required)"
                       + (f", ausgelöst durch: {', '.join(reboot_pkgs)}" if reboot_pkgs else "") + ".")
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
        "upgradable": upgradable,
        "updates": len(upgradable) if "upgradable" in sections else None,
        "security_updates": sum(u["security"] for u in upgradable) if "upgradable" in sections else None,
        "held": sections.get("held", []),
        "reboot_required": bool(reasons),
        "reboot_reasons": reasons,
        "reboot_pkgs": reboot_pkgs,
        "services_restart": [l.split(": ", 1)[1] for l in sections.get("needrestart", [])
                             if l.startswith("NEEDRESTART-SVC: ")],
    }
