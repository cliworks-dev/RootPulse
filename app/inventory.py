"""Shell snippet that collects device facts, and its parser."""
import re

SCRIPT = r"""
echo "==os=="; cat /etc/os-release 2>/dev/null
echo "==kernel=="; uname -r
echo "==arch=="; uname -m
echo "==hostname=="; hostname
echo "==uptime=="; uptime -p 2>/dev/null
echo "==cpus=="; nproc
echo "==mem=="; free -b 2>/dev/null | awk '/^Mem:/{print $2" "$7}'
echo "==disk=="; df -B1 --output=size,avail / 2>/dev/null | tail -1
echo "==ip=="; ip -brief addr 2>/dev/null | grep -v '^lo '
echo "==packages=="; dpkg-query -f '.\n' -W 2>/dev/null | wc -l
echo "==updates=="; apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep -c '^Inst '
echo "==security=="; apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep '^Inst ' | grep -ci security
echo "==reboot=="; [ -f /var/run/reboot-required ] && echo yes || echo no
true
""".strip()


def _int(lines, idx=0):
    try:
        return int(lines[0].split()[idx])
    except (IndexError, ValueError):
        return None


def parse(text: str) -> dict:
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
    return {
        "os": osr.get("PRETTY_NAME"),
        "os_id": osr.get("ID"),
        "os_version": osr.get("VERSION_ID"),
        "kernel": first("kernel"),
        "arch": first("arch"),
        "hostname": first("hostname"),
        "uptime": first("uptime"),
        "cpus": _int(sections.get("cpus", [])),
        "mem_total": _int(sections.get("mem", []), 0),
        "mem_avail": _int(sections.get("mem", []), 1),
        "disk_total": _int(sections.get("disk", []), 0),
        "disk_avail": _int(sections.get("disk", []), 1),
        "ips": [" ".join(l.split()[2:]) for l in sections.get("ip", []) if len(l.split()) > 2],
        "packages": _int(sections.get("packages", [])),
        "updates": _int(sections.get("updates", [])),
        "security_updates": _int(sections.get("security", [])),
        "reboot_required": first("reboot") == "yes",
    }
