"""Shell snippet that collects device facts, and its parser."""
import base64
import hashlib
import re
import shlex
import time

# Run a command as a user without PAM, so locked/expired accounts work too. File work in home directories
# runs as the owner, so root never follows a symlink planted there (e.g. authorized_keys -> /etc/shadow).
_ASU = r"""asu() { _u=$1; shift; setpriv --reuid="$(id -u "$_u")" --regid="$(id -g "$_u")" --init-groups -- "$@"; }"""
# Local accounts: root plus uid >= 1000 (not nobody). Only the first char of the password hash leaves the host.
ACCOUNTS = _ASU + r"""
awk -F: '$3==0 || ($3>=1000 && $3!=65534) {print $1":"$3":"$6":"$7}' /etc/passwd | while IFS=: read -r u uid h sh; do
  pw=$(awk -F: -v u="$u" '$1==u {print substr($2,1,1)":"$8}' /etc/shadow 2>/dev/null)
  printf 'u\t%s\t%s\t%s\t%s\t%s\t%s\n' "$u" "$uid" "$h" "$sh" "$pw" "$(id -nG "$u" 2>/dev/null)"
  asu "$u" cat "$h/.ssh/authorized_keys" 2>/dev/null | grep -v '^[[:space:]]*\(#\|$\)' | sed 's/^/k\t/'
done"""

SCRIPT = (r"""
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
echo "==accounts=="
""" + ACCOUNTS + r"""
if command -v apt-get >/dev/null 2>&1; then
echo "==installed=="  # only really installed packages, not removed ones whose config files remain (rc)
dpkg-query -W -f '${Status}\t${Package}\t${Version}\t${Architecture}\t${Installed-Size}\t${binary:Summary}\t${source:Package}\t${source:Version}\n' 2>/dev/null | awk -F'\t' '$1 ~ / installed$/' | cut -f2-
inst=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep '^Inst ')
echo "==upgradable=="; [ -n "$inst" ] && printf '%s\n' "$inst"
echo "==cves=="
# CVEs fixed by each security update: changelog entries newer than the installed version (once per source package)
printf '%s\n' "$inst" | awk '/^Inst / && tolower($0) ~ /security/ {print $2}' | while read -r p; do
  s=$(dpkg-query -W -f '${source:Package}' "$p" 2>/dev/null); s=${s:-$p}; printf 'p\t%s\t%s\n' "$p" "$s"
  case " $seen " in *" $s "*) continue;; esac; seen="$seen $s"
  v=$(dpkg-query -W -f '${source:Version}' "$p" 2>/dev/null)
  timeout 20 apt-get changelog "$p" 2>/dev/null | awk -v v="$v" '/^[^ ]/ && index($0, " (" v ")") {f=1; exit} {b=b $0 "\n"} END {if (f) printf "%s", b}' |
    grep -o 'CVE-[0-9]\{4\}-[0-9]\{4,\}' | sort -u | sed "s/^/c\t$s\t/"
  [ "${PIPESTATUS[0]}" = 124 ] && break  # changelog server unreachable: don't wait 20 s per package
done
echo "==held=="; apt-mark showhold 2>/dev/null
# installed versions no repository offers any more ("local"); without package lists every package would count
ls /var/lib/apt/lists/*_Packages* >/dev/null 2>&1 && { echo "==obsolete=="
  apt list --installed 2>/dev/null | awk -F'[/ ]' '/\[installed,local\]/ {print $1"\t"$3"\t"$4}'; }
echo "==reboot=="; [ -f /var/run/reboot-required ] && echo yes || echo no
echo "==reboot_pkgs=="; cat /var/run/reboot-required.pkgs 2>/dev/null
echo "==needrestart=="; command -v needrestart >/dev/null && needrestart -b 2>/dev/null
elif command -v dnf >/dev/null 2>&1; then
export LC_ALL=C
echo "==installed=="; rpm -qa --qf '%{NAME}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SIZE}\t%{SUMMARY}\t%{SOURCERPM}\n' 2>/dev/null | grep -v '^gpg-pubkey' | awk -F'\t' -v OFS='\t' '{$4=int($4/1024)}1'
echo "==rpm_updates=="; dnf -q check-update 2>/dev/null; echo "rc=$?"
echo "==rpm_security=="; dnf -q updateinfo list --security 2>/dev/null
echo "==rpm_cves=="; dnf -q updateinfo list --security --with-cve 2>/dev/null
echo "==rpm_held=="; dnf -q versionlock list 2>/dev/null
echo "==obsolete=="; dnf -q repoquery --extras --qf $'%{name}\t%{evr}\t%{arch}\n' 2>/dev/null | grep -v '^gpg-pubkey'
echo "==rpm_reboot=="; dnf -q needs-restarting -r 2>/dev/null
echo "==rpm_services=="; dnf -q needs-restarting -s 2>/dev/null
fi
true
""").strip()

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
    if int(ea or 0) != int(eb or 0):  # "0:1.0" == "1.0"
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


USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
KEY_TYPE_RE = re.compile(r"^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp(256|384|521)|"
                         r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)$")
BLOB_RE = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")
ACCOUNT_OPS = {"add": "Benutzer anlegen", "delete": "Benutzer löschen", "lock": "Benutzer sperren",
               "unlock": "Benutzer entsperren", "sudo": "Admin-Rechte geben", "nosudo": "Admin-Rechte entziehen",
               "addkey": "SSH-Schlüssel hinzufügen", "delkey": "SSH-Schlüssel entfernen"}
_ADMIN_GROUP = 'g=sudo; getent group sudo >/dev/null || g=wheel; '
_NOT_ROOT = 'if [ "$(id -u {u})" = 0 ]; then echo "root kann nicht gesperrt oder gelöscht werden."; exit 1; fi; '
# $1 home, $2 key blob, $3 key line; runs as the account owner via asu.
_ADDKEY = ('h=$(getent passwd {u} | cut -d: -f6); [ -d "$h" ] || {{ echo "Kein Home-Verzeichnis."; exit 1; }}; '
           "asu {u} sh -c 'umask 077; mkdir -p \"$1/.ssh\" && f=\"$1/.ssh/authorized_keys\" && "
           "if grep -qF -- \"$2\" \"$f\" 2>/dev/null; then echo \"Schlüssel ist schon eingetragen.\"; else "
           "{{ [ -s \"$f\" ] && [ -n \"$(tail -c1 \"$f\")\" ] && echo >> \"$f\"; true; }} && "
           "printf \"%s\\n\" \"$3\" >> \"$f\" && echo \"Schlüssel eingetragen.\"; fi' sh \"$h\" {blob} {key} && "
           '{{ command -v restorecon >/dev/null && restorecon -R "$h/.ssh" 2>/dev/null; true; }}')
_DELKEY = ('h=$(getent passwd {u} | cut -d: -f6); '
           "asu {u} sh -c 'f=\"$1/.ssh/authorized_keys\"; grep -qF -- \"$2\" \"$f\" 2>/dev/null || "
           "{{ echo \"Schlüssel nicht gefunden.\"; exit 1; }}; {{ grep -vF -- \"$2\" \"$f\" || true; }} > \"$f.rp-tmp\" && "
           "cat \"$f.rp-tmp\" > \"$f\" && rm -f \"$f.rp-tmp\" && echo \"Schlüssel entfernt.\"' sh \"$h\" {blob}")


def parse_key(line: str) -> dict | None:
    """authorized_keys line -> {type, blob, comment, options, fp}; options are only kept for display."""
    t = line.split()
    for i in range(len(t) - 1):
        if KEY_TYPE_RE.match(t[i]) and BLOB_RE.match(t[i + 1]):
            try:
                raw = base64.b64decode(t[i + 1], validate=True)
            except ValueError:
                return None
            fp = base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
            return {"type": t[i], "blob": t[i + 1], "comment": " ".join(t[i + 2:]), "options": " ".join(t[:i]),
                    "fp": "SHA256:" + fp}
    return None


def key_line(text: str) -> str | None:
    """Validate a pasted public key (no options, one line) and normalize it, or None."""
    text = text.strip()
    k = parse_key(text) if "\n" not in text and "\r" not in text else None
    if not k or k["options"] or not text.startswith(k["type"]) or not k["comment"].isprintable():
        return None
    raw = base64.b64decode(k["blob"])
    if raw[4:4 + int.from_bytes(raw[:4], "big")].decode(errors="replace") != k["type"]:
        return None  # blob does not belong to the stated key type
    return " ".join(filter(None, (k["type"], k["blob"], k["comment"])))


def account_command(spec: str) -> str | None:
    """'<op> <user> [arg]' -> shell command, or None if invalid. Fixed operations on a validated user name, every
    value shell-quoted, so action.accounts never allows arbitrary commands. Ends with the account list for
    account_state()."""
    op, _, rest = spec.strip().partition(" ")
    user, _, arg = rest.strip().partition(" ")
    arg = arg.strip()
    if op not in ACCOUNT_OPS or not USER_RE.match(user):
        return None
    u = shlex.quote(user)
    key = key_line(arg) if op in ("add", "addkey") and arg else None
    if (op == "addkey" or (op == "add" and arg)) and not key:
        return None
    if op == "delkey" and not BLOB_RE.match(arg):
        return None
    addkey = _ADDKEY.format(u=u, blob=shlex.quote(key.split()[1]), key=shlex.quote(key)) if key else ""
    cmd = {
        "add": f"useradd -m -s /bin/bash {u} && echo 'Benutzer angelegt (ohne Passwort, Anmeldung per SSH-Schlüssel).'"
               + (f" && {addkey}" if key else ""),
        "delete": _NOT_ROOT.format(u=u) + f"userdel {u} && echo 'Benutzer gelöscht, das Home-Verzeichnis bleibt erhalten.'",
        "lock": _NOT_ROOT.format(u=u) + f"usermod -L -e 1 {u} && echo 'Gesperrt (auch für SSH-Schlüssel).'",
        "unlock": f"usermod -e '' {u} && {{ usermod -U {u} 2>/dev/null; echo 'Entsperrt.'; }}",
        "sudo": _ADMIN_GROUP + f'gpasswd -a {u} "$g"',
        "nosudo": _ADMIN_GROUP + f'gpasswd -d {u} "$g"',
        "addkey": addkey,
        "delkey": _DELKEY.format(u=u, blob=shlex.quote(arg)),
    }[op]
    return f"# {ACCOUNT_OPS[op]}: {user}\n{_ASU}\n( {cmd} ); rc=$?\necho ==acct==\n{ACCOUNTS}\nexit $rc"


def _accounts(lines) -> list:
    accounts = []
    for line in lines:
        t = line.split("\t")
        if t[0] == "u" and len(t) >= 5:
            t += [""] * (7 - len(t))
            pw, _, expire = t[5].partition(":")
            groups = t[6].split()
            accounts.append({"name": t[1], "uid": int(t[2]) if t[2].isdigit() else None, "home": t[3], "shell": t[4],
                             "password": "none" if pw in ("", "*") else "locked" if pw == "!" else "set",
                             "locked": expire.isdigit() and int(expire) * 86400 <= time.time(),
                             "admin": bool({"sudo", "wheel"} & set(groups)), "groups": groups, "keys": []})
        elif t[0] == "k" and accounts and (k := parse_key(line[2:])):
            accounts[-1]["keys"].append(k)
    return accounts


def account_state(output: str) -> list | None:
    """Parse the account list that account_command() prints last."""
    lines = output.replace("\r", "").split("\n")
    idx = [i for i, l in enumerate(lines) if l.strip() == "==acct=="]
    return _accounts([l.strip() for l in lines[idx[-1] + 1:] if l.strip()]) if idx else None


SEVERITY = ["Critical", "Important", "Moderate", "Low"]  # Red Hat ratings, most severe first


def _attach_cves(upgradable: list, sections: dict):
    """Set u["cves"] (sorted ids) and, where the distro rates it (dnf), u["severity"] on each update."""
    cves: dict[str, set] = {}
    sevs: dict[str, set] = {}
    src: dict[str, str] = {}
    for line in sections.get("cves", []):  # apt: "p <pkg> <source>" and "c <source> <CVE>"
        t = line.split("\t")
        if len(t) == 3 and t[0] == "p":
            src[t[1]] = t[2]
        elif len(t) == 3 and t[0] == "c":
            cves.setdefault(t[1], set()).add(t[2])
    for line in sections.get("rpm_cves", []):  # dnf: "CVE-2024-0727 Moderate/Sec. openssl-1:3.0.7-27.el9.x86_64"
        t = line.split()
        if len(t) == 3 and t[0].startswith("CVE-"):
            name = _rpm_name(t[2])
            cves.setdefault(name, set()).add(t[0])
            if (sev := t[1].split("/")[0]) in SEVERITY:
                sevs.setdefault(name, set()).add(sev)
    for u in upgradable:
        key = src.get(u["name"], u["name"])
        u["cves"] = sorted(cves.get(key, ()), key=lambda c: [int(x) for x in c.split("-")[1:]], reverse=True)
        if key in sevs:
            u["severity"] = min(sevs[key], key=SEVERITY.index)


def package_changes(old: dict, new: list) -> list[tuple]:
    """(name, arch, old_version, new_version) per changed package; None = not installed before/after.
    `old` maps (name, arch) -> version from the stored list, `new` is the parsed "installed" list."""
    now = {(p["name"], p["arch"]): p["version"] for p in new}
    return sorted((name, arch, old.get((name, arch)), now.get((name, arch)))
                  for name, arch in old.keys() | now.keys() if old.get((name, arch)) != now.get((name, arch)))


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
            parts += [""] * (7 - len(parts))
            installed.append({"name": parts[0], "version": parts[1], "arch": parts[2],
                              "size_kb": int(parts[3]) if parts[3].isdigit() else None, "summary": parts[4],
                              "source": parts[5], "source_version": parts[6]})
            if parts[5].endswith(".src.rpm"):  # rpm: name-version-release.src.rpm
                src = parts[5][:-8].rsplit("-", 2)
                installed[-1].update(source=src[0], source_version="-".join(src[1:]))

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
    _attach_cves(upgradable or [], sections)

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
        "os_codename": osr.get("VERSION_CODENAME"),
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
        "accounts": _accounts(sections["accounts"]) if "accounts" in sections else None,
        "pkg_manager": "dnf" if "rpm_updates" in sections else "apt" if "upgradable" in sections else None,
        "upgradable": upgradable or [],
        "updates": len(upgradable) if upgradable is not None else None,
        "security_updates": sum(u["security"] for u in upgradable) if upgradable is not None else None,
        # installed packages (versions) no configured repository offers any more; None = not collected
        "obsolete": [dict(zip(("name", "version", "arch"), l.split("\t"))) for l in sections["obsolete"]
                     if l.count("\t") == 2] if "obsolete" in sections else None,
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
