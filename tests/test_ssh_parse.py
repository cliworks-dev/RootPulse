import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import inventory  # noqa: E402
from app import selfupdate, updater  # noqa: E402
from app.ssh import is_waiting, mask, split_marker  # noqa: E402


def test_split_marker():
    assert split_marker("hello\n__RP_END_0__\r\n") == ("hello\n", "", 0)
    assert split_marker("x__RP_END_100__") == ("x", "", 100)
    # partial markers are held back until the next chunk
    assert split_marker("abc__RP_EN") == ("abc", "__RP_EN", None)
    assert split_marker("abc__RP_END_1") == ("abc", "__RP_END_1", None)
    assert split_marker("abc_") == ("abc", "_", None)
    assert split_marker("plain text\n") == ("plain text\n", "", None)
    # chunked stream reassembles
    text, rest, code = split_marker("out__RP_E")
    text2, _, code2 = split_marker(rest + "ND_2__\r\n")
    assert (text, code, text2, code2) == ("out", None, "", 2)


def test_is_waiting():
    assert is_waiting("Do you want to continue? [Y/n] ")
    assert is_waiting("*** sshd_config (Y/I/N/O/D/Z) [default=N] ?")
    assert not is_waiting("Reading package lists... Done\r\n")
    assert not is_waiting("")
    assert not is_waiting("line\n   ")


def test_mask():
    assert mask("pw is s3cret!", ["s3cret!", ""]) == "pw is ***"


def test_inventory_parse():
    out = (
        "==os==\r\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\r\nID=debian\r\nVERSION_ID=\"12\"\r\n"
        "==kernel==\r\n6.1.0-18-amd64\r\n==kernel_latest==\r\n6.1.0-21-amd64\r\n==arch==\r\nx86_64\r\n"
        "==hostname==\r\nweb01\r\n==uptime==\r\nup 3 days\r\n==cpus==\r\n4\r\n==mem==\r\n8000000000 6000000000\r\n"
        "==disk==\r\n 50000000000 20000000000\r\n==ip==\r\neth0  UP  10.0.0.5/24 fe80::1/64\r\n"
        "==installed==\r\nbash\t5.2.15-2+b2\tamd64\t7000\tGNU Bourne Again SHell\r\n"
        "libssl3\t3.0.11-1~deb12u1\tamd64\t6000\tSecure Sockets Layer toolkit\r\n"
        "==upgradable==\r\n"
        "Inst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])\r\n"
        "Inst tzdata [2024a-0+deb12u1] (2024b-0+deb12u1 Debian:12.7/stable [all])\r\n"
        "Inst newpkg (1.0-1 Debian:12/stable [amd64])\r\n"
        "==held==\r\nnginx\r\n==obsolete==\r\nlinux-image-5.10.0-9-amd64\t5.10.70-1\tamd64\r\nusage: junk\r\n==reboot==\r\nyes\r\n==reboot_pkgs==\r\nlinux-image-6.1.0-21-amd64\r\nlibc6\r\nlibc6\r\n"
        "==needrestart==\r\nNEEDRESTART-VER: 3.6\r\nNEEDRESTART-KCUR: 6.1.0-18-amd64\r\nNEEDRESTART-KEXP: 6.1.0-21-amd64\r\n"
        "NEEDRESTART-KSTA: 3\r\nNEEDRESTART-SVC: ssh.service\r\nNEEDRESTART-SVC: cron.service\r\n"
    )
    f = inventory.parse(out)
    assert f["os"] == "Debian GNU/Linux 12 (bookworm)" and f["os_version"] == "12"
    assert f["kernel"] == "6.1.0-18-amd64" and f["hostname"] == "web01"
    assert f["cpus"] == 4 and f["mem_total"] == 8000000000 and f["disk_avail"] == 20000000000
    assert f["ips"] == ["10.0.0.5/24 fe80::1/64"]
    assert f["installed"][0] == {"name": "bash", "version": "5.2.15-2+b2", "arch": "amd64", "size_kb": 7000,
                                 "summary": "GNU Bourne Again SHell", "source": "", "source_version": ""}
    assert f["packages"] == 2 and f["updates"] == 3 and f["security_updates"] == 1
    assert f["upgradable"][0] == {"name": "libssl3", "from": "3.0.11-1~deb12u1", "to": "3.0.11-1~deb12u2",
                                  "source": "Debian-Security:12/stable-security", "security": True, "cves": []}
    assert f["upgradable"][2]["from"] is None and f["held"] == ["nginx"]
    assert f["obsolete"] == [{"name": "linux-image-5.10.0-9-amd64", "version": "5.10.70-1", "arch": "amd64"}]
    assert inventory.parse("==os==\nID=debian\n")["obsolete"] is None, "not collected"
    assert f["reboot_required"] and f["reboot_pkgs"] == ["libc6", "linux-image-6.1.0-21-amd64"]
    assert len(f["reboot_reasons"]) == 2  # flag file + kernel mismatch (needrestart kernel note is redundant then)
    assert "6.1.0-21-amd64" in f["reboot_reasons"][1]
    assert f["services_restart"] == ["ssh.service", "cron.service"]

    clean = inventory.parse("==kernel==\n6.1\n==kernel_latest==\n6.1\n==upgradable==\n==reboot==\nno\n")
    assert clean["updates"] == 0 and not clean["reboot_required"] and clean["reboot_reasons"] == []
    assert inventory.parse("")["updates"] is None


def test_inventory_parse_dnf():
    out = "\n".join([
        "==os==", 'PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"', "ID=rocky", 'VERSION_ID="9.4"',
        "==kernel==", "5.14.0-427.13.1.el9_4.x86_64", "==kernel_latest==", "5.14.0-427.16.1.el9_4.x86_64",
        "==installed==",
        "openssl\t1:3.0.7-27.el9\tx86_64\t1712\tUtilities from the general purpose cryptography library with TLS implementation\topenssl-3.0.7-27.el9.src.rpm",
        "kernel\t5.14.0-427.13.1.el9_4\tx86_64\t0\tThe Linux kernel",
        "kernel\t5.14.0-427.16.1.el9_4\tx86_64\t0\tThe Linux kernel",
        "nginx\t1:1.20.1-14.el9_2.1\tx86_64\t48\tA high performance web server",
        "==rpm_updates==",
        "",
        "kernel.x86_64                     5.14.0-427.18.1.el9_4                 baseos",
        "openssl.x86_64                    1:3.0.7-28.el9_4                      baseos",
        "python3-very-long-package-name-that-wraps.noarch",
        "                                  2.1-3.el9                             appstream",
        "Security: kernel-core-5.14.0-427.16.1.el9_4.x86_64 is an installed security update",
        "Security: kernel-core-5.14.0-427.13.1.el9_4.x86_64 is the currently running version",
        "Obsoleting Packages",
        "grub2-tools.x86_64                1:2.06-80.el9                         baseos",
        "    grub2-tools.x86_64            1:2.06-77.el9                         @anaconda",
        "rc=100",
        "==rpm_security==",
        "RLSA-2024:3306 Moderate/Sec.  openssl-1:3.0.7-28.el9_4.x86_64",
        "==rpm_held==", "nginx-1:1.20.1-14.el9_2.1.*",
        "==rpm_reboot==",
        "Core libraries or services have been updated since boot-up:",
        "  * kernel", "  * glibc", "",
        "Reboot is required to fully utilize these updates.",
        "More information: https://access.redhat.com/solutions/27943",
        "==rpm_services==", "sshd.service", "NetworkManager.service",
    ])
    f = inventory.parse(out)
    assert f["os_id"] == "rocky" and f["pkg_manager"] == "dnf"
    assert f["installed"][0] == {"name": "openssl", "version": "1:3.0.7-27.el9", "arch": "x86_64", "size_kb": 1712,
                                 "summary": "Utilities from the general purpose cryptography library with TLS implementation", "source": "openssl",
                                 "source_version": "3.0.7-27.el9"}
    assert [u["name"] for u in f["upgradable"]] == ["kernel", "openssl", "python3-very-long-package-name-that-wraps"]
    assert f["upgradable"][0]["from"] == "5.14.0-427.16.1.el9_4"  # newest installed kernel
    assert f["upgradable"][1] == {"name": "openssl", "from": "1:3.0.7-27.el9", "to": "1:3.0.7-28.el9_4",
                                  "source": "baseos", "security": True, "cves": []}
    assert f["upgradable"][2]["to"] == "2.1-3.el9" and f["upgradable"][2]["from"] is None
    assert f["updates"] == 3 and f["security_updates"] == 1 and f["held"] == ["nginx"]
    assert f["reboot_required"] and f["reboot_pkgs"] == ["glibc", "kernel"]
    assert "needs-restarting" in f["reboot_reasons"][0] and "427.16.1" in f["reboot_reasons"][1]
    assert f["services_restart"] == ["sshd.service", "NetworkManager.service"]

    clean = inventory.parse("==rpm_updates==\nrc=0\n==rpm_reboot==\nReboot should not be necessary.\n")
    assert clean["updates"] == 0 and not clean["reboot_required"]
    offline = inventory.parse("==rpm_updates==\nrc=1\n")
    assert offline["updates"] is None and offline["upgradable"] == []


def test_vercmp():
    lt = lambda a, b: inventory.vercmp(a, b) < 0 and inventory.vercmp(b, a) > 0  # noqa: E731
    assert lt("1.0~rc1", "1.0") and lt("1.0", "1.0-1") and lt("1.9", "1.10") and lt("1:9.9", "2:1.0")
    assert lt("1.0", "1.0a") and lt("1.0a", "1.0.1") and lt("3.0.11-1~deb12u1", "3.0.11-1~deb12u2")
    assert lt("3.0.7-27.el9", "3.0.13") and lt("3.0.11-1~deb12u2", "3.0.13") and lt("3.0.13", "3.0.13-1")
    assert lt("5.14.0-427.13.1.el9_4", "5.14.0-427.16.1.el9_4") and lt("2.36-9+deb12u4", "2.36-9+deb12u10")
    assert inventory.vercmp("1.02", "1.2") == 0 and inventory.vercmp("0:1.0", "1.0") == 0
    assert lt("0:1.0", "2.0") and lt("1.0", "1:0.1")


def test_services():
    f = inventory.parse("\n".join([
        "==services==",
        "cron.service      loaded    active   running Regular background program processing daemon",
        "● nginx.service   loaded    failed   failed  A high performance web server",
        "ghost.service     not-found inactive dead    ghost.service",
        "==service_files==",
        "cron.service      enabled   enabled", "nginx.service enabled enabled", "rsync.service disabled enabled",
        "getty@.service    enabled   enabled", "systemd-journald.service static -",
    ]))
    assert [s["name"] for s in f["services"]] == ["cron.service", "nginx.service", "rsync.service"]
    assert f["services"][1] == {"name": "nginx.service", "description": "A high performance web server",
                                "active": "failed", "sub": "failed", "enabled": "enabled"}
    assert f["services"][2]["active"] == "inactive" and f["services"][2]["enabled"] == "disabled"
    assert f["services_failed"] == 1 and inventory.parse("")["services"] is None

    assert inventory.service_command("restart nginx.service").startswith("systemctl restart nginx.service;")
    for bad in ["restart nginx.service; rm -rf /", "restart nginx", "kill nginx.service", "restart -H.service",
                "restart $(id).service", "restart a b.service", "restart  nginx.service", ""]:
        assert inventory.service_command(bad) is None, bad
    out = ("Job for nginx.service failed.\r\n● nginx.service - A high performance web server\r\n==svc==\r\n"
           "Id=nginx.service\r\nDescription=A high performance web server\r\nActiveState=active\r\n"
           "SubState=running\r\nUnitFileState=enabled\r\n")
    assert inventory.service_state(out) == {"name": "nginx.service", "description": "A high performance web server",
                                            "active": "active", "sub": "running", "enabled": "enabled"}
    assert inventory.service_state("echo ==svc== in the command echo only") is None


def test_update_available():
    updater.latest.clear()
    assert not updater.update_available()
    updater.VERSION = "v1.2.9"
    updater.latest.update(tag="v1.10.0")
    assert updater.update_available()
    updater.latest.update(tag="v1.2.9")
    assert not updater.update_available()
    updater.VERSION = "dev"
    assert updater.update_available()


def test_selfupdate_config_drops_old_image_defaults():
    old_image = {"Env": ["PATH=/usr/bin", "ROOTPULSE_VERSION=v0.1.0"], "Cmd": ["uvicorn"],
                 "Labels": {"org.opencontainers.image.version": "0.1.0"}}
    old = {"Id": "abcdef1234567890", "HostConfig": {"Binds": ["x:/data"]}, "Config": {
        "Hostname": "abcdef123456", "Image": "img", "Cmd": ["uvicorn"],
        "Env": ["PATH=/usr/bin", "ROOTPULSE_VERSION=v0.1.0", "ROOTPULSE_SECRET=s"],
        "Labels": {"org.opencontainers.image.version": "0.1.0", "com.docker.compose.project": "rp"}}}
    cfg = selfupdate.container_config(old, old_image)
    assert cfg["Env"] == ["ROOTPULSE_SECRET=s"]
    assert cfg["Labels"] == {"com.docker.compose.project": "rp"}
    assert "Cmd" not in cfg and "Hostname" not in cfg and cfg["HostConfig"] == {"Binds": ["x:/data"]}



def test_split_image():
    assert updater.split_image("ghcr.io/cliworks-dev/rootpulse:latest") == ("ghcr.io/cliworks-dev/rootpulse", "latest")
    assert updater.split_image("ghcr.io/x/rootpulse") == ("ghcr.io/x/rootpulse", "latest")
    assert updater.split_image("localhost:5000/rootpulse") == ("localhost:5000/rootpulse", "latest")
    assert updater.split_image("localhost:5000/rootpulse:0.9.1") == ("localhost:5000/rootpulse", "0.9.1")
    assert updater.REPO == "cliworks-dev/RootPulse"


def test_accounts():
    import shlex, shutil, subprocess
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    pub = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    blob = pub.split()[1]
    f = inventory.parse("\n".join([
        "==accounts==",
        "u\troot\t0\t/root\t/bin/bash\t$:\t root",
        f"k\t{pub} admin@laptop",
        "u\talice\t1000\t/home/alice\t/bin/bash\t!:1\talice sudo",
        f'k\tfrom="10.0.0.1" {pub}',
        "k\tgarbage line",
        "u\tbob\t1001\t/home/bob\t/usr/sbin/nologin\t*:",
    ]))
    root, alice, bob = f["accounts"]
    assert (root["password"], root["locked"], root["admin"], len(root["keys"])) == ("set", False, False, 1)
    assert root["keys"][0]["comment"] == "admin@laptop" and root["keys"][0]["fp"].startswith("SHA256:")
    assert (alice["password"], alice["locked"], alice["admin"]) == ("locked", True, True)
    assert alice["keys"][0]["options"] == 'from="10.0.0.1"' and alice["keys"][0]["blob"] == blob
    assert (bob["password"], bob["keys"]) == ("none", [])
    assert inventory.parse("==os==\nID=x")["accounts"] is None

    assert inventory.key_line(f"  {pub} me@pc \n") == f"{pub} me@pc"
    for bad in [f'from="x" {pub}', f"{pub}\n{pub}", "ssh-rsa " + blob, pub.replace("ssh-ed25519", "ssh-rsa"),
                f"{pub} a\x07b", "ssh-ed25519 notbase64!!"]:
        assert inventory.key_line(bad) is None, bad

    ok = [f"add alice", f"add alice {pub} x", "delete alice", "lock alice", "unlock alice", "sudo alice",
          "nosudo alice", f"addkey alice {pub}", f"delkey alice {blob}"]
    for spec in ok:
        cmd = inventory.account_command(spec)
        assert cmd and cmd.endswith("exit $rc") and "==acct==" in cmd, spec
        if shutil.which("bash") and sys.platform != "win32":  # on Windows "bash" may be WSL
            assert subprocess.run(["bash", "-n", "-c", cmd]).returncode == 0, spec
    for spec in ["add Alice", "add -o", "add a;id", "rm alice", f"addkey alice {pub}; id", "addkey alice",
                 "delkey alice x'y", "add alice notakey", f"addkey alice $(id) {pub}"]:
        assert inventory.account_command(spec) is None, spec
    assert shlex.quote(f"{pub} my comment; id") in inventory.account_command(f"addkey alice {pub} my comment; id")
    out = "Schlüssel eingetragen.\r\n==acct==\r\nu\talice\t1000\t/home/alice\t/bin/bash\t!:\talice\r\n" \
          f"k\t{pub} c\r\n"
    assert [a["name"] for a in inventory.account_state(out)] == ["alice"]
    assert inventory.account_state("nothing") is None

def test_cves_and_changes():
    apt = ("==upgradable==\n"
           "Inst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])\n"
           "Inst openssl [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])\n"
           "Inst vim [2:9.0-1] (2:9.0-2 Debian:12/stable [amd64])\n"
           "==cves==\np\tlibssl3\topenssl\nc\topenssl\tCVE-2023-5678\nc\topenssl\tCVE-2024-0727\np\topenssl\topenssl\n")
    up = {u["name"]: u for u in inventory.parse(apt)["upgradable"]}
    assert up["libssl3"]["cves"] == up["openssl"]["cves"] == ["CVE-2024-0727", "CVE-2023-5678"]
    assert up["vim"]["cves"] == [] and "severity" not in up["libssl3"]

    rpm = ("==installed==\nopenssl\t1:3.0.7-24.el9\tx86_64\t1\ts\n==rpm_updates==\n"
           "openssl.x86_64  1:3.0.7-27.el9  baseos\nrc=100\n==rpm_security==\n"
           "RLSA-2024:1234 Moderate/Sec. openssl-1:3.0.7-27.el9.x86_64\n==rpm_cves==\n"
           "CVE-2023-5678 Moderate/Sec. openssl-1:3.0.7-27.el9.x86_64\n"
           "CVE-2024-0727 Important/Sec. openssl-1:3.0.7-27.el9.x86_64\n")
    u = inventory.parse(rpm)["upgradable"][0]
    assert u["security"] and u["cves"] == ["CVE-2024-0727", "CVE-2023-5678"] and u["severity"] == "Important"

    old = {("a", "amd64"): "1", ("b", "amd64"): "1", ("c", "all"): "1"}
    new = [{"name": "a", "arch": "amd64", "version": "1"}, {"name": "b", "arch": "amd64", "version": "2"},
           {"name": "d", "arch": "amd64", "version": "1"}]
    assert inventory.package_changes(old, new) == [("b", "amd64", "1", "2"), ("c", "all", "1", None),
                                                   ("d", "amd64", None, "1")]


def test_inventory_script_syntax():
    # .strip() once ate the newline after ACCOUNTS ("doneif ..."); let bash parse the whole script
    import os, shutil, subprocess
    assert "\ndone\nif " in inventory.SCRIPT
    if os.name == "posix" and shutil.which("bash"):
        subprocess.run(["bash", "-n"], input=inventory.SCRIPT, text=True, check=True)

if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")
