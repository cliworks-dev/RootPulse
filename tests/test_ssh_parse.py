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
        "==held==\r\nnginx\r\n==reboot==\r\nyes\r\n==reboot_pkgs==\r\nlinux-image-6.1.0-21-amd64\r\nlibc6\r\nlibc6\r\n"
        "==needrestart==\r\nNEEDRESTART-VER: 3.6\r\nNEEDRESTART-KCUR: 6.1.0-18-amd64\r\nNEEDRESTART-KEXP: 6.1.0-21-amd64\r\n"
        "NEEDRESTART-KSTA: 3\r\nNEEDRESTART-SVC: ssh.service\r\nNEEDRESTART-SVC: cron.service\r\n"
    )
    f = inventory.parse(out)
    assert f["os"] == "Debian GNU/Linux 12 (bookworm)" and f["os_version"] == "12"
    assert f["kernel"] == "6.1.0-18-amd64" and f["hostname"] == "web01"
    assert f["cpus"] == 4 and f["mem_total"] == 8000000000 and f["disk_avail"] == 20000000000
    assert f["ips"] == ["10.0.0.5/24 fe80::1/64"]
    assert f["installed"][0] == {"name": "bash", "version": "5.2.15-2+b2", "arch": "amd64", "size_kb": 7000,
                                 "summary": "GNU Bourne Again SHell"}
    assert f["packages"] == 2 and f["updates"] == 3 and f["security_updates"] == 1
    assert f["upgradable"][0] == {"name": "libssl3", "from": "3.0.11-1~deb12u1", "to": "3.0.11-1~deb12u2",
                                  "source": "Debian-Security:12/stable-security", "security": True}
    assert f["upgradable"][2]["from"] is None and f["held"] == ["nginx"]
    assert f["reboot_required"] and f["reboot_pkgs"] == ["libc6", "linux-image-6.1.0-21-amd64"]
    assert len(f["reboot_reasons"]) == 2  # flag file + kernel mismatch (needrestart kernel note is redundant then)
    assert "6.1.0-21-amd64" in f["reboot_reasons"][1]
    assert f["services_restart"] == ["ssh.service", "cron.service"]

    clean = inventory.parse("==kernel==\n6.1\n==kernel_latest==\n6.1\n==upgradable==\n==reboot==\nno\n")
    assert clean["updates"] == 0 and not clean["reboot_required"] and clean["reboot_reasons"] == []
    assert inventory.parse("")["updates"] is None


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



def test_image_move():
    assert updater.split_image("ghcr.io/cliworks-dev/rootpulse:latest") == ("ghcr.io/cliworks-dev/rootpulse", "latest")
    assert updater.split_image("ghcr.io/x/rootpulse") == ("ghcr.io/x/rootpulse", "latest")
    assert updater.split_image("localhost:5000/rootpulse") == ("localhost:5000/rootpulse", "latest")
    assert updater.split_image("localhost:5000/rootpulse:0.9.1") == ("localhost:5000/rootpulse", "0.9.1")
    old = "ghcr.io/cliworks-dev/rootpulse"
    assert updater.MOVED_IMAGES[old] == "ghcr.io/cliworks-dev/rootpulse"
    assert updater.REPO == "cliworks-dev/RootPulse"

if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")
