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
        "==kernel==\r\n6.1.0-18-amd64\r\n==arch==\r\nx86_64\r\n==hostname==\r\nweb01\r\n"
        "==uptime==\r\nup 3 days\r\n==cpus==\r\n4\r\n==mem==\r\n8000000000 6000000000\r\n"
        "==disk==\r\n 50000000000 20000000000\r\n==ip==\r\neth0  UP  10.0.0.5/24 fe80::1/64\r\n"
        "==packages==\r\n412\r\n==updates==\r\n7\r\n==security==\r\n2\r\n==reboot==\r\nyes\r\n"
    )
    f = inventory.parse(out)
    assert f["os"] == "Debian GNU/Linux 12 (bookworm)" and f["os_version"] == "12"
    assert f["kernel"] == "6.1.0-18-amd64" and f["hostname"] == "web01"
    assert f["cpus"] == 4 and f["mem_total"] == 8000000000 and f["disk_avail"] == 20000000000
    assert f["ips"] == ["10.0.0.5/24 fe80::1/64"]
    assert (f["packages"], f["updates"], f["security_updates"], f["reboot_required"]) == (412, 7, 2, True)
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


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")
