import subprocess
import sys

import pytest

import netzy
from netzy import Lab, NetzyError


def test_lab(tmp_path):
    lab = Lab(template="two-routers")
    assert lab.ping("PC1", "PC2")["received"] == 3
    assert "via 10.0.0.2" in lab.run("R1", "show ip route")
    lab.run("R1", "conf t\ninterface loopback 0\nip address 9.9.9.9 255.255.255.255")
    assert "9.9.9.9" in lab.run("R1", "show ip interface brief")
    lab.save(tmp_path / "x.json")
    again = Lab.open(tmp_path / "x.json")
    assert again.dump() == lab.dump() and again.problems == []


def test_build_from_nothing():
    lab = Lab("home")
    lab.add("host", "A", "B")
    lab.add("switch", "S", ports=4)
    lab.link("A", "S")
    lab.link("B", "S:g0/4", latency_ms=5)
    lab.run("A", "ip 10.0.0.1/24")
    lab.run("B", "ip 10.0.0.2/24")
    r = lab.ping("A", "B", count=1, trace=True)
    assert r["received"] == 1 and any(e["kind"] == "learn" for e in r["events"])


def test_errors():
    with pytest.raises(NetzyError):
        Lab().state("nobody")
    lab = Lab(template="vlans")
    with pytest.raises(NetzyError, match="Invalid input"):
        lab.run("SW1", "show nonsense here")


def test_command(tmp_path):
    def nz(*a):
        return subprocess.run([sys.executable, "-m", "netzy", *a], cwd=tmp_path, capture_output=True, text=True, stdin=subprocess.DEVNULL)

    assert netzy.__version__ in nz("version").stdout
    assert nz("new", "two-routers").returncode == 0
    assert "answered in 5 ms" in nz("trace", "PC1", "PC2").stdout
    assert nz("R1", "nonsense").returncode == 1
