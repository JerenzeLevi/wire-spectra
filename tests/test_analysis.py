"""Findings, credentials, TLS decryption and the Wireshark launcher.

threats.pcap and credentials.pcap come from tests/data/make_synthetic.py;
tls.pcap is a real local HTTPS session with its key log in tls.keys.
"""

import os
import shutil
import stat
from pathlib import Path

import pytest

from wire_spectra import tlskeys, tools
from wire_spectra.config import settings
from wire_spectra.errors import InvalidInput

from .conftest import ROOT

DATA = ROOT / "tests" / "data"


@pytest.fixture(autouse=True)
def _forget_keys():
    tlskeys.forget_all()
    yield
    tlskeys.forget_all()


def test_detect_anomalies_finds_each_planted_threat():
    out = tools.detect_anomalies(str(DATA / "threats.pcap"))
    findings = out["result"]["findings"]
    checks = {f["check"] for f in findings}
    assert checks == {"port-scan", "beaconing", "dns-tunneling", "arp-spoofing", "cleartext"}

    scan = next(f for f in findings if f["check"] == "port-scan")
    assert scan["details"]["scanner"] == "203.0.113.66" and scan["details"]["ports_probed"] == 120

    beacons = [f for f in findings if f["check"] == "beaconing"]
    assert len(beacons) == 1  # the irregular "normal browsing" is not flagged
    assert beacons[0]["details"]["destination"] == "198.51.100.99:8443"
    assert 29 < beacons[0]["details"]["interval_s"] < 31

    tunnel = next(f for f in findings if f["check"] == "dns-tunneling")
    assert tunnel["details"]["domain"] == "tunnel.example"  # normal lookups are not flagged

    arp = next(f for f in findings if f["check"] == "arp-spoofing")
    assert arp["details"]["ip"] == "192.0.2.1" and len(arp["details"]["macs"]) == 2

    telnet = next(f for f in findings if f["check"] == "cleartext")
    assert telnet["severity"] == "high" and telnet["details"]["servers"] == ["192.0.2.23:23"]
    assert findings[0]["severity"] == "high"  # sorted by severity


def test_detect_anomalies_verify_filters_are_valid():
    for f in tools.detect_anomalies(str(DATA / "threats.pcap"))["result"]["findings"]:
        rows = tools.list_packets(str(DATA / "threats.pcap"), display_filter=f["verify_filter"], limit=5)["result"]
        assert rows, f"verify_filter matched nothing: {f['verify_filter']}"


def test_find_credentials_masked_by_default():
    out = tools.find_credentials(str(DATA / "credentials.pcap"))["result"]
    got = {(c["protocol"], c["kind"], c.get("username")): c for c in out["credentials"]}
    assert set(got) == {
        ("HTTP", "basic-auth", "alice"),
        ("FTP", "login", "bob"),
        ("POP3", "login", "carol"),
        ("IMAP", "login", "dave"),
        ("HTTP", "form-field:password", "erin"),
        ("HTTP", "bearer-token", None),
    }
    assert all("•" in c["secret"] and "hunter2" not in c["secret"] for c in out["credentials"])
    assert got[("FTP", "login", "bob")]["secret_length"] == 7
    assert got[("HTTP", "basic-auth", "alice")]["host"] == "intranet.example"


def test_find_credentials_reveal():
    out = tools.find_credentials(str(DATA / "credentials.pcap"), reveal=True)["result"]
    secrets = {c.get("username"): c["secret"] for c in out["credentials"]}
    assert secrets["alice"] == "Sup3rSecret!"
    assert secrets["bob"] == "hunter2"
    assert secrets["carol"] == "letmein"
    assert secrets["dave"] == "Passw0rd"  # tshark's own IMAP field would give 'assw0r'
    assert secrets["erin"] == "correct horse"
    telnet = tools.find_credentials(str(DATA / "threats.pcap"), reveal=True)["result"]["credentials"]
    assert [(c["username"], c["secret"]) for c in telnet] == [("root", "toor")]


def test_tls_sidecar_keys_are_used_automatically():
    out = tools.extract_fields(str(DATA / "tls.pcap"), ["http.request.uri"], display_filter="http.request")
    assert [r["http.request.uri"] for r in out["result"]] == ["/secret.json", "/cert.pem"]
    assert "tls.keylog_file" in out["evidence"]["commands"][0]


def test_use_tls_keys_registers_a_keylog():
    work = settings().output_dir / "tls"
    work.mkdir(parents=True)
    cap, keys = work / "session.pcap", work / "browser-keys.txt"
    shutil.copy(DATA / "tls.pcap", cap)
    shutil.copy(DATA / "tls.keys", keys)
    assert tools.list_packets(str(cap), display_filter="http")["result"] == []
    r = tools.use_tls_keys(str(cap), str(keys))["result"]
    assert r["decrypted"] and "HTTP" in r["protocols_inside_tls_after"]
    text = tools.follow_stream(str(cap), 0, protocol="tls")["result"]
    assert '{"flag":"decrypted-ok"}' in text
    with pytest.raises(InvalidInput):
        tools.use_tls_keys(str(cap), str(DATA / "sample.pcap"))


def test_open_in_wireshark_builds_the_right_command(monkeypatch, tmp_path):
    log = tmp_path / "args.txt"
    fake = tmp_path / "fake-wireshark"
    fake.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {log}\n')
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("SPECTRA_WIRESHARK", str(fake))
    monkeypatch.setenv("DISPLAY", ":99")
    from wire_spectra.config import reset_settings
    reset_settings()
    tools.open_in_wireshark(str(DATA / "threats.pcap"), display_filter="telnet", frame=322)
    for _ in range(50):
        if log.exists() and log.read_text():
            break
        import time
        time.sleep(0.05)
    args = log.read_text().split("\n")
    assert args[:2] == ["-r", str(DATA / "threats.pcap")]
    assert ["-Y", "telnet"] == args[2:4] and ["-g", "322"] == args[4:6]


def test_open_in_wireshark_needs_a_display(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    if os.name == "nt":
        pytest.skip("Windows always has a display")
    with pytest.raises(InvalidInput):
        tools.open_in_wireshark(str(DATA / "sample.pcap"))
