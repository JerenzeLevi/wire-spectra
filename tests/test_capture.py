"""Live capture on loopback. Skipped when this user cannot capture."""

import socket
import threading
import time

import pytest

from wire_spectra import tools
from wire_spectra.errors import ToolFailure


def _send_udp_later():
    time.sleep(1.5)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(5):
        s.sendto(b"wire-spectra-test", ("127.0.0.1", 15999))
        time.sleep(0.05)


def test_capture_live_loopback():
    try:
        names = {i["name"] for i in tools.list_interfaces()["result"]}
    except ToolFailure as exc:
        pytest.skip(f"cannot list capture interfaces here: {exc}")
    if "lo" not in names:
        pytest.skip("no loopback interface visible to dumpcap")
    threading.Thread(target=_send_udp_later, daemon=True).start()
    try:
        out = tools.capture_live("lo", duration_s=4, max_packets=50, capture_filter="udp port 15999", name="test")
    except ToolFailure as exc:
        pytest.skip(f"live capture not permitted here: {exc}")
    r = out["result"]
    assert r["file"].endswith(".pcapng")
    assert r["info"]["packets"] == 5
    payloads = tools.extract_fields(r["file"], ["data.data"])["result"]
    assert all(p["data.data"] == b"wire-spectra-test".hex() for p in payloads)
