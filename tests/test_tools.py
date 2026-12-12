"""Tool tests against tests/data/sample.pcap.

The sample holds 39 loopback packets: three HTTP requests to 127.0.0.1:18080
(/, /data.txt, /missing) and one DNS query/response for example.com on UDP 15353.
"""

import pytest

from wire_spectra import tools
from wire_spectra.errors import InvalidInput, ToolFailure


def test_triage_overview(sample):
    out = tools.triage(sample)
    r = out["result"]
    assert r["info"]["packets"] == 39
    assert r["tcp_streams"] == 3 and r["udp_streams"] == 1
    assert "http" in r["protocol_hierarchy"]
    assert r["busiest_conversations"][0]["bytes"] >= r["busiest_conversations"][-1]["bytes"]
    assert any("tshark" in c for c in out["evidence"]["commands"])
    assert out["limitations"]


def test_list_packets_paging(sample):
    first = tools.list_packets(sample, display_filter="http", limit=2)
    assert [p["frame"] for p in first["result"]] == [4, 8]
    assert first["truncated"] and first["next"]["after_frame"] == 8
    assert first["limitations"] == []  # paging is not a size-cap truncation
    second = tools.list_packets(sample, display_filter="http", after_frame=8, limit=10)
    frames = [p["frame"] for p in second["result"]]
    assert len(frames) == 4 and min(frames) > 8
    assert not second["truncated"] and "next" not in second


def test_extract_fields_dns(sample):
    rows = tools.extract_fields(sample, ["dns.qry.name", "dns.a"], display_filter="dns")["result"]
    assert [r["dns.qry.name"] for r in rows] == ["example.com", "example.com"]
    assert rows[1]["dns.a"] == "93.184.216.34"


def test_extract_fields_http_uris(sample):
    rows = tools.extract_fields(sample, ["http.request.uri"], display_filter="http.request")["result"]
    assert [r["http.request.uri"] for r in rows] == ["/", "/data.txt", "/missing"]


def test_conversations_link_to_follow_stream(sample):
    convs = tools.conversations(sample, layer="tcp", sort_by="start")["result"]["conversations"]
    assert [c["stream"] for c in convs] == [0, 1, 2]
    assert convs[0]["server_names"] == ["127.0.0.1:18080"]  # from the HTTP Host header
    text = tools.follow_stream(sample, stream=convs[1]["stream"])["result"]
    assert "GET /data.txt" in text and "secret=1" in text


def test_conversations_ip_layer(sample):
    convs = tools.conversations(sample, layer="ip")["result"]
    assert convs["total"] == 1 and convs["conversations"][0]["frames"] == 39


def test_packet_detail_text_and_json(sample):
    text = tools.packet_detail(sample, 4, layers=["http"])["result"]
    assert "Request URI: /" in text
    js = tools.packet_detail(sample, 4, format="json", layers=["http"])["result"]
    assert '"http"' in js
    with pytest.raises(InvalidInput):
        tools.packet_detail(sample, 999)


def test_stats_and_io(sample):
    assert "/data.txt" in tools.tshark_stats(sample, "http_requests")["result"]
    filtered = tools.tshark_stats(sample, "protocol_hierarchy", display_filter="udp")["result"]
    assert "dns" in filtered and "http" not in filtered
    buckets = tools.traffic_over_time(sample, interval_s=0.01)["result"]
    assert sum(b["frames"] for b in buckets) == 39


def test_decode_as_rule(sample):
    rows = tools.list_packets(sample, display_filter="dns", decode_as=["udp.port==15353,dns"])["result"]
    assert len(rows) == 2


def test_search_fields_ranks_exact_names():
    fields = tools.search_fields("dns.qry.name")["result"]["fields"]
    assert fields[0]["field"] == "dns.qry.name"


def test_export_objects(sample):
    out = tools.export_objects(sample)["result"]
    by_size = {f["bytes"]: f for f in out["files"]}
    assert by_size[9]["preview"] == "secret=1\n"
    assert all(len(f["sha256"]) == 64 for f in out["files"])


def test_list_captures_finds_sample(sample):
    assert any(c["path"] == sample for c in tools.list_captures()["result"])


@pytest.mark.parametrize(
    "call",
    [
        lambda s: tools.capture_info("/etc/passwd"),
        lambda s: tools.capture_info("does-not-exist.pcap"),
        lambda s: tools.extract_fields(s, ["ip.src; rm -rf /"]),
        lambda s: tools.list_packets(s, decode_as=["--foo"]),
        lambda s: tools.list_packets(s, display_filter="a\nb"),
        lambda s: tools.follow_stream(s, stream=-1),
        lambda s: tools.capture_live("not-an-interface"),
        lambda s: tools.capture_live("lo", duration_s=100000),
    ],
)
def test_rejected_inputs(sample, call):
    with pytest.raises(InvalidInput):
        call(sample)


def test_bad_display_filter_reports_tshark_error(sample):
    with pytest.raises(ToolFailure, match="unexpected"):
        tools.list_packets(sample, display_filter="tcp.port ==")
