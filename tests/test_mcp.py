"""End-to-end: start the real MCP server over stdio and call it like an agent would."""

import json
import os
import sys

import anyio
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from .conftest import ROOT, SAMPLE


async def _session_calls():
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "wire_spectra.cli", "mcp"],
        env={"SPECTRA_ROOTS": str(ROOT), "PATH": os.environ["PATH"]},
        cwd=str(ROOT),
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            listed = await session.list_tools()
            triage = await session.call_tool("triage", {"file": str(SAMPLE), "top": 2})
            packets = await session.call_tool(
                "list_packets", {"file": str(SAMPLE), "display_filter": "dns"}
            )
            bad = await session.call_tool("capture_info", {"file": "/etc/passwd"})
            return init, listed, triage, packets, bad


def _payload(result):
    if result.structured_content:
        return result.structured_content
    return json.loads(result.content[0].text)


def test_mcp_roundtrip():
    init, listed, triage, packets, bad = anyio.run(_session_calls)
    assert init.server_info.name == "wire-spectra"
    names = {t.name for t in listed.tools}
    assert {"triage", "list_packets", "follow_stream", "capture_live"} <= names
    annotations = {t.name: t.annotations for t in listed.tools}
    assert annotations["triage"].read_only_hint is True
    assert annotations["capture_live"].read_only_hint is False

    assert not triage.is_error
    assert _payload(triage)["result"]["info"]["packets"] == 39
    rows = _payload(packets)["result"]
    assert [r["frame"] for r in rows] == [38, 39]

    assert bad.is_error
    assert "outside the allowed folders" in bad.content[0].text
