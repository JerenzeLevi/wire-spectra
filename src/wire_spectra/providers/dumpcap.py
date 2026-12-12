"""Bridge to dumpcap: list interfaces and run bounded live captures."""

from __future__ import annotations

import re
from pathlib import Path

from ..config import settings
from ..errors import InvalidInput
from ..runner import RunResult, run

_IFACE_RE = re.compile(r"^\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$")


def interfaces() -> tuple[list[dict], RunResult]:
    argv = [settings().dumpcap, "-D"]
    res = run(argv, timeout_s=30, max_bytes=50_000)
    out = []
    for line in res.stdout.splitlines():
        m = _IFACE_RE.match(line)
        if m:
            entry = {"index": int(m.group(1)), "name": m.group(2)}
            if m.group(3):
                entry["description"] = m.group(3)
            out.append(entry)
    return out, res


def capture(
    interface: str,
    output: Path,
    *,
    duration_s: int,
    max_packets: int,
    capture_filter: str | None,
    snaplen: int | None,
) -> RunResult:
    known = {i["name"] for i in interfaces()[0]}
    if interface not in known:
        raise InvalidInput(f"Unknown interface {interface!r}. Available: {', '.join(sorted(known))}.")
    if capture_filter is not None and ("\n" in capture_filter or len(capture_filter) > 1000):
        raise InvalidInput("Capture filter must be a single line under 1000 characters.")
    argv = [
        settings().dumpcap, "-q",
        "-i", interface,
        "-a", f"duration:{duration_s}",
        "-c", str(max_packets),
        "-w", str(output),
    ]
    if snaplen:
        argv += ["-s", str(snaplen)]
    if capture_filter:
        argv += ["-f", capture_filter]
    return run(argv, timeout_s=duration_s + 20, max_bytes=50_000)
