"""Bridge to capinfos: file-level facts about a capture."""

from __future__ import annotations

import csv
import io
from pathlib import Path

from ..config import settings
from ..runner import RunResult, run

# capinfos -T -M -m prints a CSV header row then one row per file.
_KEEP = {
    "File type": "file_type",
    "File encapsulation": "encapsulation",
    "File time precision": "time_precision",
    "Packet size limit": "snaplen",
    "Number of packets": "packets",
    "File size (bytes)": "file_bytes",
    "Data size (bytes)": "data_bytes",
    "Capture duration (seconds)": "duration_s",
    "Start time": "start_time",
    "End time": "end_time",
    "Data bit rate (bits/sec)": "bit_rate_bps",
    "Average packet size (bytes)": "avg_packet_bytes",
    "Average packet rate (packets/sec)": "packet_rate_pps",
    "SHA256": "sha256",
    "Strict time order": "strict_time_order",
    "Capture hardware": "capture_hardware",
    "Capture oper-sys": "capture_os",
    "Capture application": "capture_application",
    "Capture comment": "capture_comment",
}


def info(capture: Path) -> tuple[dict, RunResult]:
    argv = [settings().capinfos, "-T", "-M", "-m", str(capture)]
    res = run(argv, timeout_s=settings().timeout_s, max_bytes=settings().max_output_bytes)
    rows = list(csv.reader(io.StringIO(res.stdout)))
    data: dict = {}
    if len(rows) >= 2:
        for key, value in zip(rows[0], rows[1]):
            name = _KEEP.get(key.strip())
            if name and value.strip() not in {"", "n/a", "(not set)"}:
                data[name] = _number(value.strip())
    return data, res


def _number(value: str):
    for cast in (int, float):
        try:
            return cast(value)
        except ValueError:
            pass
    return value
