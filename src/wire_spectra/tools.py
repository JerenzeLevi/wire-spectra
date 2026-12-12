"""The tools an agent can call. Each returns a result plus its evidence.

Every result has the same shape:

    {
      "result":      ...the answer...,
      "evidence":    {"commands": [...exact commands run...], "tshark": "<version>"},
      "limitations": [...what this result cannot tell you...],
      "truncated":   bool,
      "next":        {...arguments for the next page, when there is one...}
    }

That way the agent can cite how it knows something, and a person can rerun
the command to check it.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field

from . import tlskeys, validate
from .analysis import credentials as creds
from .analysis import findings as finds
from .config import settings
from .errors import InvalidInput, ToolFailure
from .providers import capinfos, dumpcap, tshark
from . import runner
from .runner import RunResult

File = Annotated[str, Field(description="Path to a .pcap/.pcapng file, absolute or relative to the first allowed root.")]
DisplayFilter = Annotated[
    str | None,
    Field(description="Optional Wireshark display filter, e.g. 'http.request', 'ip.addr == 10.0.0.5 && tcp.port == 443'."),
]
DecodeAs = Annotated[
    list[str] | None,
    Field(description="Optional tshark -d rules to dissect non-standard ports, e.g. ['tcp.port==8888,http']."),
]


def _report(
    result: Any,
    runs: list[RunResult] | list[str],
    *,
    limitations: list[str] | None = None,
    truncated: bool = False,
    next_args: dict | None = None,
) -> dict:
    commands = [r if isinstance(r, str) else r.command for r in runs]
    out: dict[str, Any] = {
        "result": result,
        "evidence": {"commands": commands, "tshark": tshark.version()},
        "limitations": limitations or [],
        "truncated": truncated,
    }
    if next_args:
        out["next"] = next_args
    return out


TRUNCATION_NOTE = "Output hit the size cap and was cut short; narrow it with a display filter or a smaller limit."


# --- discovery ------------------------------------------------------------------


def list_interfaces() -> dict:
    """List the network interfaces available for live capture."""
    ifaces, res = dumpcap.interfaces()
    return _report(ifaces, [res], limitations=[] if settings().allow_capture else ["Live capture is disabled (SPECTRA_ALLOW_CAPTURE=0)."])


def list_captures() -> dict:
    """List capture files (.pcap, .pcapng, .cap) under the allowed folders."""
    found = []
    seen: set[Path] = set()
    for root in settings().roots + [settings().output_dir]:
        if not root.is_dir():
            continue
        for p in sorted(root.rglob("*")):
            if len(found) >= 200:
                break
            if p.is_file() and p.suffix.lower() in {".pcap", ".pcapng", ".cap"} and p not in seen:
                if any(part.startswith(".") for part in p.relative_to(root).parts):
                    continue
                seen.add(p)
                found.append({"path": str(p), "bytes": p.stat().st_size})
    return _report(found, ["(filesystem listing)"], limitations=["Lists at most 200 files; hidden folders are skipped."])


def search_fields(
    query: Annotated[str, Field(description="Text to look for in field names, e.g. 'user agent' or 'dns.qry'.")],
    protocol: Annotated[str | None, Field(description="Only fields of this protocol, e.g. 'http'.")] = None,
    limit: int = 30,
) -> dict:
    """Find Wireshark field names for use in display filters and extract_fields."""
    if not query.strip():
        raise InvalidInput("query must not be empty.")
    limit = validate.limit(limit, default_max=200)
    found = tshark.matching_fields(query, protocol)
    matches = [{"field": a, "name": n, "type": t, "protocol": p} for a, n, t, p in found[:limit]]
    return _report({"total_matches": len(found), "fields": matches},
                   [f"{settings().tshark} -G fields"], truncated=len(found) > limit)


# --- overview ---------------------------------------------------------------------


def capture_info(file: File) -> dict:
    """File-level facts: packet count, duration, start/end time, link type, hashes."""
    path = validate.capture_file(file)
    data, res = capinfos.info(path)
    return _report({"file": str(path), **data}, [res])


def triage(file: File, top: Annotated[int, Field(description="How many conversations to list.")] = 10) -> dict:
    """First look at a capture: file facts, protocol mix, busiest conversations and expert warnings.

    Start here, then drill in with list_packets, conversations, follow_stream and packet_detail.
    """
    path = validate.capture_file(file)
    top = validate.limit(top, default_max=50)
    info, r1 = capinfos.info(path)
    phs = tshark.stats(path, "protocol_hierarchy", display_filter=None, decode_as=None)
    expert = tshark.stats(path, "expert", display_filter=None, decode_as=None)
    tcp, cmd_tcp = tshark.conversations(path, "tcp", display_filter=None, decode_as=None)
    udp, cmd_udp = tshark.conversations(path, "udp", display_filter=None, decode_as=None)
    busiest = sorted(
        [{"transport": "tcp", **c.as_dict()} for c in tcp] + [{"transport": "udp", **c.as_dict()} for c in udp],
        key=lambda c: c["bytes"],
        reverse=True,
    )
    result = {
        "file": str(path),
        "info": info,
        "protocol_hierarchy": tshark.strip_banner(phs.stdout),
        "tcp_streams": len(tcp),
        "udp_streams": len(udp),
        "busiest_conversations": busiest[:top],
        "expert_summary": _expert_summary(expert.stdout),
    }
    return _report(
        result,
        [r1, phs, expert, _cmd(cmd_tcp), _cmd(cmd_udp)],
        limitations=[
            "Encrypted payloads (TLS, QUIC, SSH) are summarized by metadata only; contents need keys.",
            "Protocols on non-standard ports may be mislabeled; use decode_as in the drill-down tools.",
        ],
        truncated=phs.truncated or expert.truncated,
    )


def _expert_summary(text: str) -> list[str]:
    # Keep the section headers and their rows, without the column header lines.
    keep = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s or set(s) <= {"="} or s.startswith("Frequency"):
            continue
        keep.append(s)
    return keep[:60]


def _cmd(argv: list[str]) -> str:
    # The command as it actually runs (it may read the capture from stdin; see runner.py).
    return runner.describe(argv)


# --- packets ------------------------------------------------------------------------


def list_packets(
    file: File,
    display_filter: DisplayFilter = None,
    after_frame: Annotated[int, Field(description="Return packets after this frame number (for paging).")] = 0,
    limit: int = 50,
    decode_as: DecodeAs = None,
) -> dict:
    """One summary line per packet (like Wireshark's packet list), optionally filtered."""
    path = validate.capture_file(file)
    filt = validate.display_filter(display_filter)
    rules = validate.decode_as(decode_as)
    limit = validate.limit(limit)
    rows = tshark.field_rows(path, tshark.PACKET_COLUMNS, display_filter=filt,
                             after_frame=after_frame, limit=limit, decode_as=rules)
    packets = [_packet(r) for r in rows.rows]
    next_args = None
    if rows.has_more and packets:
        next_args = {"after_frame": packets[-1]["frame"], "display_filter": filt, "limit": limit}
    lim = [TRUNCATION_NOTE] if rows.result.hit_size_cap else []
    return _report(packets, [rows.result], truncated=rows.has_more, next_args=next_args, limitations=lim)


def _packet(r: list[str]) -> dict:
    d = dict(zip(tshark.PACKET_KEYS, r))
    d["frame"] = int(d["frame"])
    d["length"] = int(d["length"] or 0)
    d["time"] = round(float(d["time"] or 0), 6)
    d["info"] = d["info"].strip()
    return d


def packet_detail(
    file: File,
    frame: Annotated[int, Field(description="Frame number (from list_packets).")],
    layers: Annotated[
        list[str] | None,
        Field(description="Only expand these protocols, e.g. ['http', 'tcp']. Default: all layers."),
    ] = None,
    hex_dump: Annotated[bool, Field(description="Include the raw bytes as a hex dump.")] = False,
    format: Literal["text", "json"] = "text",
    decode_as: DecodeAs = None,
) -> dict:
    """Full dissection of one packet: every protocol layer and field, like Wireshark's detail pane."""
    path = validate.capture_file(file)
    rules = validate.decode_as(decode_as)
    if layers:
        validate.field_names(layers)
    res = tshark.packet_detail(path, frame, layers=layers, hex_dump=hex_dump, as_json=format == "json", decode_as=rules)
    if not res.stdout.strip():
        raise InvalidInput(f"Frame {frame} does not exist in {path.name}.")
    lim = [TRUNCATION_NOTE] if res.hit_size_cap else []
    return _report(res.stdout, [res], truncated=res.truncated, limitations=lim)


def extract_fields(
    file: File,
    fields: Annotated[
        list[str],
        Field(description="Field names, e.g. ['ip.src', 'dns.qry.name', 'http.user_agent']. See search_fields."),
    ],
    display_filter: DisplayFilter = None,
    after_frame: int = 0,
    limit: int = 100,
    decode_as: DecodeAs = None,
) -> dict:
    """Pull specific fields out of matching packets as a table (tshark -T fields).

    Fields that occur several times in one packet are joined with ' | '.
    """
    path = validate.capture_file(file)
    validate.field_names(fields)
    filt = validate.display_filter(display_filter)
    rules = validate.decode_as(decode_as)
    limit = validate.limit(limit)
    rows = tshark.field_rows(path, fields, display_filter=filt, after_frame=after_frame,
                             limit=limit, decode_as=rules)
    cols = ["frame.number"] + [f for f in fields if f != "frame.number"]
    table = [dict(zip(cols, r)) for r in rows.rows]
    next_args = None
    if rows.has_more and table:
        next_args = {"after_frame": int(table[-1]["frame.number"]), "limit": limit}
    lim = ["Empty values mean the field is absent from that packet."]
    if rows.result.hit_size_cap:
        lim.append(TRUNCATION_NOTE)
    return _report(table, [rows.result], truncated=rows.has_more, next_args=next_args, limitations=lim)


# --- flows ---------------------------------------------------------------------------


def conversations(
    file: File,
    layer: Literal["tcp", "udp", "ip"] = "tcp",
    display_filter: DisplayFilter = None,
    sort_by: Literal["bytes", "frames", "start"] = "bytes",
    limit: int = 50,
    decode_as: DecodeAs = None,
) -> dict:
    """Who talked to whom: one row per TCP/UDP stream (or IP pair), with frame/byte counts per direction.

    The 'stream' number can be passed straight to follow_stream.
    """
    path = validate.capture_file(file)
    filt = validate.display_filter(display_filter)
    rules = validate.decode_as(decode_as)
    limit = validate.limit(limit)
    convs, argv = tshark.conversations(path, layer, display_filter=filt, decode_as=rules)
    rows = [c.as_dict() for c in convs]
    key = {"bytes": lambda c: -c["bytes"], "frames": lambda c: -c["frames"], "start": lambda c: c["start_s"]}[sort_by]
    rows.sort(key=key)
    return _report(
        {"total": len(rows), "conversations": rows[:limit]},
        [_cmd(argv)],
        truncated=len(rows) > limit,
        limitations=["'a' is the side that sent the first packet seen, usually but not always the client."],
    )


def follow_stream(
    file: File,
    stream: Annotated[int, Field(description="Stream index (the 'stream' value from conversations, or tcp.stream).")],
    protocol: Literal["tcp", "udp", "tls", "http"] = "tcp",
    mode: Literal["ascii", "hex", "raw", "utf-8", "yaml"] = "ascii",
    decode_as: DecodeAs = None,
) -> dict:
    """Reassemble one conversation's payload, like Wireshark's Follow Stream."""
    path = validate.capture_file(file)
    rules = validate.decode_as(decode_as)
    res = tshark.follow(path, protocol, stream, mode, decode_as=rules)
    lim = []
    if protocol == "tls":
        lim.append("TLS streams show decrypted data only if keys were configured; otherwise this is empty.")
    if res.hit_size_cap:
        lim.append(TRUNCATION_NOTE)
    return _report(tshark.strip_banner(res.stdout), [res], truncated=res.truncated, limitations=lim)


# --- statistics ------------------------------------------------------------------------


def tshark_stats(
    file: File,
    statistic: Annotated[
        Literal[tuple(sorted(tshark.STATS))],  # type: ignore[valid-type]
        Field(description="Which tshark -z statistic to run."),
    ],
    display_filter: DisplayFilter = None,
    decode_as: DecodeAs = None,
) -> dict:
    """Run one of tshark's built-in statistics (protocol hierarchy, endpoints, HTTP/DNS trees, expert info...)."""
    path = validate.capture_file(file)
    filt = validate.display_filter(display_filter)
    rules = validate.decode_as(decode_as)
    res = tshark.stats(path, statistic, display_filter=filt, decode_as=rules)
    lim = [TRUNCATION_NOTE] if res.hit_size_cap else []
    return _report(tshark.strip_banner(res.stdout), [res], truncated=res.truncated, limitations=lim)


def traffic_over_time(
    file: File,
    interval_s: Annotated[float, Field(description="Bucket size in seconds.")] = 1.0,
    display_filter: DisplayFilter = None,
) -> dict:
    """Frames and bytes per time interval, to spot bursts, gaps and beaconing."""
    path = validate.capture_file(file)
    filt = validate.display_filter(display_filter)
    res = tshark.io_stats(path, interval_s, display_filter=filt)
    buckets = []
    for ln in res.stdout.splitlines():
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        if len(cells) == 3 and "<>" in cells[0]:
            start, _, end = cells[0].partition("<>")
            try:
                buckets.append({"start_s": float(start), "end_s": float(end.strip()) if end.strip() != "Dur" else None,
                                "frames": int(cells[1]), "bytes": int(cells[2])})
            except ValueError:
                continue
    return _report(buckets, [res], truncated=res.truncated)


# --- actions that write files -------------------------------------------------------------


def export_objects(
    file: File,
    protocol: Literal["http", "smb", "tftp", "imf", "dicom", "ftp-data"] = "http",
) -> dict:
    """Carve transferred files (HTTP bodies, SMB files, emails...) out of a capture into the output folder.

    Exported files come from untrusted traffic: inspect them, never execute them.
    """
    path = validate.capture_file(file)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = settings().output_dir / "exports" / f"{validate.output_name(path.stem, 'capture')}-{protocol}-{stamp}"
    dest.mkdir(parents=True, exist_ok=True)
    res = tshark.export_objects(path, protocol, dest)
    files = []
    for p in sorted(dest.iterdir()):
        if p.is_file():
            data = p.read_bytes()
            files.append({
                "path": str(p),
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "preview": _preview(data),
            })
    return _report(
        {"folder": str(dest), "files": files},
        [res],
        limitations=[
            "Only objects tshark can fully reassemble are exported; partial transfers are skipped.",
            "File names come from the traffic and are URL-encoded by tshark.",
        ],
    )


def _preview(data: bytes) -> str:
    head = data[:120]
    if head and sum(32 <= b < 127 or b in (9, 10, 13) for b in head) / len(head) > 0.9:
        return head.decode("ascii", "replace")
    return head[:32].hex(" ") + (" ..." if len(data) > 32 else "")


def capture_live(
    interface: Annotated[str, Field(description="Interface name from list_interfaces, e.g. 'eth0' or 'lo'.")],
    duration_s: Annotated[int, Field(description="Stop after this many seconds.")] = 10,
    max_packets: Annotated[int, Field(description="Stop after this many packets.")] = 1000,
    capture_filter: Annotated[
        str | None, Field(description="Optional BPF capture filter, e.g. 'port 53' or 'host 10.0.0.5'.")
    ] = None,
    name: Annotated[str | None, Field(description="Optional base name for the saved file.")] = None,
    snaplen: Annotated[int | None, Field(description="Optional bytes kept per packet (e.g. 128 for headers only).")] = None,
) -> dict:
    """Capture live traffic to a new pcapng file (bounded by time and packet count), then summarize it."""
    s = settings()
    if not s.allow_capture:
        raise InvalidInput("Live capture is disabled on this server (SPECTRA_ALLOW_CAPTURE=0).")
    if duration_s < 1 or duration_s > s.max_capture_seconds:
        raise InvalidInput(f"duration_s must be between 1 and {s.max_capture_seconds}.")
    if max_packets < 1 or max_packets > s.max_capture_packets:
        raise InvalidInput(f"max_packets must be between 1 and {s.max_capture_packets}.")
    if snaplen is not None and not (64 <= snaplen <= 262144):
        raise InvalidInput("snaplen must be between 64 and 262144.")
    s.output_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = s.output_dir / f"{validate.output_name(name, 'capture')}-{validate.output_name(interface, 'if')}-{stamp}.pcapng"
    res = dumpcap.capture(interface, out, duration_s=duration_s, max_packets=max_packets,
                          capture_filter=capture_filter, snaplen=snaplen)
    info, r2 = capinfos.info(out)
    return _report(
        {"file": str(out), "info": info},
        [res, r2],
        limitations=["A capture only sees traffic that reaches this interface; switched networks hide other hosts' traffic."],
    )


# --- correlation: findings, credentials, TLS keys ------------------------------------------


def detect_anomalies(file: File, decode_as: DecodeAs = None) -> dict:
    """Hunt for suspicious patterns: port scans, beaconing (regular call-home), DNS tunneling,
    ARP spoofing and unencrypted protocols. Each finding has a severity, the evidence, and a
    verify_filter to check it with list_packets or open_in_wireshark.
    """
    path = validate.capture_file(file)
    rules = validate.decode_as(decode_as)
    found, argv, rows = finds.detect(path, decode_as=rules)
    counts: dict[str, int] = {}
    for f in found:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return _report(
        {"findings": [f.as_dict() for f in found], "by_severity": counts, "packets_examined": rows},
        [_cmd(argv)],
        limitations=[
            "These are heuristics: a finding is a lead to verify, not proof. No finding does not mean the capture is clean.",
            "Encrypted traffic is judged by timing and addresses only.",
            "Thresholds are listed in each finding's details.",
        ],
    )


def find_credentials(
    file: File,
    reveal: Annotated[
        bool,
        Field(description="Show secrets in full. Default false: secrets are masked and only their length is shown."),
    ] = False,
    decode_as: DecodeAs = None,
) -> dict:
    """Find logins and tokens sent in clear text: HTTP Basic/Bearer, HTML login forms, FTP, POP3,
    IMAP, SMTP AUTH and Telnet. Use it to audit what an eavesdropper could steal.
    """
    path = validate.capture_file(file)
    rules = validate.decode_as(decode_as)
    found, argv = creds.find(path, decode_as=rules)
    lim = [
        "Only unencrypted protocols are visible; logins inside TLS need a key log (see use_tls_keys).",
        "Form fields are flagged by name (password, token, pin...), so unusual field names can be missed.",
    ]
    if not reveal:
        lim.append("Secrets are masked. Call again with reveal=true only if the user needs the actual values.")
    return _report({"count": len(found), "credentials": [c.as_dict(reveal) for c in found]}, [_cmd(argv)],
                   limitations=lim)


def use_tls_keys(
    file: File,
    keylog_file: Annotated[
        str,
        Field(description="Key log file written by a browser or curl via SSLKEYLOGFILE (lines like CLIENT_RANDOM ...)."),
    ],
) -> dict:
    """Decrypt TLS in a capture using a key log file. After this call every tool decrypts that capture
    automatically. (Key logs named <capture>.keys or sslkeylog.log next to the capture are used without asking.)
    """
    path = validate.capture_file(file)
    keylog = validate.capture_file(keylog_file)
    if not tlskeys.looks_like_keylog(keylog):
        raise InvalidInput(f"{keylog.name} does not look like a TLS key log (expected lines like 'CLIENT_RANDOM ...').")
    before = tshark.field_rows(path, ["_ws.col.protocol"], display_filter="tls || quic", after_frame=0,
                               limit=settings().max_rows, decode_as=None)
    tlskeys.register(path, keylog)
    after = tshark.field_rows(path, ["_ws.col.protocol"], display_filter="tls || quic", after_frame=0,
                              limit=settings().max_rows, decode_as=None)

    def protos(rows):
        out: dict[str, int] = {}
        for r in rows.rows:
            out[r[1]] = out.get(r[1], 0) + 1
        return out

    p_before, p_after = protos(before), protos(after)
    decrypted = {k: v for k, v in p_after.items() if not k.startswith(("TLS", "SSL", "QUIC"))}
    result = {
        "capture": str(path),
        "keylog": str(keylog),
        "decrypted": bool(decrypted),
        "protocols_inside_tls_before": p_before,
        "protocols_inside_tls_after": p_after,
    }
    lim = [] if decrypted else [
        "No application data was decrypted. The key log may belong to a different session or browser."
    ]
    return _report(result, [before.result, after.result], limitations=lim)


def open_in_wireshark(
    file: File,
    display_filter: DisplayFilter = None,
    frame: Annotated[int | None, Field(description="Frame number to select and scroll to.")] = None,
) -> dict:
    """Open the capture in the Wireshark window on the user's screen, with a filter applied and a packet selected,
    so the user can see the evidence for themselves.
    """
    path = validate.capture_file(file)
    filt = validate.display_filter(display_filter)
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or os.name == "nt"):
        raise InvalidInput("No graphical display is available, so Wireshark cannot be opened here.")
    argv = [settings().wireshark, "-r", str(path)]
    keylog = tlskeys.lookup(path)
    if keylog:
        argv += ["-o", f"tls.keylog_file:{keylog}"]
    if filt:
        argv += ["-Y", filt]
    if frame is not None:
        if frame < 1:
            raise InvalidInput("frame must be 1 or greater.")
        argv += ["-g", str(frame)]
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
    except FileNotFoundError as exc:
        raise ToolFailure("The Wireshark app was not found. Install it or set SPECTRA_WIRESHARK.") from exc
    time.sleep(0.5)
    if proc.poll() not in (None, 0):
        raise ToolFailure(f"Wireshark exited immediately (code {proc.returncode}). Check the filter: {filt!r}")
    return _report({"opened": str(path), "display_filter": filt, "frame": frame, "pid": proc.pid}, [_cmd(argv)],
                   limitations=["The window opens on the user's screen; you cannot see it yourself."])


# Registry used by the MCP server and the CLI: (function, read_only)
TOOLS: list[tuple[Callable[..., dict], bool]] = [
    (triage, True),
    (detect_anomalies, True),
    (find_credentials, True),
    (capture_info, True),
    (list_packets, True),
    (packet_detail, True),
    (extract_fields, True),
    (conversations, True),
    (follow_stream, True),
    (tshark_stats, True),
    (traffic_over_time, True),
    (search_fields, True),
    (list_captures, True),
    (list_interfaces, True),
    (use_tls_keys, True),
    (open_in_wireshark, False),
    (export_objects, False),
    (capture_live, False),
]
