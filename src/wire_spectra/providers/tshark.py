"""Bridge to tshark: builds argument lists and parses tshark's output."""

from __future__ import annotations

import functools
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .. import tlskeys
from ..config import settings
from ..errors import InvalidInput
from ..runner import RunResult, run, stream_lines

PACKET_COLUMNS = [
    "frame.number",
    "frame.time_relative",
    "_ws.col.def_src",
    "_ws.col.def_dst",
    "_ws.col.protocol",
    "frame.len",
    "_ws.col.info",
]
PACKET_KEYS = ["frame", "time", "src", "dst", "protocol", "length", "info"]

FOLLOW_PROTOCOLS = {"tcp", "udp", "tls", "http"}
FOLLOW_MODES = {"ascii", "hex", "raw", "utf-8", "yaml"}

# Statistics exposed through tshark_stats: name -> (-z template, accepts a filter)
STATS = {
    "protocol_hierarchy": ("io,phs", True),
    "expert": ("expert", True),
    "endpoints_eth": ("endpoints,eth", True),
    "endpoints_ip": ("endpoints,ip", True),
    "endpoints_ipv6": ("endpoints,ipv6", True),
    "endpoints_tcp": ("endpoints,tcp", True),
    "endpoints_udp": ("endpoints,udp", True),
    "conv_eth": ("conv,eth", True),
    "conv_ip": ("conv,ip", True),
    "conv_ipv6": ("conv,ipv6", True),
    "conv_tcp": ("conv,tcp", True),
    "conv_udp": ("conv,udp", True),
    "http_tree": ("http,tree", True),
    "http_requests": ("http_req,tree", True),
    "http_server_addresses": ("http_srv,tree", True),
    "dns_tree": ("dns,tree", True),
    "ip_hosts": ("ip_hosts,tree", True),
    "ip_protocol_types": ("ptype,tree", True),
    "packet_lengths": ("plen,tree", True),
    "smb_srt": ("smb2,srt", True),
}


def base_args(capture: Path, decode_as: list[str] | None = None) -> list[str]:
    # -n: never do DNS or other name lookups (faster, and nothing leaves the machine).
    args = [settings().tshark, "-r", str(capture), "-n"]
    keylog = tlskeys.lookup(capture)
    if keylog:
        args += ["-o", f"tls.keylog_file:{keylog}"]
    for rule in decode_as or []:
        args += ["-d", rule]
    return args


def _combine(user_filter: str | None, extra: str | None) -> str | None:
    parts = [f"({p})" for p in (user_filter, extra) if p]
    return " && ".join(parts) if parts else None


@functools.cache
def version() -> str:
    res = run([settings().tshark, "--version"], timeout_s=15, max_bytes=20_000, max_lines=1)
    return res.stdout.strip()


# --- packets and fields -----------------------------------------------------


@dataclass
class Rows:
    rows: list[list[str]]
    result: RunResult
    has_more: bool


def field_rows(
    capture: Path,
    fields: list[str],
    *,
    display_filter: str | None,
    after_frame: int,
    limit: int,
    decode_as: list[str] | None,
    aggregator: str = " | ",
) -> Rows:
    """Rows of field values for matching packets. frame.number is always column 0."""
    cols = ["frame.number"] + [f for f in fields if f != "frame.number"]
    filt = _combine(display_filter, f"frame.number > {after_frame}" if after_frame > 0 else None)
    argv = base_args(capture, decode_as) + [
        "-T", "fields",
        "-E", "separator=/t",
        "-E", "quote=n",
        "-E", "occurrence=a",
        "-E", f"aggregator={aggregator}",
    ]
    for c in cols:
        argv += ["-e", c]
    if filt:
        argv += ["-Y", filt]
    # Ask for one extra row so we can tell whether there are more.
    res = run(argv, timeout_s=settings().timeout_s, max_bytes=settings().max_output_bytes, max_lines=limit + 1)
    rows = [ln.split("\t") for ln in res.stdout.splitlines() if ln.strip()]
    has_more = len(rows) > limit or res.hit_size_cap
    rows = rows[:limit]
    # Pad short rows (trailing empty fields).
    rows = [r + [""] * (len(cols) - len(r)) for r in rows]
    return Rows(rows=rows, result=res, has_more=has_more)


def packet_detail(
    capture: Path,
    frame: int,
    *,
    layers: list[str] | None,
    hex_dump: bool,
    as_json: bool,
    decode_as: list[str] | None,
) -> RunResult:
    if frame < 1:
        raise InvalidInput("frame must be 1 or greater.")
    # -c N stops reading right after frame N, so later packets cost nothing.
    argv = base_args(capture, decode_as) + ["-c", str(frame), "-Y", f"frame.number == {frame}"]
    if as_json:
        argv += ["-T", "json"]
        if layers:
            argv += ["-j", " ".join(layers)]
    else:
        argv += ["-O", ",".join(layers)] if layers else ["-V"]
    if hex_dump:
        argv.append("-x")
    return run(argv, timeout_s=settings().timeout_s, max_bytes=settings().max_output_bytes)


# --- statistics ----------------------------------------------------------------


def stat_arg(template: str, display_filter: str | None) -> str:
    # tshark taps ignore -Y, so the filter has to be part of the -z argument.
    if display_filter:
        if template == "expert":
            return f"expert,,{display_filter}"
        return f"{template},{display_filter}"
    return template


def stats(capture: Path, name: str, *, display_filter: str | None, decode_as: list[str] | None) -> RunResult:
    if name not in STATS:
        raise InvalidInput(f"Unknown statistic {name!r}. Choose one of: {', '.join(sorted(STATS))}.")
    template, _ = STATS[name]
    argv = base_args(capture, decode_as) + ["-q", "-z", stat_arg(template, display_filter)]
    return run(argv, timeout_s=settings().timeout_s, max_bytes=settings().max_output_bytes)


def io_stats(capture: Path, interval_s: float, *, display_filter: str | None) -> RunResult:
    if interval_s <= 0:
        raise InvalidInput("interval_s must be positive.")
    arg = f"io,stat,{interval_s:g}" + (f",{display_filter}" if display_filter else "")
    argv = base_args(capture) + ["-q", "-z", arg]
    return run(argv, timeout_s=settings().timeout_s, max_bytes=settings().max_output_bytes)


def strip_banner(text: str) -> str:
    """Drop tshark's ==== separator lines and surrounding blank lines."""
    lines = [ln for ln in text.splitlines() if not set(ln.strip()) <= {"="} or not ln.strip()]
    return "\n".join(lines).strip("\n")


# --- conversations (computed from fields so they line up with stream indexes) ----


@dataclass
class Conversation:
    stream: int | None
    a: str
    b: str
    frames: int = 0
    bytes: int = 0
    frames_a_to_b: int = 0
    frames_b_to_a: int = 0
    bytes_a_to_b: int = 0
    bytes_b_to_a: int = 0
    start: float = 0.0
    end: float = 0.0
    protocols: set[str] = field(default_factory=set)
    # Hostnames seen inside the conversation (TLS/QUIC SNI, HTTP Host header).
    server_names: set[str] = field(default_factory=set)

    def as_dict(self) -> dict:
        d = {
            "a": self.a,
            "b": self.b,
            "frames": self.frames,
            "bytes": self.bytes,
            "a_to_b": {"frames": self.frames_a_to_b, "bytes": self.bytes_a_to_b},
            "b_to_a": {"frames": self.frames_b_to_a, "bytes": self.bytes_b_to_a},
            "start_s": round(self.start, 6),
            "duration_s": round(self.end - self.start, 6),
            "top_protocols": sorted(self.protocols)[:8],
        }
        if self.server_names:
            d["server_names"] = sorted(self.server_names)[:5]
        if self.stream is not None:
            d = {"stream": self.stream, **d}
        return d


def conversations(
    capture: Path, layer: str, *, display_filter: str | None, decode_as: list[str] | None
) -> tuple[list[Conversation], list[str]]:
    if layer not in {"tcp", "udp", "ip"}:
        raise InvalidInput("layer must be 'tcp', 'udp' or 'ip'.")
    if layer == "ip":
        fields = ["ip.src", "ipv6.src", "ip.dst", "ipv6.dst"]
        layer_filter = "ip || ipv6"
    else:
        fields = [f"{layer}.stream", "ip.src", "ipv6.src", f"{layer}.srcport",
                  "ip.dst", "ipv6.dst", f"{layer}.dstport"]
        layer_filter = layer
    fields += ["frame.len", "frame.time_relative", "_ws.col.protocol",
               "tls.handshake.extensions_server_name", "http.host"]
    argv = base_args(capture, decode_as) + [
        "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f",
        "-Y", _combine(display_filter, layer_filter) or layer_filter,
    ]
    for f in fields:
        argv += ["-e", f]

    convs: dict[object, Conversation] = {}
    for line in stream_lines(argv, timeout_s=settings().timeout_s):
        v = line.split("\t")
        if len(v) < len(fields):
            v += [""] * (len(fields) - len(v))
        try:
            if layer == "ip":
                src, dst = v[0] or v[1], v[2] or v[3]
                stream, flen, t, proto = None, int(v[4] or 0), float(v[5] or 0), v[6]
                key: object = tuple(sorted((src, dst)))
            else:
                if not v[0]:
                    continue
                stream = int(v[0])
                src = _endpoint(v[1] or v[2], v[3])
                dst = _endpoint(v[4] or v[5], v[6])
                flen, t, proto = int(v[7] or 0), float(v[8] or 0), v[9]
                key = stream
        except ValueError:
            continue
        c = convs.get(key)
        if c is None:
            c = convs[key] = Conversation(stream=stream, a=src, b=dst, start=t, end=t)
        c.frames += 1
        c.bytes += flen
        c.end = max(c.end, t)
        for name in v[-2:]:
            if name:
                c.server_names.add(name)
        if proto:
            c.protocols.add(proto)
        if src == c.a:
            c.frames_a_to_b += 1
            c.bytes_a_to_b += flen
        else:
            c.frames_b_to_a += 1
            c.bytes_b_to_a += flen
    return list(convs.values()), argv


def _endpoint(addr: str, port: str) -> str:
    if ":" in addr:  # IPv6
        return f"[{addr}]:{port}"
    return f"{addr}:{port}"


# --- follow / export ------------------------------------------------------------


def follow(capture: Path, protocol: str, stream: int, mode: str, *, decode_as: list[str] | None) -> RunResult:
    if protocol not in FOLLOW_PROTOCOLS:
        raise InvalidInput(f"protocol must be one of {sorted(FOLLOW_PROTOCOLS)}.")
    if mode not in FOLLOW_MODES:
        raise InvalidInput(f"mode must be one of {sorted(FOLLOW_MODES)}.")
    if stream < 0:
        raise InvalidInput("stream must be 0 or greater.")
    argv = base_args(capture, decode_as) + ["-q", "-z", f"follow,{protocol},{mode},{stream}"]
    return run(argv, timeout_s=settings().timeout_s, max_bytes=settings().max_output_bytes)


EXPORT_PROTOCOLS = {"http", "smb", "tftp", "imf", "dicom", "ftp-data"}


def export_objects(capture: Path, protocol: str, dest: Path) -> RunResult:
    if protocol not in EXPORT_PROTOCOLS:
        raise InvalidInput(f"protocol must be one of {sorted(EXPORT_PROTOCOLS)}.")
    argv = base_args(capture) + ["-q", "--export-objects", f"{protocol},{dest}"]
    return run(argv, timeout_s=settings().timeout_s * 2, max_bytes=settings().max_output_bytes)


# --- field dictionary ---------------------------------------------------------------


@functools.cache
def field_dictionary() -> tuple[tuple[str, str, str, str], ...]:
    """(abbrev, name, type, protocol) for every field tshark knows."""
    out = []
    argv = [settings().tshark, "-G", "fields"]
    for line in stream_lines(argv, timeout_s=120):
        parts = line.split("\t")
        if len(parts) >= 5 and parts[0] == "F":
            out.append((parts[2], parts[1], parts[3], parts[4]))
    return tuple(out)


def matching_fields(query: str, protocol: str | None) -> list[tuple[str, str, str, str]]:
    """Fields whose name or abbreviation contains the query, best matches first."""
    q = query.lower().strip()
    q_abbrev = q.replace(" ", "_")
    scored = []
    for abbrev, name, ftype, proto in field_dictionary():
        if protocol and proto != protocol:
            continue
        a, n = abbrev.lower(), name.lower()
        if q not in n and q not in a and q_abbrev not in a:
            continue
        last = a.rsplit(".", 1)[-1]
        if a == q or n == q:
            score = 0
        elif last == q_abbrev or a.startswith(q):
            score = 1
        elif n.startswith(q) or last.startswith(q_abbrev):
            score = 2
        else:
            score = 3
        # Prefer common, short protocol names (http.user_agent over c15.inc_gwe...).
        scored.append((score, a.count("."), len(a), (abbrev, name, ftype, proto)))
    scored.sort(key=lambda t: t[:3])
    return [t[3] for t in scored]
