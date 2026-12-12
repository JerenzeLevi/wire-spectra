"""Correlate packets into security findings with one pass over the capture.

Checks:
  port-scan       one source probing many ports or hosts with SYNs
  beaconing       connections or DNS lookups repeating at a regular interval
  dns-tunneling   long, random-looking, ever-changing subdomains under one domain
  arp-spoofing    one IP address claimed by more than one MAC address
  cleartext       protocols that send data (and often passwords) unencrypted

These are heuristics. Every finding carries a display filter to verify it
and the thresholds used, so an analyst (or agent) can judge it.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from ..config import settings
from ..providers.tshark import base_args
from ..runner import stream_lines

FIELDS = [
    "frame.number",          # 0
    "frame.time_relative",   # 1
    "ip.src", "ipv6.src",    # 2, 3
    "ip.dst", "ipv6.dst",    # 4, 5
    "tcp.dstport",           # 6
    "tcp.flags.syn",         # 7
    "tcp.flags.ack",         # 8
    "tcp.flags.reset",       # 9
    "dns.qry.name",          # 10
    "dns.flags.response",    # 11
    "dns.qry.type",          # 12
    "arp.src.proto_ipv4",    # 13
    "arp.src.hw_mac",        # 14
    "_ws.col.protocol",      # 15
    "tls.handshake.extensions_server_name",  # 16
    "tcp.srcport",           # 17
]

FILTER = (
    "(tcp.flags.syn == 1) || (tcp.flags.reset == 1) || (dns && dns.flags.response == 0) || arp"
    " || telnet || ftp || pop || imap || smtp || snmp || http.request"
)

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Thresholds (kept together so they are easy to read, report and tune).
SCAN_MIN_PORTS = 25
SCAN_MIN_HOSTS = 25
BEACON_MIN_EVENTS = 6
BEACON_MAX_CV = 0.15        # stdev / mean of the intervals
BEACON_MIN_INTERVAL_S = 1.0
TUNNEL_MIN_QUERIES = 15
TUNNEL_MIN_AVG_LEN = 40
TUNNEL_MIN_ENTROPY = 3.5

CLEARTEXT = {
    "TELNET": ("high", "Telnet sends keystrokes, including passwords, unencrypted."),
    "FTP": ("medium", "FTP sends logins and files unencrypted."),
    "POP": ("medium", "POP3 without TLS sends mailbox logins unencrypted."),
    "IMAP": ("medium", "IMAP without TLS sends mailbox logins unencrypted."),
    "SMTP": ("low", "SMTP without STARTTLS sends mail (and sometimes AUTH) unencrypted."),
    "SNMP": ("medium", "SNMP v1/v2c sends community strings (passwords) unencrypted."),
    "HTTP": ("low", "Plain HTTP exposes URLs, cookies and form data."),
}


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    summary: str
    verify_filter: str
    details: dict = field(default_factory=dict)
    example_frames: list[int] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "check": self.check,
            "severity": self.severity,
            "title": self.title,
            "summary": self.summary,
            "verify_filter": self.verify_filter,
            "details": self.details,
            "example_frames": self.example_frames[:10],
        }


def _true(v: str) -> bool:
    return v in {"1", "True", "true"}


def detect(capture: Path, *, decode_as: list[str] | None) -> tuple[list[Finding], list[str], int]:
    argv = base_args(capture, decode_as) + [
        "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f", "-Y", FILTER,
    ]
    for f in FIELDS:
        argv += ["-e", f]

    syns: dict[str, list[tuple[int, float, str, str]]] = defaultdict(list)    # src -> (frame, t, dst, dport)
    syn_acks: dict[str, set[str]] = defaultdict(set)                           # responder -> ports open
    resets_to: Counter[str] = Counter()
    dns_q: dict[str, list[tuple[int, float, str, str]]] = defaultdict(list)   # src -> (frame, t, name, type)
    arp: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))  # ip -> mac -> frames
    clear: dict[str, dict] = {}
    sni_by_dst: dict[str, str] = {}
    rows = 0

    for line in stream_lines(argv, timeout_s=settings().timeout_s):
        v = line.split("\t")
        v += [""] * (len(FIELDS) - len(v))
        try:
            frame, t = int(v[0]), float(v[1] or 0)
        except ValueError:
            continue
        rows += 1
        src, dst = v[2] or v[3], v[4] or v[5]
        proto = v[15].upper()
        if v[16] and dst:
            sni_by_dst.setdefault(dst, v[16])

        if _true(v[7]) and not _true(v[8]):
            syns[src].append((frame, t, dst, v[6]))
        elif _true(v[7]) and _true(v[8]):
            syn_acks[src].add(v[17])
        if _true(v[9]):
            resets_to[dst] += 1

        if v[10] and not _true(v[11]):
            dns_q[src].append((frame, t, v[10].rstrip(".").lower(), v[12]))

        if v[13] and v[14]:
            arp[v[13]][v[14]].append(frame)

        base = proto.split("/")[0]
        if base in CLEARTEXT:
            entry = clear.setdefault(base, {"frames": 0, "servers": Counter(), "examples": []})
            entry["frames"] += 1
            # The server is the side using the lower (well-known) port.
            sport, dport = v[17], v[6]
            if sport.isdigit() and dport.isdigit():
                server = f"{src}:{sport}" if int(sport) < int(dport) else f"{dst}:{dport}"
                entry["servers"][server] += 1
            if len(entry["examples"]) < 10:
                entry["examples"].append(frame)

    findings: list[Finding] = []
    findings += _port_scans(syns, syn_acks, resets_to)
    findings += _beacons(syns, dns_q, sni_by_dst)
    findings += _dns_tunnels(dns_q)
    findings += _arp_conflicts(arp)
    findings += _cleartext(clear)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.check))
    return findings, argv, rows


def _port_scans(syns, syn_acks, resets_to) -> list[Finding]:
    out = []
    for src, items in syns.items():
        ports_by_host: dict[str, set[str]] = defaultdict(set)
        hosts_by_port: dict[str, set[str]] = defaultdict(set)
        for _, _, dst, port in items:
            ports_by_host[dst].add(port)
            hosts_by_port[port].add(dst)
        frames = [f for f, *_ in items]
        for dst, ports in ports_by_host.items():
            if len(ports) >= SCAN_MIN_PORTS:
                answered = sorted(syn_acks.get(dst, set()) & ports, key=lambda p: int(p) if p.isdigit() else 0)
                out.append(Finding(
                    check="port-scan", severity="high",
                    title=f"Port scan: {src} probed {len(ports)} ports on {dst}",
                    summary=(f"{src} sent connection attempts (SYN) to {len(ports)} different ports on {dst}; "
                             f"{dst} sent {resets_to.get(src, 0)} resets back (closed ports)."),
                    verify_filter=f"ip.src == {src} && ip.dst == {dst} && tcp.flags.syn == 1 && tcp.flags.ack == 0",
                    details={"scanner": src, "target": dst, "ports_probed": len(ports),
                             "resets_from_target": resets_to.get(src, 0),
                             "ports_that_accepted": answered[:50],
                             "threshold": f">= {SCAN_MIN_PORTS} ports on one host"},
                    example_frames=frames,
                ))
        for port, hosts in hosts_by_port.items():
            if len(hosts) >= SCAN_MIN_HOSTS:
                out.append(Finding(
                    check="port-scan", severity="high",
                    title=f"Host sweep: {src} probed port {port} on {len(hosts)} hosts",
                    summary=f"{src} tried to connect to port {port} on {len(hosts)} different hosts.",
                    verify_filter=f"ip.src == {src} && tcp.dstport == {port} && tcp.flags.syn == 1 && tcp.flags.ack == 0",
                    details={"scanner": src, "port": port, "hosts_probed": len(hosts),
                             "threshold": f">= {SCAN_MIN_HOSTS} hosts on one port"},
                    example_frames=frames,
                ))
    return out


def _regular(times: list[float]) -> tuple[float, float] | None:
    """(mean interval, coefficient of variation) if the events look periodic."""
    if len(times) < BEACON_MIN_EVENTS:
        return None
    times = sorted(times)
    gaps = [b - a for a, b in zip(times, times[1:])]
    mean = statistics.fmean(gaps)
    if mean < BEACON_MIN_INTERVAL_S:
        return None
    cv = statistics.pstdev(gaps) / mean
    return (mean, cv) if cv <= BEACON_MAX_CV else None


def _beacons(syns, dns_q, sni_by_dst) -> list[Finding]:
    out = []
    flows: dict[tuple[str, str, str], list[tuple[int, float]]] = defaultdict(list)
    for src, items in syns.items():
        for frame, t, dst, port in items:
            flows[(src, dst, port)].append((frame, t))
    for (src, dst, port), events in flows.items():
        reg = _regular([t for _, t in events])
        if reg:
            mean, cv = reg
            name = sni_by_dst.get(dst)
            out.append(Finding(
                check="beaconing", severity="medium",
                title=f"Beaconing: {src} connects to {dst}:{port} every {mean:.1f}s",
                summary=(f"{len(events)} connections from {src} to {dst}:{port}"
                         f"{f' ({name})' if name else ''} at a steady {mean:.1f}s interval "
                         f"(jitter {cv * 100:.0f}%). Regular call-home timing is typical of malware "
                         "command-and-control, but also of update checks and monitoring agents."),
                verify_filter=f"ip.src == {src} && ip.dst == {dst} && tcp.dstport == {port} && tcp.flags.syn == 1 && tcp.flags.ack == 0",
                details={"source": src, "destination": f"{dst}:{port}", "server_name": name,
                         "connections": len(events), "interval_s": round(mean, 3), "jitter_pct": round(cv * 100, 1),
                         "threshold": f">= {BEACON_MIN_EVENTS} events, jitter <= {BEACON_MAX_CV * 100:.0f}%"},
                example_frames=[f for f, _ in events],
            ))
    lookups: dict[tuple[str, str], list[tuple[int, float]]] = defaultdict(list)
    for src, items in dns_q.items():
        for frame, t, name, _ in items:
            lookups[(src, name)].append((frame, t))
    for (src, name), events in lookups.items():
        reg = _regular([t for _, t in events])
        if reg:
            mean, cv = reg
            out.append(Finding(
                check="beaconing", severity="low",
                title=f"Periodic DNS: {src} looks up {name} every {mean:.1f}s",
                summary=f"{len(events)} lookups of {name} by {src}, every {mean:.1f}s (jitter {cv * 100:.0f}%).",
                verify_filter=f'ip.src == {src} && dns.qry.name == "{name}"',
                details={"source": src, "name": name, "lookups": len(events), "interval_s": round(mean, 3),
                         "jitter_pct": round(cv * 100, 1)},
                example_frames=[f for f, _ in events],
            ))
    return out


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def _base_domain(name: str) -> str:
    labels = name.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else name


def _dns_tunnels(dns_q) -> list[Finding]:
    by_domain: dict[str, list[tuple[int, str, str, str]]] = defaultdict(list)
    for src, items in dns_q.items():
        for frame, _, name, qtype in items:
            by_domain[_base_domain(name)].append((frame, name, qtype, src))
    out = []
    for domain, items in by_domain.items():
        names = {n for _, n, _, _ in items}
        if len(names) < TUNNEL_MIN_QUERIES:
            continue
        subs = [n[: -len(domain)].rstrip(".") for n in names]
        avg_len = statistics.fmean(len(n) for n in names)
        longest_label = max((len(lbl) for s in subs for lbl in s.split(".")), default=0)
        entropy = statistics.fmean(_entropy(s.replace(".", "")) for s in subs)
        if avg_len >= TUNNEL_MIN_AVG_LEN and entropy >= TUNNEL_MIN_ENTROPY:
            types = Counter(t for _, _, t, _ in items)
            sources = sorted({s for *_, s in items})
            out.append(Finding(
                check="dns-tunneling", severity="high",
                title=f"Possible DNS tunneling via {domain}",
                summary=(f"{len(names)} unique, random-looking names under {domain} (average length {avg_len:.0f}, "
                         f"entropy {entropy:.1f} bits/char). Data hidden in DNS names is a classic way to "
                         "smuggle data out past firewalls."),
                verify_filter=f'dns.qry.name contains "{domain}"',
                details={"domain": domain, "unique_names": len(names), "queries": len(items),
                         "avg_name_length": round(avg_len, 1), "longest_label": longest_label,
                         "entropy_bits_per_char": round(entropy, 2), "query_types": dict(types),
                         "sources": sources[:10], "sample_names": sorted(names)[:3],
                         "threshold": (f">= {TUNNEL_MIN_QUERIES} unique names, avg length >= {TUNNEL_MIN_AVG_LEN}, "
                                       f"entropy >= {TUNNEL_MIN_ENTROPY}")},
                example_frames=[f for f, *_ in items],
            ))
    return out


def _arp_conflicts(arp) -> list[Finding]:
    out = []
    for ip, macs in arp.items():
        if ip == "0.0.0.0" or len(macs) < 2:
            continue
        frames = sorted(f for fs in macs.values() for f in fs)
        out.append(Finding(
            check="arp-spoofing", severity="high",
            title=f"ARP conflict: {ip} claimed by {len(macs)} MAC addresses",
            summary=(f"{ip} was announced by {', '.join(sorted(macs))}. Someone may be impersonating {ip} "
                     "(ARP spoofing, used for man-in-the-middle attacks). Failover setups (VRRP/HSRP) can "
                     "also cause this."),
            verify_filter=f"arp.src.proto_ipv4 == {ip}",
            details={"ip": ip, "macs": {m: len(fs) for m, fs in macs.items()}},
            example_frames=frames,
        ))
    return out


def _cleartext(clear) -> list[Finding]:
    out = []
    for proto, entry in clear.items():
        severity, why = CLEARTEXT[proto]
        servers = [s for s, _ in entry["servers"].most_common(10)]
        filt = {"TELNET": "telnet", "POP": "pop"}.get(proto, proto.lower())
        out.append(Finding(
            check="cleartext", severity=severity,
            title=f"Unencrypted {proto} traffic ({entry['frames']} frames)",
            summary=f"{why} Run find_credentials to see whether logins were exposed.",
            verify_filter=filt,
            details={"protocol": proto, "frames": entry["frames"], "servers": servers},
            example_frames=entry["examples"],
        ))
    return out
