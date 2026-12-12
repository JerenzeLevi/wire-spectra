"""Generate the synthetic test captures used by the findings and credential tests.

Run with a Python that has scapy (Kali ships it):

    python3 tests/data/make_synthetic.py

All addresses are from documentation ranges (RFC 5737 / 3849) and every
"credential" is fake. Output is deterministic (fixed seed, fixed timestamps).
"""

from __future__ import annotations

import base64
import random
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, IP, TCP, UDP, Ether, Raw, wrpcap  # type: ignore

OUT = Path(__file__).resolve().parent
rng = random.Random(1234)
T0 = 1_780_000_000.0  # fixed start time

CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"


class Builder:
    def __init__(self):
        self.packets = []

    def add(self, pkt, t):
        pkt.time = T0 + t
        self.packets.append(pkt)

    def tcp_session(self, t, client, server, sport, dport, exchanges, gap=0.01):
        """Full TCP session: handshake, then (direction, payload) exchanges, then FIN."""
        c_seq, s_seq = rng.randrange(1 << 31), rng.randrange(1 << 31)
        eth_c = Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        eth_s = Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        ip_c, ip_s = IP(src=client, dst=server), IP(src=server, dst=client)
        self.add(eth_c / ip_c / TCP(sport=sport, dport=dport, flags="S", seq=c_seq), t)
        self.add(eth_s / ip_s / TCP(sport=dport, dport=sport, flags="SA", seq=s_seq, ack=c_seq + 1), t + gap)
        c_seq += 1
        s_seq += 1
        self.add(eth_c / ip_c / TCP(sport=sport, dport=dport, flags="A", seq=c_seq, ack=s_seq), t + 2 * gap)
        t += 3 * gap
        for direction, payload in exchanges:
            data = payload.encode() if isinstance(payload, str) else payload
            if direction == "c":
                self.add(eth_c / ip_c / TCP(sport=sport, dport=dport, flags="PA", seq=c_seq, ack=s_seq) / Raw(data), t)
                c_seq += len(data)
            else:
                self.add(eth_s / ip_s / TCP(sport=dport, dport=sport, flags="PA", seq=s_seq, ack=c_seq) / Raw(data), t)
                s_seq += len(data)
            t += gap
        self.add(eth_c / ip_c / TCP(sport=sport, dport=dport, flags="FA", seq=c_seq, ack=s_seq), t)
        self.add(eth_s / ip_s / TCP(sport=dport, dport=sport, flags="FA", seq=s_seq, ack=c_seq + 1), t + gap)
        self.add(eth_c / ip_c / TCP(sport=sport, dport=dport, flags="A", seq=c_seq + 1, ack=s_seq + 1), t + 2 * gap)

    def write(self, name):
        self.packets.sort(key=lambda p: p.time)
        wrpcap(str(OUT / name), self.packets)
        print(f"wrote {name}: {len(self.packets)} packets")


def credentials_capture():
    b = Builder()
    c, s = "192.0.2.10", "198.51.100.20"
    basic = base64.b64encode(b"alice:Sup3rSecret!").decode()
    b.tcp_session(0.0, c, s, 40001, 80, [
        ("c", f"GET /admin HTTP/1.1\r\nHost: intranet.example\r\nAuthorization: Basic {basic}\r\n\r\n"),
        ("s", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
    ])
    b.tcp_session(1.0, c, s, 40002, 21, [
        ("s", "220 FTP ready\r\n"),
        ("c", "USER bob\r\n"),
        ("s", "331 Password required\r\n"),
        ("c", "PASS hunter2\r\n"),
        ("s", "230 Logged in\r\n"),
    ])
    b.tcp_session(2.0, c, s, 40003, 110, [
        ("s", "+OK POP3 ready\r\n"),
        ("c", "USER carol\r\n"),
        ("s", "+OK\r\n"),
        ("c", "PASS letmein\r\n"),
        ("s", "+OK logged in\r\n"),
    ])
    b.tcp_session(3.0, c, s, 40004, 143, [
        ("s", "* OK IMAP ready\r\n"),
        ("c", "a1 LOGIN dave Passw0rd\r\n"),
        ("s", "a1 OK LOGIN completed\r\n"),
    ])
    form = "username=erin&password=correct+horse&remember=1"
    b.tcp_session(4.0, c, s, 40005, 80, [
        ("c", "POST /login HTTP/1.1\r\nHost: shop.example\r\nContent-Type: application/x-www-form-urlencoded\r\n"
              f"Content-Length: {len(form)}\r\n\r\n{form}"),
        ("s", "HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 0\r\n\r\n"),
    ])
    b.tcp_session(5.0, c, s, 40006, 80, [
        ("c", "GET /api/me HTTP/1.1\r\nHost: api.example\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.fake.token\r\n\r\n"),
        ("s", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"),
    ])
    b.write("credentials.pcap")


def threats_capture():
    b = Builder()
    eth = Ether(src=CLIENT_MAC, dst=SERVER_MAC)
    scanner, victim = "203.0.113.66", "192.0.2.50"
    # 1. Port scan: SYNs to 120 ports, victim answers RST to most.
    for i, port in enumerate(range(1, 121)):
        t = 1.0 + i * 0.005
        b.add(eth / IP(src=scanner, dst=victim) / TCP(sport=50000, dport=port, flags="S", seq=1000), t)
        if port not in (22, 80, 443):
            b.add(eth / IP(src=victim, dst=scanner) / TCP(sport=port, dport=50000, flags="RA", ack=1001), t + 0.001)

    # 2. Beaconing: an implant calls home every 30s (+/- 0.5s) to the same host and port.
    implant, c2 = "192.0.2.77", "198.51.100.99"
    for i in range(12):
        t = 10.0 + i * 30.0 + rng.uniform(-0.5, 0.5)
        b.tcp_session(t, implant, c2, 41000 + i, 8443, [("c", "ping"), ("s", "pong")])

    # Normal, irregular browsing for contrast.
    for i in range(6):
        t = 15.0 + rng.uniform(0, 300)
        b.tcp_session(t, "192.0.2.10", "198.51.100.5", 42000 + i, 443, [("c", "hello"), ("s", "world")])

    # 3. DNS tunneling: long, random-looking subdomains under one domain.
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    for i in range(40):
        label = "".join(rng.choice(alphabet) for _ in range(52))
        name = f"{label}.{i:04x}.tunnel.example"
        b.add(eth / IP(src="192.0.2.88", dst="192.0.2.1") / UDP(sport=53000 + i, dport=53)
              / DNS(id=i, rd=1, qd=DNSQR(qname=name, qtype="TXT")), 20.0 + i * 0.5)
    # Ordinary lookups for contrast.
    for i, host in enumerate(["www.example.com", "mail.example.org", "cdn.example.net"]):
        b.add(eth / IP(src="192.0.2.10", dst="192.0.2.1") / UDP(sport=54000 + i, dport=53)
              / DNS(id=100 + i, rd=1, qd=DNSQR(qname=host)), 25.0 + i)

    # 4. ARP spoofing: two MACs both claim to be the gateway 192.0.2.1.
    for i, mac in enumerate(["02:00:00:00:00:aa", "02:00:00:00:00:bb", "02:00:00:00:00:aa", "02:00:00:00:00:bb"]):
        b.add(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
              / ARP(op=2, hwsrc=mac, psrc="192.0.2.1", hwdst="ff:ff:ff:ff:ff:ff", pdst="192.0.2.255"), 5.0 + i)

    # 5. Cleartext Telnet session.
    b.tcp_session(40.0, "192.0.2.10", "192.0.2.23", 43000, 23, [
        ("s", "login: "), ("c", "root\r\n"), ("s", "Password: "), ("c", "toor\r\n"), ("s", "# "),
    ])
    b.write("threats.pcap")


if __name__ == "__main__":
    credentials_capture()
    threats_capture()
