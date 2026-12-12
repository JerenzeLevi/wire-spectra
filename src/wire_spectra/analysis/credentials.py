"""Find credentials sent in clear text.

Covers HTTP Basic/Bearer/other Authorization headers, HTML login forms,
FTP, POP3, IMAP, SMTP AUTH and Telnet logins. Secrets are masked unless
the caller explicitly asks to reveal them.

IMAP LOGIN is parsed from the raw request line because tshark's own
imap.request.password field drops characters from unquoted passwords.
"""

from __future__ import annotations

import base64
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

from ..config import settings
from ..providers.tshark import base_args
from ..runner import stream_lines

FIELDS = [
    "frame.number",        # 0
    "tcp.stream",          # 1
    "ip.src", "ipv6.src",  # 2, 3
    "ip.dst", "ipv6.dst",  # 4, 5
    "tcp.dstport",         # 6
    "http.host",           # 7
    "http.authorization",  # 8
    "http.authbasic",      # 9
    "urlencoded-form.key",    # 10
    "urlencoded-form.value",  # 11
    "ftp.request.command", "ftp.request.arg",      # 12, 13
    "pop.request.command", "pop.request.parameter",  # 14, 15
    "imap.request",        # 16
    "smtp.auth.username", "smtp.auth.password",    # 17, 18
    "telnet.data",         # 19
    "tcp.srcport",         # 20
    "http.request.uri",    # 21
]

FILTER = (
    "http.authorization || urlencoded-form || ftp.request.command || pop.request.command"
    " || imap.request || smtp.auth.username || smtp.auth.password || telnet.data"
)

SECRET_KEYS = re.compile(r"pass|pwd|secret|token|api[_-]?key|auth|credential|pin\b", re.I)
USER_KEYS = re.compile(r"^(user(name)?|login|email|e-mail|account|uid|usr)$", re.I)
SEP = "\x1f"  # aggregator for multi-value fields; never appears in real data


@dataclass
class Credential:
    frame: int
    protocol: str
    server: str
    kind: str
    username: str | None = None
    secret: str | None = None
    host: str | None = None
    frames: list[int] = field(default_factory=list)
    stream: int | None = None

    def as_dict(self, reveal: bool) -> dict:
        d: dict = {
            "frame": self.frame,
            "protocol": self.protocol,
            "kind": self.kind,
            "server": self.server,
        }
        if self.host:
            d["host"] = self.host
        if self.username is not None:
            d["username"] = self.username
        if self.secret is not None:
            d["secret"] = self.secret if reveal else mask(self.secret)
            d["secret_length"] = len(self.secret)
        d["frames"] = sorted(set(self.frames or [self.frame]))
        if self.stream is not None:
            d["verify_filter"] = f"tcp.stream == {self.stream}"
        return d


def mask(secret: str) -> str:
    return "•" * min(len(secret), 12) if secret else ""


def find(capture: Path, *, decode_as: list[str] | None) -> tuple[list[Credential], list[str]]:
    argv = base_args(capture, decode_as) + [
        "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", f"aggregator={SEP}",
        "-Y", FILTER,
    ]
    for f in FIELDS:
        argv += ["-e", f]

    found: list[Credential] = []
    pending: dict[tuple[str, int], Credential] = {}  # (protocol, stream) -> USER seen, waiting for PASS
    telnet: dict[int, list[tuple[int, str]]] = {}
    telnet_server: dict[int, str] = {}

    for line in stream_lines(argv, timeout_s=settings().timeout_s):
        v = line.split("\t")
        v += [""] * (len(FIELDS) - len(v))
        try:
            frame = int(v[0])
        except ValueError:
            continue
        stream = int(v[1]) if v[1].split(SEP)[0].isdigit() else None
        dst = v[4] or v[5]
        server = f"[{dst}]:{v[6]}" if ":" in dst else f"{dst}:{v[6]}"
        host = v[7].split(SEP)[0] or None

        def add(protocol, kind, username=None, secret=None, frames=None):
            found.append(Credential(frame=frame, protocol=protocol, server=server, kind=kind, username=username,
                                    secret=secret, host=host, frames=frames or [frame], stream=stream))

        # HTTP Authorization header
        for auth in filter(None, v[8].split(SEP)):
            scheme, _, value = auth.partition(" ")
            if scheme.lower() == "basic":
                user, secret = _basic(value, v[9])
                add("HTTP", "basic-auth", user, secret)
            else:
                add("HTTP", f"{scheme.lower() or 'unknown'}-token", None, value or auth)

        # HTML form posts with password-like fields
        if v[10]:
            keys, values = v[10].split(SEP), v[11].split(SEP)
            pairs = dict(zip(keys, values + [""] * (len(keys) - len(values))))
            secret_keys = [k for k in pairs if SECRET_KEYS.search(k)]
            if secret_keys:
                user = next((pairs[k] for k in pairs if USER_KEYS.match(k)), None)
                for k in secret_keys:
                    add("HTTP", f"form-field:{k}", user, pairs[k])

        # FTP / POP3: USER then PASS on the same stream
        for proto, cmd_i, arg_i in (("FTP", 12, 13), ("POP3", 14, 15)):
            cmds, args = v[cmd_i].split(SEP), v[arg_i].split(SEP)
            for cmd, arg in zip(cmds, args + [""] * (len(cmds) - len(args))):
                cmd = cmd.upper()
                key = (proto, stream if stream is not None else -1)
                if cmd == "USER":
                    pending[key] = Credential(frame=frame, protocol=proto, server=server, kind="login",
                                              username=arg, frames=[frame], stream=stream)
                elif cmd == "PASS":
                    cred = pending.pop(key, None) or Credential(frame=frame, protocol=proto, server=server,
                                                                kind="login", stream=stream)
                    cred.secret = arg
                    cred.frames.append(frame)
                    cred.frame = frame
                    found.append(cred)

        # IMAP LOGIN user pass (quoted or not)
        for req in filter(None, v[16].split(SEP)):
            parsed = _imap_login(req)
            if parsed:
                add("IMAP", "login", *parsed)

        # SMTP AUTH (tshark decodes base64 AUTH LOGIN/PLAIN)
        if v[17] or v[18]:
            add("SMTP", "auth", v[17].split(SEP)[0] or None, v[18].split(SEP)[0] or None)

        # Telnet: collect client keystrokes per stream, interpret later
        if v[19] and stream is not None and v[6] == "23":
            telnet_server[stream] = server
            telnet.setdefault(stream, []).append((frame, v[19].replace(SEP, "")))
        elif v[19] and stream is not None and v[20] == "23":
            telnet.setdefault(stream, []).append((frame, "\x00SERVER\x00" + v[19].replace(SEP, "")))

    # USER without PASS still reveals an account name.
    for cred in pending.values():
        found.append(cred)

    for stream, chunks in telnet.items():
        cred = _telnet_login(stream, chunks, telnet_server.get(stream, f"tcp.stream {stream}"))
        if cred:
            found.append(cred)

    found.sort(key=lambda c: c.frame)
    return found, argv


def _basic(value: str, decoded: str) -> tuple[str | None, str | None]:
    text = decoded.split(SEP)[0]
    if not text:
        try:
            text = base64.b64decode(value.strip() + "===").decode("utf-8", "replace")
        except (ValueError, UnicodeDecodeError):
            return None, value
    user, sep, secret = text.partition(":")
    return (user, secret) if sep else (None, text)


def _imap_login(req: str) -> tuple[str, str] | None:
    try:
        parts = shlex.split(req.strip())
    except ValueError:
        parts = req.split()
    if len(parts) >= 4 and parts[1].upper() == "LOGIN":
        return parts[2], parts[3]
    return None


def _telnet_login(stream: int, chunks: list[tuple[int, str]], server: str) -> Credential | None:
    """Pair client input with the server's 'login:' and 'Password:' prompts."""
    user = secret = None
    expecting = None
    frames = []
    for frame, data in chunks:
        if data.startswith("\x00SERVER\x00"):
            text = data[len("\x00SERVER\x00"):].lower()
            if "login" in text or "username" in text:
                expecting = "user"
            elif "password" in text:
                expecting = "pass"
            continue
        value = data.replace("\\r", "").replace("\\n", "").strip()
        if not value or expecting is None:
            continue
        if expecting == "user":
            user = (user or "") + value
        else:
            secret = (secret or "") + value
        frames.append(frame)
        expecting = None
    if user is None and secret is None:
        return None
    return Credential(frame=frames[0], protocol="Telnet", server=server, kind="login",
                      username=user, secret=secret, frames=frames, stream=stream)
