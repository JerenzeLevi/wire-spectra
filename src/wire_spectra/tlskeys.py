"""TLS key logs: let tshark decrypt TLS (HTTPS, and QUIC/HTTP3) traffic.

A key log is the file browsers and curl write when SSLKEYLOGFILE is set.
Keys are found, in order:

1. registered for a capture with the use_tls_keys tool (kept for this server session);
2. a sidecar file next to the capture: <name>.keys, <name>.keylog, <file>.keys,
   or sslkeylog.log / sslkeylog.txt / keylog.txt in the same folder;
3. the SPECTRA_TLS_KEYLOG environment variable.

pcapng files with embedded secrets (editcap --inject-secrets) need nothing:
tshark uses those automatically.
"""

from __future__ import annotations

import os
from pathlib import Path

_registered: dict[Path, Path] = {}

_SHARED_NAMES = ("sslkeylog.log", "sslkeylog.txt", "keylog.txt")


def register(capture: Path, keylog: Path) -> None:
    _registered[capture] = keylog


def forget_all() -> None:
    _registered.clear()


def lookup(capture: Path) -> Path | None:
    if capture in _registered:
        return _registered[capture]
    candidates = [
        capture.with_suffix(".keys"),
        capture.with_suffix(".keylog"),
        capture.parent / (capture.name + ".keys"),
    ] + [capture.parent / n for n in _SHARED_NAMES]
    for c in candidates:
        if c.is_file():
            return c
    env = os.environ.get("SPECTRA_TLS_KEYLOG")
    if env and Path(env).expanduser().is_file():
        return Path(env).expanduser().resolve()
    return None


def looks_like_keylog(path: Path) -> bool:
    """True if the file contains NSS key log lines (CLIENT_RANDOM, *_TRAFFIC_SECRET_0, ...)."""
    try:
        with path.open("r", errors="replace") as fh:
            for _, line in zip(range(200), fh):
                first = line.split(" ", 1)[0]
                if first in {"CLIENT_RANDOM", "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                             "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET",
                             "CLIENT_EARLY_TRAFFIC_SECRET", "RSA"}:
                    return True
    except OSError:
        return False
    return False
