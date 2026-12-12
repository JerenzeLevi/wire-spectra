"""Input checks applied before any process is started."""

from __future__ import annotations

import re
from pathlib import Path

from .config import settings
from .errors import InvalidInput


_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]*$")
_DECODE_AS_RE = re.compile(r"^[a-z0-9_.\-]+(==|:)[0-9][0-9\-:,]*,[a-z0-9_.\-]+$", re.IGNORECASE)
_NAME_RE = re.compile(r"[^A-Za-z0-9_.\-]+")


def capture_file(path: str) -> Path:
    """Resolve a capture path and make sure it lies inside an allowed root."""
    if not path or not path.strip():
        raise InvalidInput("A capture file path is required.")
    roots = settings().roots
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = roots[0] / p
    try:
        p = p.resolve(strict=True)
    except (FileNotFoundError, RuntimeError):
        raise InvalidInput(f"Capture file not found: {path}") from None
    if not any(p.is_relative_to(r) for r in roots + [settings().output_dir]):
        allowed = ", ".join(str(r) for r in roots)
        raise InvalidInput(
            f"{p} is outside the allowed folders ({allowed}). "
            "Set SPECTRA_ROOTS to allow other folders."
        )
    if not p.is_file():
        raise InvalidInput(f"Not a regular file: {p}")
    return p


def display_filter(expr: str | None) -> str | None:
    if expr is None:
        return None
    expr = expr.strip()
    if not expr:
        return None
    if len(expr) > 2000:
        raise InvalidInput("Display filter is too long (max 2000 characters).")
    if "\n" in expr or "\x00" in expr:
        raise InvalidInput("Display filter must be a single line.")
    return expr


def field_names(fields: list[str]) -> list[str]:
    if not fields:
        raise InvalidInput("At least one field is required, e.g. ['ip.src', 'dns.qry.name'].")
    if len(fields) > 40:
        raise InvalidInput("At most 40 fields per request.")
    for f in fields:
        if not _FIELD_RE.match(f):
            raise InvalidInput(f"Invalid field name: {f!r}. Use search_fields to find valid names.")
    return fields


def decode_as(rules: list[str] | None) -> list[str]:
    """Rules like 'udp.port==15353,dns' (same syntax as tshark -d)."""
    rules = rules or []
    if len(rules) > 10:
        raise InvalidInput("At most 10 decode_as rules.")
    for r in rules:
        if not _DECODE_AS_RE.match(r):
            raise InvalidInput(
                f"Invalid decode_as rule {r!r}. Expected the tshark -d form, e.g. 'tcp.port==8888,http'."
            )
    return rules


def limit(value: int, *, default_max: int | None = None) -> int:
    cap = default_max or settings().max_rows
    if value < 1:
        raise InvalidInput("limit must be at least 1.")
    return min(value, cap)


def output_name(name: str | None, default: str) -> str:
    base = _NAME_RE.sub("_", (name or default)).strip("._") or default
    return base[:80]
