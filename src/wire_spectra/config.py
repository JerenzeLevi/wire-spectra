"""Runtime settings, read from environment variables.

Every limit exists so that an agent cannot accidentally hang the server,
flood its own context window, or capture traffic without bounds.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc
    if value <= 0:
        raise ValueError(f"{name} must be positive, got {value}")
    return value


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _roots() -> list[Path]:
    raw = os.environ.get("SPECTRA_ROOTS")
    parts = [p for p in raw.split(os.pathsep) if p.strip()] if raw else [os.getcwd()]
    return [Path(p).expanduser().resolve() for p in parts]


def _binary(name: str) -> str:
    override = os.environ.get(f"SPECTRA_{name.upper()}")
    return override or shutil.which(name) or name


@dataclass(frozen=True)
class Settings:
    # Folders the server may read captures from (SPECTRA_ROOTS, os.pathsep separated).
    roots: list[Path] = field(default_factory=_roots)
    # Where live captures and exported objects are written.
    output_dir: Path = field(
        default_factory=lambda: Path(
            os.environ.get("SPECTRA_OUTPUT_DIR") or (_roots()[0] / "captures")
        ).expanduser().resolve()
    )
    timeout_s: int = field(default_factory=lambda: _int("SPECTRA_TIMEOUT", 60))
    max_output_bytes: int = field(default_factory=lambda: _int("SPECTRA_MAX_OUTPUT_BYTES", 100_000))
    max_rows: int = field(default_factory=lambda: _int("SPECTRA_MAX_ROWS", 500))
    allow_capture: bool = field(default_factory=lambda: _bool("SPECTRA_ALLOW_CAPTURE", True))
    max_capture_seconds: int = field(default_factory=lambda: _int("SPECTRA_MAX_CAPTURE_SECONDS", 60))
    max_capture_packets: int = field(default_factory=lambda: _int("SPECTRA_MAX_CAPTURE_PACKETS", 10_000))
    tshark: str = field(default_factory=lambda: _binary("tshark"))
    capinfos: str = field(default_factory=lambda: _binary("capinfos"))
    dumpcap: str = field(default_factory=lambda: _binary("dumpcap"))
    wireshark: str = field(default_factory=lambda: _binary("wireshark"))


_settings: Settings | None = None


def settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def reset_settings() -> None:
    """Re-read the environment (used by tests)."""
    global _settings
    _settings = None
