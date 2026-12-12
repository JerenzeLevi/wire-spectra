from pathlib import Path

import pytest

from wire_spectra.config import reset_settings

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "tests" / "data" / "sample.pcap"


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch, tmp_path):
    """Allow reading from the repo; write captures/exports into a temp folder."""
    monkeypatch.setenv("SPECTRA_ROOTS", str(ROOT))
    monkeypatch.setenv("SPECTRA_OUTPUT_DIR", str(tmp_path / "out"))
    reset_settings()
    yield
    reset_settings()


@pytest.fixture
def sample() -> str:
    return str(SAMPLE)
