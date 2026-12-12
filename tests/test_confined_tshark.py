"""tshark confined by AppArmor (as on Ubuntu) cannot open files in many folders.

wire-spectra must then feed the capture on stdin. This fake tshark refuses any
'-r <path>' the way the confined binary does, and runs the real one otherwise.
"""

import shutil
import stat

import pytest

from wire_spectra import runner, tools
from wire_spectra.config import reset_settings

from .conftest import ROOT

DATA = ROOT / "tests" / "data"


@pytest.fixture
def confined_tshark(monkeypatch, tmp_path):
    real = shutil.which("tshark")
    fake = tmp_path / "tshark"
    fake.write_text(
        "#!/bin/sh\n"
        'prev=""\n'
        'for a in "$@"; do\n'
        '  if [ "$prev" = "-r" ] && [ "$a" != "-" ]; then\n'
        '    echo "tshark: You don\'t have permission to read the file \\"$a\\"." >&2; exit 2\n'
        "  fi\n"
        '  prev="$a"\n'
        "done\n"
        f'exec {real} "$@"\n'
    )
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("SPECTRA_TSHARK", str(fake))
    monkeypatch.setattr(runner, "_stdin_mode", False)
    reset_settings()
    yield
    runner._stdin_mode = False


def test_falls_back_to_stdin_when_tshark_is_confined(confined_tshark):
    out = tools.list_packets(str(DATA / "sample.pcap"), display_filter="dns")
    assert [p["frame"] for p in out["result"]] == [38, 39]
    # Evidence shows the command that really ran.
    assert out["evidence"]["commands"][0].endswith(f"< {DATA / 'sample.pcap'}")
    assert " -r - " in out["evidence"]["commands"][0]
    assert runner._stdin_mode is True


def test_streamed_analysis_works_when_confined(confined_tshark):
    findings = tools.detect_anomalies(str(DATA / "threats.pcap"))
    assert len(findings["result"]["findings"]) == 5
    assert "< " in findings["evidence"]["commands"][0]
    creds = tools.find_credentials(str(DATA / "credentials.pcap"))["result"]
    assert creds["count"] == 6


def test_unreadable_file_still_reports_the_error(confined_tshark, tmp_path):
    from wire_spectra.errors import ToolFailure

    # No fallback when the file is genuinely missing from tshark's point of view:
    # the runner only switches modes for files we can read ourselves.
    assert runner._stdin_variant(["tshark", "-r", "-"]) is None
    with pytest.raises(ToolFailure, match="permission"):
        runner.run([str(tmp_path / "tshark"), "-r", str(tmp_path / "nope.pcap")], timeout_s=10, max_bytes=1000)
