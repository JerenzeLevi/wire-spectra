"""tshark confined by AppArmor (as on Ubuntu) cannot open files in many folders.

wire-spectra must then feed the capture on stdin. This fake tshark refuses any
'-r <path>' the way the confined binary does, and runs the real one otherwise.
"""

import os
import shutil
import stat
import sys

import pytest

from wire_spectra import runner, tools
from wire_spectra.config import reset_settings

from .conftest import ROOT

DATA = ROOT / "tests" / "data"


@pytest.fixture
def confined_tshark(monkeypatch, tmp_path):
    """A fake tshark that behaves like the AppArmor-confined one: it refuses to open
    captures by path, and silently ignores key logs outside the temp folder."""
    real = shutil.which("tshark")
    fake = tmp_path / "tshark"
    fake.write_text(
        f"#!{sys.executable} -I\n"
        "import os, sys, tempfile\n"
        "args = sys.argv[1:]\n"
        "tmp = os.path.realpath(tempfile.gettempdir())\n"
        "if '-r' in args and args[args.index('-r') + 1] != '-':\n"
        "    sys.stderr.write('tshark: You don\\'t have permission to read the file \"x\".\\n'); sys.exit(2)\n"
        "out = []\n"
        "for a in args:\n"
        "    if a.startswith('tls.keylog_file:') and not os.path.realpath(a[16:]).startswith(tmp):\n"
        "        a = 'tls.keylog_file:'\n"
        "    out.append(a)\n"
        f"os.execv({real!r}, [{real!r}] + out)\n"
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


def test_tls_keylog_is_copied_when_confined(confined_tshark):
    # tls.keys lives in the repo, which the confined tshark may not read.
    out = tools.extract_fields(str(DATA / "tls.pcap"), ["http.request.uri"], display_filter="http.request")
    assert [r["http.request.uri"] for r in out["result"]] == ["/secret.json", "/cert.pem"]
    cmd = out["evidence"]["commands"][0]
    assert "tls.keylog_file:" in cmd and str(DATA / "tls.keys") not in cmd
    copy = cmd.split("tls.keylog_file:")[1].split()[0]
    assert oct(os.stat(copy).st_mode & 0o777) == "0o600"
    assert oct(os.stat(os.path.dirname(copy)).st_mode & 0o777) == "0o700"
