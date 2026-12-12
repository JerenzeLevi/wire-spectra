"""Runner edge cases."""

import pytest

from wire_spectra.errors import ToolFailure
from wire_spectra.runner import run, stream_lines

# Closes stdout first, then fails a moment later: a process that has finished
# writing but not yet exited must not be mistaken for an early stop.
LATE_FAILURE = ["sh", "-c", "exec 1>&-; sleep 0.3; echo 'boom' >&2; exit 3"]


def test_stream_lines_reports_failure_after_output_closes():
    with pytest.raises(ToolFailure, match="boom"):
        list(stream_lines(LATE_FAILURE, timeout_s=10))


def test_run_reports_failure_after_output_closes():
    with pytest.raises(ToolFailure, match="boom"):
        run(LATE_FAILURE, timeout_s=10, max_bytes=1000)


def test_stream_lines_early_stop_is_not_an_error():
    gen = stream_lines(["sh", "-c", "for i in $(seq 1 100000); do echo $i; done"], timeout_s=10)
    assert next(gen) == "1"
    gen.close()  # consumer stops early: process is killed, no error


def test_timeout_is_reported():
    with pytest.raises(ToolFailure, match="timed out"):
        run(["sleep", "5"], timeout_s=0.3, max_bytes=1000)
