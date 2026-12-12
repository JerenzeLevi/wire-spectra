"""Run the Wireshark command-line tools safely.

* Arguments are always passed as a list, never through a shell.
* Every run has a timeout.
* Output is capped by bytes and, optionally, by line count. When a cap is hit
  the process is stopped early, which also makes paging through large
  captures cheap.
"""

from __future__ import annotations

import shlex
import subprocess
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass

from .errors import ToolFailure


@dataclass
class RunResult:
    argv: list[str]
    stdout: str
    stderr: str
    returncode: int
    truncated: bool
    elapsed_s: float
    # "bytes" when the output cap cut the output short, "lines" when the line
    # limit was reached (normal paging), None when the command ran to the end.
    stopped_by: str | None = None

    @property
    def hit_size_cap(self) -> bool:
        return self.stopped_by == "bytes"

    @property
    def command(self) -> str:
        return shlex.join(self.argv)


def _clean_stderr(stderr: str) -> str:
    lines = [ln for ln in stderr.splitlines() if ln.strip()]
    return "\n".join(lines[-15:])


class _Proc:
    """A child process with a kill timer and a background stderr reader."""

    def __init__(self, argv: list[str], timeout_s: float):
        self.argv = argv
        self.timed_out = False
        self.stopped_early = False
        self.started = time.monotonic()
        try:
            self.proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise ToolFailure(
                f"Could not start {argv[0]!r}. Is Wireshark/tshark installed and on PATH?"
            ) from exc
        self._err = bytearray()
        self._err_thread = threading.Thread(target=self._read_err, daemon=True)
        self._err_thread.start()
        self._timer = threading.Timer(timeout_s, self._on_timeout)
        self._timer.daemon = True
        self._timer.start()
        self.timeout_s = timeout_s

    def _read_err(self) -> None:
        assert self.proc.stderr is not None
        for chunk in iter(lambda: self.proc.stderr.read(4096), b""):
            if len(self._err) < 64_000:
                self._err += chunk

    def _on_timeout(self) -> None:
        self.timed_out = True
        self.proc.kill()

    def stop(self) -> None:
        self.stopped_early = True
        self.proc.kill()

    def finish(self) -> tuple[int, str]:
        rc = self.proc.wait()
        self._timer.cancel()
        self._err_thread.join(timeout=2)
        stderr = self._err.decode("utf-8", "replace")
        if self.timed_out:
            raise ToolFailure(
                f"{self.argv[0]} timed out after {self.timeout_s:g}s. "
                "Narrow the request with a display filter, or raise SPECTRA_TIMEOUT."
            )
        if rc != 0 and not self.stopped_early:
            raise ToolFailure(
                f"{_clean_stderr(stderr) or '(no error output)'}\n[{self.argv[0]} exited with {rc}; command: {shlex.join(self.argv)}]"
            )
        return rc, stderr


def run(
    argv: list[str],
    *,
    timeout_s: float,
    max_bytes: int,
    max_lines: int | None = None,
) -> RunResult:
    """Run a command and collect its output, stopping early at the caps."""
    p = _Proc(argv, timeout_s)
    assert p.proc.stdout is not None
    out = bytearray()
    lines = 0
    stopped_by = None
    for line in p.proc.stdout:
        if max_lines is not None and lines >= max_lines:
            stopped_by = "lines"
        elif len(out) + len(line) > max_bytes:
            stopped_by = "bytes"
        if stopped_by:
            p.stop()
            break
        out += line
        lines += 1
    p.proc.stdout.close()
    rc, stderr = p.finish()
    return RunResult(
        argv=argv,
        stdout=out.decode("utf-8", "replace"),
        stderr=stderr,
        returncode=rc,
        truncated=stopped_by is not None,
        elapsed_s=round(time.monotonic() - p.started, 3),
        stopped_by=stopped_by,
    )


def stream_lines(argv: list[str], *, timeout_s: float) -> Iterator[str]:
    """Yield output lines one at a time, for aggregations over a whole capture.

    Nothing is buffered beyond the current line, so captures larger than the
    output cap can still be summarized. The timeout still applies.
    """
    p = _Proc(argv, timeout_s)
    assert p.proc.stdout is not None
    try:
        for raw in p.proc.stdout:
            yield raw.decode("utf-8", "replace").rstrip("\r\n")
    finally:
        if p.proc.poll() is None and not p.timed_out:
            # The consumer stopped iterating before the process ended.
            p.stop()
        p.proc.stdout.close()
        p.finish()
