"""Run the Wireshark command-line tools safely.

* Arguments are always passed as a list, never through a shell.
* Every run has a timeout.
* Output is capped by bytes and, optionally, by line count. When a cap is hit
  the process is stopped early, which also makes paging through large
  captures cheap.
* Some Linux distributions (Ubuntu among them) confine tshark with an AppArmor
  profile that blocks reading files in many folders. When tshark is denied a
  file that we can read ourselves, the file is fed to tshark on stdin
  (`tshark -r -`) instead, and that mode is kept for the rest of the session.
  TLS key logs, which tshark opens itself and silently ignores when it can't,
  are then handed over as private copies in a temp folder (mode 0700, deleted
  when the server exits).
"""

from __future__ import annotations

import atexit
import os
import shlex
import shutil
import tempfile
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
    # Set when the capture was fed on stdin (see module docstring).
    stdin_path: str | None = None

    @property
    def hit_size_cap(self) -> bool:
        return self.stopped_by == "bytes"

    @property
    def command(self) -> str:
        return _format(self.argv, self.stdin_path)


_DENIED = "permission to read the file"
_stdin_mode = False


def _format(argv: list[str], stdin_path: str | None) -> str:
    cmd = shlex.join(argv)
    return f"{cmd} < {shlex.quote(stdin_path)}" if stdin_path else cmd


_KEYLOG_OPT = "tls.keylog_file:"
_copy_dir: str | None = None
_copies: dict[tuple[str, float], str] = {}


def _private_copy(path: str) -> str:
    """Copy a file into a private temp folder that a confined tshark may read."""
    global _copy_dir
    mtime = os.stat(path).st_mtime
    cached = _copies.get((path, mtime))
    if cached and os.path.exists(cached):
        return cached
    if _copy_dir is None:
        _copy_dir = tempfile.mkdtemp(prefix="wire-spectra-")  # created with mode 0700
        atexit.register(shutil.rmtree, _copy_dir, True)
    dst = os.path.join(_copy_dir, f"keylog-{len(_copies)}.txt")
    shutil.copyfile(path, dst)
    os.chmod(dst, 0o600)
    _copies[(path, mtime)] = dst
    return dst


def _stdin_variant(argv: list[str]) -> tuple[list[str], str] | None:
    """The same command reading the capture from stdin, if it reads one with -r."""
    if "-r" not in argv:
        return None
    i = argv.index("-r")
    if i + 1 >= len(argv) or argv[i + 1] == "-":
        return None
    out = argv[: i + 1] + ["-"] + argv[i + 2 :]
    for j, arg in enumerate(out):
        if arg.startswith(_KEYLOG_OPT):
            keylog = arg[len(_KEYLOG_OPT):]
            if os.access(keylog, os.R_OK):
                out[j] = _KEYLOG_OPT + _private_copy(keylog)
    return out, argv[i + 1]


def _plan(argv: list[str]) -> tuple[list[str], str | None]:
    if _stdin_mode:
        variant = _stdin_variant(argv)
        if variant:
            return variant
    return argv, None


def _should_retry_on_stdin(exc: ToolFailure, stdin_path: str | None, argv: list[str]) -> tuple[list[str], str] | None:
    """After a permission denial on a file we can read, switch to stdin mode."""
    global _stdin_mode
    if stdin_path is not None or _DENIED not in str(exc):
        return None
    variant = _stdin_variant(argv)
    if variant and os.access(variant[1], os.R_OK):
        _stdin_mode = True
        return variant
    return None


def describe(argv: list[str]) -> str:
    """The command as it will actually run (for evidence)."""
    return _format(*_plan(argv))


def _clean_stderr(stderr: str) -> str:
    lines = [ln for ln in stderr.splitlines() if ln.strip()]
    return "\n".join(lines[-15:])


class _Proc:
    """A child process with a kill timer and a background stderr reader."""

    def __init__(self, argv: list[str], timeout_s: float, stdin_path: str | None = None):
        self.argv = argv
        self.stdin_path = stdin_path
        self.timed_out = False
        self.stopped_early = False
        self.started = time.monotonic()
        stdin = open(stdin_path, "rb") if stdin_path else subprocess.DEVNULL  # noqa: SIM115
        try:
            self.proc = subprocess.Popen(
                argv,
                stdin=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise ToolFailure(
                f"Could not start {argv[0]!r}. Is Wireshark/tshark installed and on PATH?"
            ) from exc
        finally:
            if stdin_path:
                stdin.close()  # the child has its own copy of the descriptor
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
                f"{_clean_stderr(stderr) or '(no error output)'}\n[{self.argv[0]} exited with {rc}; command: {_format(self.argv, self.stdin_path)}]"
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
    planned, stdin_path = _plan(argv)
    try:
        return _run_once(planned, stdin_path, timeout_s, max_bytes, max_lines)
    except ToolFailure as exc:
        retry = _should_retry_on_stdin(exc, stdin_path, planned)
        if not retry:
            raise
        return _run_once(retry[0], retry[1], timeout_s, max_bytes, max_lines)


def _run_once(argv, stdin_path, timeout_s, max_bytes, max_lines) -> RunResult:
    p = _Proc(argv, timeout_s, stdin_path)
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
        stdin_path=stdin_path,
    )


def stream_lines(argv: list[str], *, timeout_s: float) -> Iterator[str]:
    """Yield output lines one at a time, for aggregations over a whole capture.

    Nothing is buffered beyond the current line, so captures larger than the
    output cap can still be summarized. The timeout still applies.
    """
    planned, stdin_path = _plan(argv)
    yielded = False
    try:
        for line in _stream_once(planned, stdin_path, timeout_s):
            yielded = True
            yield line
    except ToolFailure as exc:
        retry = None if yielded else _should_retry_on_stdin(exc, stdin_path, planned)
        if not retry:
            raise
        yield from _stream_once(retry[0], retry[1], timeout_s)


def _stream_once(argv: list[str], stdin_path: str | None, timeout_s: float) -> Iterator[str]:
    p = _Proc(argv, timeout_s, stdin_path)
    assert p.proc.stdout is not None
    exhausted = False
    try:
        for raw in p.proc.stdout:
            yield raw.decode("utf-8", "replace").rstrip("\r\n")
        exhausted = True
    finally:
        if not exhausted and p.proc.poll() is None and not p.timed_out:
            # The consumer stopped reading early. (Never kill a process that merely
            # closed its output but hasn't exited yet: its exit code still matters.)
            p.stop()
        p.proc.stdout.close()
        p.finish()
