"""Command line: run the MCP server, or call any tool directly from a terminal.

    wire-spectra mcp                                   # start the MCP server (stdio)
    wire-spectra tools                                 # list tools
    wire-spectra triage capture.pcapng                 # call a tool with its first argument
    wire-spectra list_packets capture.pcapng display_filter=dns limit=10
    wire-spectra extract_fields capture.pcapng 'fields=["dns.qry.name"]'
"""

from __future__ import annotations

import inspect
import json
import sys

from pydantic import ValidationError, validate_call

from .errors import WiremcpError
from .tools import TOOLS

_BY_NAME = {fn.__name__: fn for fn, _ in TOOLS}


def _parse_value(raw: str):
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in {"-h", "--help", "help"}:
        print(__doc__)
        return 0
    cmd, rest = args[0], args[1:]
    if cmd == "mcp":
        from .server import main as serve

        serve()
        return 0
    if cmd == "tools":
        for fn, read_only in TOOLS:
            first = (inspect.getdoc(fn) or "").splitlines()[0]
            print(f"{fn.__name__:<18} {'' if read_only else '[writes] '}{first}")
        return 0
    fn = _BY_NAME.get(cmd)
    if fn is None:
        print(f"Unknown command {cmd!r}. Run 'wire-spectra tools'.", file=sys.stderr)
        return 2

    params = list(inspect.signature(fn).parameters)
    kwargs = {}
    positional = 0
    for item in rest:
        key, sep, value = item.partition("=")
        if sep and key in params:
            kwargs[key] = _parse_value(value)
        else:
            if positional >= len(params):
                print(f"Too many arguments for {cmd}.", file=sys.stderr)
                return 2
            kwargs[params[positional]] = item
            positional += 1
    try:
        # validate_call coerces CLI strings the same way the MCP server does ("5" -> 5).
        out = validate_call(fn)(**kwargs)
    except WiremcpError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (TypeError, ValidationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
