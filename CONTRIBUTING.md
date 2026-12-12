# Contributing to wire-spectra

Thanks for helping! Bug reports, new detections and new tools are all welcome.

## Setup

```sh
git clone https://github.com/JerenzeLevi/wire-spectra
cd wire-spectra
uv sync
uv run pytest
```

You need Wireshark's command-line tools (`tshark`, `capinfos`, `dumpcap`). The live-capture test is
skipped automatically when your user can't capture.

## Layout

| Path | Role |
|---|---|
| `src/wire_spectra/server.py` | MCP interface. Registers tools and turns errors into messages the agent can see |
| `src/wire_spectra/cli.py` | Terminal interface over the same tools |
| `src/wire_spectra/tools.py` | Service layer. Validates input, calls providers and analysis, attaches evidence |
| `src/wire_spectra/analysis/` | Correlation: findings and credentials |
| `src/wire_spectra/providers/` | Bridges to tshark, capinfos and dumpcap |
| `src/wire_spectra/runner.py` | The only place processes are started |
| `skills/network-forensics/` | The investigation skill |
| `tests/data/` | Test captures. `make_synthetic.py` regenerates the synthetic ones |

## Adding a tool

1. Put the tshark call in a provider (`providers/tshark.py`), or put a multi-step analysis in
   `analysis/`. Always go through `runner.run` or `runner.stream_lines`.
2. Add a function to `tools.py` with type hints and `Field` descriptions. These become the schema
   the agent sees, so write them for an agent. Return `_report(result, runs, limitations=[...])`.
3. Add it to `TOOLS` with the correct read-only flag.
4. Add tests against a capture in `tests/data`. If you need new traffic, extend
   `make_synthetic.py`, using documentation IP ranges and fake credentials only.
5. If agents should use it in a particular way, mention it in `server.py` `INSTRUCTIONS` and the skill.

## Rules

- **Never use a shell.** Pass argument lists, and validate anything that becomes an argument.
- **Bound everything.** Every run needs a timeout and an output cap. Prefer streaming for whole-file work.
- **Evidence and honesty.** Results must include the commands run, plus limitations where the answer
  could mislead.
- **No real personal traffic in test data.**
- Detections must state their thresholds and come with a `verify_filter`.
- Out of scope: features whose main purpose is attacking others, such as injecting or spoofing
  traffic, cracking credentials, or evading detection.

## Commits and pull requests

Keep pull requests focused, describe what changed and how you tested it, and update
`CHANGELOG.md` under *Unreleased*.
