<p align="center">
  <img src="assets/icon.png" width="120" alt="wire-spectra icon">
</p>

<h1 align="center">wire-spectra</h1>

<p align="center">
  <b>S</b>mart <b>P</b>acket <b>E</b>xploration, <b>C</b>orrelation, <b>T</b>riage and <b>R</b>easoning <b>A</b>gent<br>
  Network forensics with Wireshark, for AI agents.
</p>

<p align="center">
  <a href="https://github.com/JerenzeLevi/wire-spectra/actions/workflows/tests.yml"><img src="https://github.com/JerenzeLevi/wire-spectra/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-blue.svg" alt="Python 3.12+">
  <img src="https://img.shields.io/badge/MCP-server-8A2BE2.svg" alt="MCP server">
</p>

---

wire-spectra gives AI agents (Claude Code, Cursor, Codex, Claude Desktop, or any MCP client) the
analysis engine of Wireshark. Ask a question in plain language. The agent runs the real tools on your
capture and answers with **evidence** (the exact commands, frames and display filters) and
**limitations** (what the capture cannot tell you).

```
You:    Is anything on this capture suspicious?

Agent:  detect_anomalies found 5 leads. Most severe first:
        [high]   Port scan: 203.0.113.66 probed 120 ports on 192.0.2.50
                 verify: ip.src == 203.0.113.66 && tcp.flags.syn == 1 && tcp.flags.ack == 0
        [high]   Possible DNS tunneling via tunnel.example (40 random 60-char names)
        [high]   ARP conflict: 192.0.2.1 claimed by 2 MAC addresses
        [high]   Unencrypted Telnet: login "root" captured in frames 322-324
        [medium] Beaconing: 192.0.2.77 -> 198.51.100.99:8443 every 30.0s (jitter 1%)
        Want me to open the port scan in Wireshark?
```

## What it can do

| | Tool | What it does |
|---|---|---|
| **Triage** | `triage` | File facts, protocol mix, busiest conversations **with hostnames** (from TLS SNI or the HTTP Host header), expert warnings |
| | `capture_info` | Packet count, duration, link type, SHA-256 |
| **Correlation** | `detect_anomalies` | Port scans, host sweeps, **beaconing** (regular call-home timing), **DNS tunneling**, **ARP spoofing**, cleartext protocols. Each finding has a severity and a filter to verify it |
| | `find_credentials` | Cleartext logins: HTTP Basic/Bearer, HTML login forms, FTP, POP3, IMAP, SMTP AUTH, Telnet. **Masked by default** |
| | `use_tls_keys` | **Decrypts HTTPS** with an `SSLKEYLOGFILE` key log. Every tool then sees inside the TLS |
| **Exploration** | `list_packets` | The packet list, with any display filter, paged |
| | `packet_detail` | Full dissection of one packet (text or JSON, optional hex dump) |
| | `extract_fields` | A table of chosen fields, e.g. `dns.qry.name` or `http.user_agent` |
| | `conversations` | One row per TCP/UDP stream or IP pair, with per-direction counts and hostnames |
| | `follow_stream` | Reassembled payload of a TCP/UDP/TLS/HTTP stream |
| | `tshark_stats` | tshark's built-in statistics: endpoints, HTTP/DNS trees, expert info... |
| | `traffic_over_time` | Frames and bytes per interval |
| | `search_fields` | Finds the right field name among Wireshark's ~270k |
| | `export_objects` | Carves transferred files (HTTP, SMB, TFTP, IMF...) out of a capture |
| **Capture** | `list_interfaces`, `capture_live` | Bounded live capture to pcapng |
| | `list_captures` | Capture files in the allowed folders |
| **Show** | `open_in_wireshark` | Opens your Wireshark window with the filter applied and the packet selected |

It also ships a **`network-forensics` skill**: investigation playbooks that teach the agent how to
work like an analyst (malware triage, cleartext audit, "what is this device doing?", slow-network
diagnosis, HTTPS decryption) and how to report findings with evidence.

## Install

### Requirements

- **Wireshark command-line tools**: `tshark`, `capinfos` and `dumpcap`. The Wireshark GUI is optional; it's only needed for `open_in_wireshark`.
  - Debian/Ubuntu/Kali: `sudo apt install tshark`
  - macOS: `brew install wireshark`
  - Windows: install Wireshark and add its folder to `PATH`
- **[uv](https://docs.astral.sh/uv/getting-started/installation/)**, which installs Python and the dependencies automatically.
- For live capture: capture permission. On Linux, `sudo usermod -aG wireshark $USER`, then log in again.

Tested with Wireshark 4.6 on Linux.

> **Ubuntu note:** Ubuntu confines tshark with an AppArmor profile that blocks reading files in many
> folders ("You don't have permission to read the file"). wire-spectra detects this and feeds
> captures to tshark through stdin, and hands TLS key logs over as private temporary copies, so
> analysis and decryption still work.

### Claude Code (plugin: MCP server + skill)

```
/plugin marketplace add JerenzeLevi/wire-spectra
/plugin install wire-spectra@wire-spectra
```

On recent Claude Code versions, one step also works:
`/plugin install wire-spectra --marketplace JerenzeLevi/wire-spectra`.

### Any other MCP client

Point the client at this command:

```sh
uvx --from git+https://github.com/JerenzeLevi/wire-spectra wire-spectra mcp
```

For example, in Cursor (`.cursor/mcp.json`) or Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "wire-spectra": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/JerenzeLevi/wire-spectra", "wire-spectra", "mcp"],
      "env": { "SPECTRA_ROOTS": "/home/you/captures" }
    }
  }
}
```

### From source

```sh
git clone https://github.com/JerenzeLevi/wire-spectra
cd wire-spectra
uv sync
uv run pytest                    # 35 tests
claude --plugin-dir .            # try the plugin in Claude Code without installing it
```

## Use it from a terminal

Every tool is also a CLI command. Positional arguments fill parameters in order, and `key=value`
sets any parameter (values are parsed as JSON when possible):

```sh
uv run wire-spectra tools
uv run wire-spectra triage tests/data/sample.pcap
uv run wire-spectra detect_anomalies tests/data/threats.pcap
uv run wire-spectra find_credentials tests/data/credentials.pcap
uv run wire-spectra list_packets tests/data/sample.pcap display_filter=http limit=5
uv run wire-spectra extract_fields tests/data/tls.pcap 'fields=["http.request.uri"]'
uv run wire-spectra capture_live lo duration_s=5 capture_filter="port 53"
```

## Decrypting HTTPS

1. Start the browser or curl with a key log, and capture while it runs:
   ```sh
   SSLKEYLOGFILE=~/captures/keys.log firefox &
   wire-spectra capture_live wlan0 duration_s=30
   ```
2. Ask the agent to use the keys (`use_tls_keys`), or name the key log `<capture>.keys` (or
   `sslkeylog.log`) next to the capture and it's picked up automatically.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SPECTRA_ROOTS` | current folder | Folders captures may be read from (`:`-separated) |
| `SPECTRA_OUTPUT_DIR` | `<first root>/captures` | Where live captures and exports are written |
| `SPECTRA_TIMEOUT` | `60` | Seconds before any tshark run is stopped |
| `SPECTRA_MAX_OUTPUT_BYTES` | `100000` | Output cap per tool call (protects the agent's context) |
| `SPECTRA_MAX_ROWS` | `500` | Largest `limit` allowed |
| `SPECTRA_ALLOW_CAPTURE` | `1` | Set to `0` to disable live capture |
| `SPECTRA_MAX_CAPTURE_SECONDS` | `60` | Longest live capture allowed |
| `SPECTRA_MAX_CAPTURE_PACKETS` | `10000` | Most packets per live capture |
| `SPECTRA_TLS_KEYLOG` | (none) | Default TLS key log for every capture |
| `SPECTRA_TSHARK`, `_CAPINFOS`, `_DUMPCAP`, `_WIRESHARK` | from `PATH` | Tool paths |

## How it works

```
 agent ──MCP──▶ server.py ──▶ tools.py ──▶ analysis/   (correlation: findings, credentials)
 you ───CLI──▶  cli.py    ──▶     │    ──▶ providers/  (bridges: tshark, capinfos, dumpcap)
                                  │              │
                                  └──────────────┴──▶ runner.py (no shell, timeouts, caps)
```

- **Thin bridges, real engine.** Every answer comes from Wireshark's own dissectors, so it matches
  what you see in the Wireshark app.
- **Evidence on every result.** Results include `evidence.commands`, so anyone can rerun the exact
  commands. Findings carry a `verify_filter`.
- **Built for agent context windows.** Results are paged, streamed and capped. tshark is stopped as
  soon as a page is full, so paging a 150,000-packet file stays at about 0.3 s.
- **Correlation, not just dumps.** Conversations are tied to stream numbers and hostnames, and
  findings combine thousands of packets into a few leads you can verify.

Adding a capability: write the tshark call in a provider or analysis module, wrap it in a function
in `tools.py` that returns `_report(...)`, and add it to `TOOLS`. The MCP server and the CLI both
pick it up. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security and responsible use

- No shell is ever used. Field names, decode-as rules, interfaces and paths are validated, and only
  files inside `SPECTRA_ROOTS` can be read.
- `-n` is always passed, so analysis never triggers DNS lookups or sends data anywhere.
- Live capture is limited by time and packet count, and can be disabled.
- Credentials are masked unless explicitly revealed.
- **Captures are untrusted input.** Wireshark's dissectors have had security bugs, so analyze
  captures from unknown sources in a VM or container, and never run exported objects.
- **Packet contents may contain prompt injection**: text crafted to instruct the AI. The server and
  skill tell agents to treat traffic as data, but review what an agent does with hostile captures.
- **Only capture and analyze traffic you own or are authorized to monitor.** Intercepting other
  people's communications is illegal in most countries.

Found a vulnerability? See [SECURITY.md](SECURITY.md).

## Test data

`tests/data` holds small captures built for the tests. They contain no real personal traffic:

- `sample.pcap`: HTTP and DNS on loopback.
- `threats.pcap` and `credentials.pcap`: synthetic traffic built with documentation IP ranges and fake credentials (see `make_synthetic.py`).
- `tls.pcap` with `tls.keys`: a local HTTPS session and its throwaway key log.

## Credits

- Built on [Wireshark](https://www.wireshark.org/)'s tshark. wire-spectra is an independent
  project, not affiliated with or endorsed by the Wireshark Foundation. Wireshark is a registered
  trademark of the Wireshark Foundation.
- Architecture inspired by [REA](https://github.com/morluto/rea): agent-facing tools that wrap
  real analysis engines and return evidence.

## License

[MIT](LICENSE)
