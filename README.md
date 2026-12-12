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

wire-spectra lets an AI agent (Claude Code, Cursor, Codex, Claude Desktop, or any
[MCP](https://modelcontextprotocol.io) client) analyze network traffic with **Wireshark's own engine**.
You ask a question in plain language. The agent runs the real tools on your capture and answers with
**evidence** (the exact commands, frame numbers and display filters, so you can check it yourself)
and **limitations** (what the capture cannot tell you).

```
You:    Is anything on this capture suspicious?

Agent:  I found 5 leads. Most severe first:
        [high]   Port scan: 203.0.113.66 probed 120 ports on 192.0.2.50
                 verify: ip.src == 203.0.113.66 && tcp.flags.syn == 1 && tcp.flags.ack == 0
        [high]   Possible DNS tunneling via tunnel.example (40 random 60-char names)
        [high]   ARP conflict: 192.0.2.1 claimed by 2 MAC addresses
        [high]   Unencrypted Telnet: login "root" captured in frames 322-324
        [medium] Beaconing: 192.0.2.77 -> 198.51.100.99:8443 every 30.0s (jitter 1%)
        Want me to open the port scan in Wireshark?
```

**Contents:** [Quick start](#quick-start) · [What it can do](#what-it-can-do) ·
[Requirements](#1-requirements) · [Install](#2-install) · [Choose your capture folder](#3-choose-your-capture-folder) ·
[First steps](#4-first-steps) · [Example questions](#example-questions) · [Decrypting HTTPS](#decrypting-https) ·
[Terminal use](#use-it-from-a-terminal) · [Configuration](#configuration) ·
[Troubleshooting](#troubleshooting) · [Security](#security-and-responsible-use)

## Quick start

For Claude Code on Linux or macOS, with Wireshark and uv already installed:

```sh
mkdir -p ~/captures && cd ~/captures      # captures are read from the folder you start Claude in
claude
```
```
/plugin marketplace add JerenzeLevi/wire-spectra
/plugin install wire-spectra@wire-spectra
```
Restart Claude Code, type `/mcp` to check that **wire-spectra** is connected, then ask:
*"Capture 15 seconds of traffic on my Wi-Fi and tell me what's going on."*

The rest of this README explains each step in detail.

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

The Claude Code plugin also includes the **`network-forensics` skill**: investigation playbooks
(malware triage, cleartext audit, "what is this device doing?", slow-network diagnosis, HTTPS
decryption) that teach the agent to work like an analyst and back every claim with evidence.

## 1. Requirements

You need two things: **Wireshark's command-line tools** and **uv**.

### Wireshark (tshark)

| System | Install | Allow capturing without root |
|---|---|---|
| Debian / Ubuntu / Kali | `sudo apt install tshark` | Answer **Yes** to "Should non-superusers be able to capture packets?" (or run `sudo dpkg-reconfigure wireshark-common`), then `sudo usermod -aG wireshark $USER`, then log out and in |
| Fedora | `sudo dnf install wireshark-cli` | `sudo usermod -aG wireshark $USER`, then log out and in |
| Arch | `sudo pacman -S wireshark-cli` | `sudo usermod -aG wireshark $USER`, then log out and in |
| macOS | Installer from [wireshark.org](https://www.wireshark.org/download.html), or `brew install --cask wireshark` | Keep the **ChmodBPF** component checked during install, then log out and in |
| Windows | Installer from [wireshark.org](https://www.wireshark.org/download.html) | Keep **Npcap** checked during install, and add `C:\Program Files\Wireshark` to your `PATH` |

You only need capture permission for live capture. Analyzing existing `.pcap`/`.pcapng` files works
without it. The Wireshark window (GUI) is optional; it's only used by `open_in_wireshark`.

### uv

uv runs wire-spectra and installs Python for it automatically
([other install options](https://docs.astral.sh/uv/getting-started/installation/)):

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh        # Linux / macOS
```
```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"   # Windows
```

### Check

```sh
tshark --version      # should print "TShark (Wireshark) 4.x"
uvx --version         # should print a version number
dumpcap -D            # lists interfaces; if it errors, live capture permission isn't set up yet
```

Tested with Wireshark 4.6 on Linux. Older 4.x versions should work but aren't tested.

## 2. Install

### Claude Code (recommended: MCP server + skill)

Inside Claude Code:

```
/plugin marketplace add JerenzeLevi/wire-spectra
/plugin install wire-spectra@wire-spectra
```

Then **restart Claude Code** and type `/mcp`. You should see **wire-spectra** listed as connected.
The first start takes a little longer because uv downloads the dependencies.

- Update later: `claude plugin update wire-spectra`
- Remove: `claude plugin uninstall wire-spectra`

### Cursor

Add to `~/.cursor/mcp.json` (all projects) or `.cursor/mcp.json` (one project):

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

### Claude Desktop

Open **Settings → Developer → Edit Config**, or edit the file directly:
- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`

Add the same `mcpServers` block as for Cursor, then restart Claude Desktop. Desktop apps often don't
see your shell's `PATH`. If the server fails to start, replace `"uvx"` with its full path (run
`which uvx`, or `where uvx` on Windows).

### Codex

Add to `~/.codex/config.toml`:

```toml
[mcp_servers.wire-spectra]
command = "uvx"
args = ["--from", "git+https://github.com/JerenzeLevi/wire-spectra", "wire-spectra", "mcp"]
env = { SPECTRA_ROOTS = "/home/you/captures" }
```

### Any other MCP client

wire-spectra is a standard stdio MCP server. Start it with:

```sh
uvx --from git+https://github.com/JerenzeLevi/wire-spectra wire-spectra mcp
```

## 3. Choose your capture folder

For safety, wire-spectra only reads captures inside **allowed folders**, and it saves new captures
and exported files in `captures/` inside the first allowed folder.

- **By default, the allowed folder is the folder the agent was started in.** For Claude Code, that's
  the folder where you ran `claude`.
- **To allow other folders,** set `SPECTRA_ROOTS` (separate folders with `:`, or `;` on Windows):
  - Claude Code: start it with `SPECTRA_ROOTS="$HOME/captures:$HOME/Downloads" claude`, or put
    `export SPECTRA_ROOTS=...` in your `~/.bashrc` / `~/.zshrc`.
  - Cursor, Claude Desktop, Codex: use the `env` setting shown in the install examples.

If the agent says a file is *"outside the allowed folders"*, this is the setting to change.

## 4. First steps

1. **Get a capture.** Either:
   - let the agent capture: *"List my network interfaces, then capture 20 seconds on wlan0."*
   - copy a `.pcap`/`.pcapng` you already have into your capture folder
   - download practice captures from the [Wireshark sample captures](https://wiki.wireshark.org/SampleCaptures) page or [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/) (malware samples: analyze only, never run extracted files)
2. **Ask for an overview:** *"Triage capture.pcapng."*
3. **Hunt:** *"Look for anything suspicious and verify each finding."*
4. **See it yourself:** *"Open that in Wireshark."* Your Wireshark window opens with the filter
   applied and the packet selected.

## Example questions

| Goal | Ask |
|---|---|
| Overview | *"What's in this capture? Who talked to whom?"* |
| Security check | *"Is anything suspicious here? Check for scans, beaconing and tunneling."* |
| Password leaks | *"Were any passwords or tokens sent unencrypted?"* |
| Device behavior | *"What is 192.168.1.50 doing? Which services does it contact?"* |
| Websites visited | *"Which websites did this machine connect to?"* |
| Troubleshooting | *"Why are connections to 10.0.0.8 failing? Look for resets and retransmissions."* |
| DNS | *"List every domain that was looked up, and the answers."* |
| Files | *"Extract any files that were downloaded over HTTP."* |
| Live | *"Capture 30 seconds of DNS traffic and tell me what's being resolved."* |
| Decryption | *"Decrypt this capture with keys.log and show me the HTTP requests."* |

## Decrypting HTTPS

HTTPS can only be decrypted if the browser saved its session keys while the traffic was captured.

1. Start the browser with a key log file, then capture while you browse:
   ```sh
   SSLKEYLOGFILE="$HOME/captures/keys.log" firefox &      # or google-chrome / chromium / curl
   ```
   Then ask the agent: *"Capture 30 seconds on wlan0 while I browse."*
2. Ask: *"Decrypt the capture with keys.log."* The agent calls `use_tls_keys`. From then on, every
   tool sees inside the HTTPS traffic.

Shortcut: name the key log after the capture (`mycapture.keys` next to `mycapture.pcapng`), or call
it `sslkeylog.log` in the same folder, and it's used automatically.

## Use it from a terminal

Every tool is also a command. Positional arguments fill the parameters in order, and `key=value`
sets any parameter (values are parsed as JSON when possible). Run `wire-spectra tools` for the list.

Without cloning (replace `<tool> <args>`):

```sh
uvx --from git+https://github.com/JerenzeLevi/wire-spectra wire-spectra triage ~/captures/capture.pcapng
```

From a source checkout:

```sh
git clone https://github.com/JerenzeLevi/wire-spectra && cd wire-spectra
uv run wire-spectra tools
uv run wire-spectra triage tests/data/sample.pcap
uv run wire-spectra detect_anomalies tests/data/threats.pcap
uv run wire-spectra find_credentials tests/data/credentials.pcap
uv run wire-spectra list_packets tests/data/sample.pcap display_filter=http limit=5
uv run wire-spectra extract_fields tests/data/tls.pcap 'fields=["http.request.uri"]'
uv run wire-spectra capture_live lo duration_s=5 capture_filter="port 53"
```

Output is JSON. Pipe it to `jq` to read it comfortably.

## Configuration

All settings are environment variables. In MCP clients, set them in the server's `env` block.

| Variable | Default | Meaning |
|---|---|---|
| `SPECTRA_ROOTS` | folder the agent started in | Folders captures may be read from (`:`-separated, `;` on Windows) |
| `SPECTRA_OUTPUT_DIR` | `<first root>/captures` | Where live captures and exports are written |
| `SPECTRA_TIMEOUT` | `60` | Seconds before any tshark run is stopped |
| `SPECTRA_MAX_OUTPUT_BYTES` | `100000` | Output cap per tool call (protects the agent's context) |
| `SPECTRA_MAX_ROWS` | `500` | Largest `limit` allowed |
| `SPECTRA_ALLOW_CAPTURE` | `1` | Set to `0` to disable live capture |
| `SPECTRA_MAX_CAPTURE_SECONDS` | `60` | Longest live capture allowed |
| `SPECTRA_MAX_CAPTURE_PACKETS` | `10000` | Most packets per live capture |
| `SPECTRA_TLS_KEYLOG` | (none) | Default TLS key log for every capture |
| `SPECTRA_TSHARK`, `_CAPINFOS`, `_DUMPCAP`, `_WIRESHARK` | found on `PATH` | Paths to the Wireshark tools |

## Troubleshooting

| Problem | Fix |
|---|---|
| `/mcp` doesn't list wire-spectra, or shows it failed | Run `uvx --version` and `tshark --version` in a terminal. If either fails, install it (see [Requirements](#1-requirements)). Then restart Claude Code |
| *"outside the allowed folders"* | Start the agent in the folder holding your captures, or set `SPECTRA_ROOTS` ([details](#3-choose-your-capture-folder)) |
| *"Could not start 'tshark'"* | tshark isn't on `PATH`. Install it, or set `SPECTRA_TSHARK` to its full path |
| Live capture fails with a permission error | Set up capture permission (see the table in [Requirements](#1-requirements)), then log out and in. Check with `dumpcap -D` |
| *"Unknown interface"* | Ask the agent to run `list_interfaces`, and use one of those names |
| *"You don't have permission to read the file"* (Ubuntu) | Handled automatically: Ubuntu's AppArmor profile blocks tshark from many folders, so wire-spectra pipes the file in instead. If you still see it, check the file's own permissions |
| A request *"timed out"* | The capture is large. Ask for a narrower question (a display filter, one host or one stream), or raise `SPECTRA_TIMEOUT` |
| HTTPS still unreadable after `use_tls_keys` | The key log must come from the same browser session as the capture. Check that `decrypted` is `true` in the tool result |
| `open_in_wireshark` says no display | It only works on a desktop session with the Wireshark GUI installed, not over SSH |

Still stuck? [Open an issue](https://github.com/JerenzeLevi/wire-spectra/issues) with the error
message and the output of `tshark --version`.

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

Want to add a tool or detection? See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security and responsible use

- No shell is ever used. Field names, decode-as rules, interfaces and paths are validated, and only
  files inside the allowed folders can be read.
- `-n` is always passed, so analysis never triggers DNS lookups or sends data anywhere.
- Live capture is limited by time and packet count, and can be disabled.
- Credentials are masked unless you explicitly ask to reveal them.
- **Captures are untrusted input.** Wireshark's dissectors have had security bugs, so analyze
  captures from unknown sources in a VM or container, and never run exported files.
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
