# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- Works with AppArmor-confined tshark (Ubuntu): when tshark is denied a capture file it falls back
  to reading it on stdin, and TLS key logs are passed as private temporary copies (mode 0600, deleted
  on exit). Evidence shows the exact command that ran. Found by the first CI run.
- Streamed analyses (`detect_anomalies`, `find_credentials`, `conversations`) could report an empty
  result instead of an error when tshark closed its output just before exiting with a failure.

### Changed
- README rewritten as a step-by-step guide (quick start, per-OS setup, all MCP clients, capture
  folders, example questions, troubleshooting). The skill now states its purpose, scope and error
  handling, and includes a worked example.

### Planned
- **Ask AI** menu inside the Wireshark app (Lua plugin).
- Optional threat-intelligence lookups (opt-in, since they send indicators to third parties).
- Comparing two captures.

## [0.2.0] - 2026-12-12

### Added
- `detect_anomalies`: port scans, host sweeps, beaconing, DNS tunneling, ARP spoofing and cleartext protocols. Each finding has a severity, thresholds and a `verify_filter`.
- `find_credentials`: cleartext logins over HTTP Basic/Bearer, HTML forms, FTP, POP3, IMAP, SMTP AUTH and Telnet. Masked by default.
- `use_tls_keys`, plus automatic detection of `<capture>.keys` and `sslkeylog.log`: decrypts TLS with SSLKEYLOGFILE key logs.
- `open_in_wireshark`: opens the user's Wireshark window with a filter applied and a packet selected.
- Hostnames (TLS SNI, HTTP Host) on conversations and in `triage`.
- `network-forensics` skill with investigation playbooks.
- Claude Code plugin and marketplace manifests.
- Synthetic test captures (`tests/data/make_synthetic.py`) and a TLS test capture.

### Changed
- Renamed the project from `wiremcp` to `wire-spectra`. Environment variables now use the `SPECTRA_` prefix.
- The default output cap is now 100 KB, to protect agent context windows.

## [0.1.0] - 2026-12-12

### Added
- MCP server and CLI over tshark, capinfos and dumpcap: `triage`, `capture_info`, `list_packets`,
  `packet_detail`, `extract_fields`, `conversations`, `follow_stream`, `tshark_stats`,
  `traffic_over_time`, `search_fields`, `list_captures`, `list_interfaces`, `export_objects`,
  `capture_live`.
- Evidence (exact commands) and limitations on every result.
- Safe runner: no shell, timeouts, output caps, early stop for paging.
