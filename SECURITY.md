# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private reporting:
**Security → Report a vulnerability** on this repository. You'll get a reply within a week.

Examples of what to report:
- A way to make wire-spectra run arbitrary commands, read files outside `SPECTRA_ROOTS`, or write
  outside the output folder.
- A way to bypass the live-capture limits or `SPECTRA_ALLOW_CAPTURE=0`.
- Secrets shown when `find_credentials` was called without `reveal=true`.

## Known risks (by design)

- **Wireshark dissector bugs.** wire-spectra runs tshark on the captures you give it, so a malicious
  capture could exploit a tshark vulnerability. Keep Wireshark updated, and analyze untrusted
  captures in a VM or container. Report those bugs to the
  [Wireshark project](https://www.wireshark.org/security/).
- **Prompt injection through traffic.** Packet contents are passed to the AI agent. The server and
  skill instruct agents to treat them as data, but a crafted capture may still try to steer an agent.
  Review agent actions when analyzing hostile captures.
- **Live capture sees real traffic.** Only enable it where you're authorized to monitor the network.
