# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private vulnerability reporting ("Security" tab → "Report a vulnerability") on this repository. Include the affected version, reproduction steps and the impact you observed. You will get an acknowledgement and a fix or mitigation plan as soon as possible.

## Security invariants

SSHBay is designed around these rules. A violation of any of them is a security bug:

- **No credential capture**: `sudo` passwords, SSH passphrases, RDP passwords, and imported password fields are never requested, stored, or transmitted. SSH authentication delegates to native OpenSSH public-key / agent auth; native RDP sessions (`OS-13`) delegate login to Windows CredSSP / NLA with strict server authentication (`enablecredsspsupport:i:1`, `authentication level:i:2`), disabled local drive/smartcard/USB redirection, and ephemeral user-DACL `.rdp` files.
- **Pinned host keys**: connections trust only host keys already in `~/.ssh/known_hosts`; `@revoked` entries are rejected. Direct OpenSSH profiles invoke native OpenSSH with `-F none` and explicit target flags, so SSHBay never modifies `~/.ssh/config` or `~/.ssh/known_hosts`.
- **Loopback-only web access**: the optional "Serve in browser" mode binds to `127.0.0.1` and requires a 256-bit ephemeral token that can be rotated at any time.
- **Allowlisted server helper**: changes on the server run through a root-owned helper with a fixed allowlist, after a dry-run preview.
- **Outbound checks**: network checks block private, loopback and IPv4-mapped IPv6 targets and pin the resolved IP.
- **Session hygiene**: terminals, tunnels, active RDP sessions (including ephemeral `.rdp` files), live log streams, transfers, and SSH observations are closed when Windows locks or suspends.
