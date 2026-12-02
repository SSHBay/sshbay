# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private vulnerability reporting ("Security" tab -> "Report a vulnerability") on this repository. Include the affected version, reproduction steps and the impact you observed. You will get an acknowledgement and a fix or mitigation plan as soon as possible.

## Security invariants

SSHBay is designed around these rules. A violation of any of them is a security bug:

- **No credential capture**: `sudo` passwords, SSH passphrases, RDP passwords, and imported password fields are never requested, stored, or transmitted. SSH authentication delegates to native OpenSSH public-key / agent auth (including zero-secret local Identity Profiles storing only usernames, domains, key paths, and public-key fingerprints); native RDP sessions (`OS-13`) delegate login to Windows CredSSP / NLA and Windows Credential Manager (`TERMSRV`) with strict server authentication by default (`enablecredsspsupport:i:1`, `authentication level:i:2`), optional per-profile Level 1 warning mode for self-signed LAN/xrdp hosts (Level 0 is strictly forbidden), ephemeral user-DACL `.rdp` files, all peripheral redirection disabled by default except clipboard, explicit per-profile opt-in with security warning for local drive/printer/microphone/smartcard redirection, and raw USB (`usbdevicestoredirect:s:`), COM, and POS device redirection permanently disabled.
- **Pinned host keys & verified OpenSSH client selection**: connections trust only host keys already in `~/.ssh/known_hosts`; `@revoked` entries are rejected. Direct OpenSSH profiles invoke native OpenSSH with `-F none` and explicit target flags, and `ProxyJump (-J)` chains expand into nested `-F none` `ProxyCommand` invocations enforcing `StrictHostKeyChecking=yes`, `BatchMode=yes`, and `known_hosts` verification on every hop, so SSHBay never modifies `~/.ssh/config` or `~/.ssh/known_hosts`. OpenSSH binaries resolve exclusively from `%SystemRoot%\System32\OpenSSH\` by default, or from `%ProgramFiles%\OpenSSH\` when opted in via Settings only after checking non-reparse regular files, Windows admin-owner SIDs (`SYSTEM`, `BUILTIN\Administrators`, `TrustedInstaller`), and offline `WinVerifyTrust` Microsoft Authenticode signatures across `ssh.exe`, `ssh-keygen.exe`, and `ssh-add.exe` together (no arbitrary `PATH` lookup or custom binary paths).
- **Loopback-only web access**: the optional "Serve in browser" mode binds to `127.0.0.1`, enforces loopback `Host`/same-origin checks and failed-auth rate limiting, requires a rotatable 256-bit ephemeral token, and blocks desktop-only commands (`403 desktopOnlyCommand`, including local Commander filesystem access, launching `mstsc.exe`, detaching windows, Web Access settings, and app update installs).
- **Local filesystem isolation (Commander)**: SSHBay Commander blocks listing, reading, transferring, or modifying paths inside `~/.ssh` and `%LOCALAPPDATA%\SSHBay` (including via symlinks and Windows NTFS junctions/reparse points) and blocks destructive operations on filesystem roots and protected OS/user directories.
- **Allowlisted server helper**: changes on the server run through the root-owned helper (`/usr/local/libexec/sshbay-action`, policy `/etc/sshbay-actions/policy.json`) with a fixed allowlist, after a SHA-256 dry-run manifest preview and explicit user approval. `ssh.service` and `sshd.service` remain permanently forbidden in `serviceRestart`; optional `configureSshdPqKex` requires explicit `sshd.allowPqKexDropIn: true` policy opt-in, writes only root-owned `/etc/ssh/sshd_config.d/05-sshbay-pq-kex.conf`, verifies `sshd -t` and `sshd -T` before running `systemctl reload` (never `restart`), and rolls back automatically on any validation or reload failure.
- **Outbound checks**: network checks block private, loopback and IPv4-mapped IPv6 targets and pin the resolved IP.
- **Session hygiene**: spawned `ssh.exe` and `mstsc.exe` child processes are bound to a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), and terminals, tunnels, active RDP sessions (including ephemeral `.rdp` files), live log streams, transfers, and SSH observations are closed automatically when Windows locks or suspends.
