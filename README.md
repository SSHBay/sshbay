<div align="center">

<p>
  <img src="src/desktop/icons/128x128@2x.png" alt="SSHBay logo" width="96" height="96" />
</p>

<h1>SSHBay</h1>

<p><strong>A calm Windows workspace for managing servers over native OpenSSH.</strong></p>

<p>
  <a href="https://sshbay.com">sshbay.com</a> ·
  <a href="docs/QUICKSTART.md">Quickstart</a> ·
  <a href="SECURITY.md">Security Model</a> ·
  <a href="docs/FEATURE_ROADMAP.md">Roadmap</a> ·
  <a href="https://sshbay.com/pro">SSHBay Pro (Planned)</a>
</p>

<p>
  <img src="https://img.shields.io/badge/Tauri_2-Rust-ea580c?logo=tauri&logoColor=white" alt="Tauri 2 + Rust" />
  <img src="https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white" alt="TypeScript strict" />
  <img src="https://img.shields.io/badge/SQLite-WAL_v4-003B57?logo=sqlite&logoColor=white" alt="SQLite WAL v4" />
  <img src="https://img.shields.io/badge/OpenSSH-native-0f172a" alt="Native OpenSSH" />
  <a href="#build-and-test-windows"><img src="https://img.shields.io/badge/WCAG-2.2%20AA-22c55e" alt="WCAG 2.2 AA" /></a>
  <a href="https://github.com/SSHBay/sshbay/actions/workflows/ci.yml"><img src="https://github.com/SSHBay/sshbay/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-2563eb" alt="Apache-2.0 License" /></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-welcome-38d591" alt="PRs welcome" /></a>
</p>

<p>
  <a href="https://github.com/SSHBay/sshbay/releases"><img height="36" src="https://img.shields.io/badge/Download_for_Windows_x64-v0.1.4-0078D4?style=for-the-badge&logo=windows&logoColor=white" alt="Download for Windows x64" /></a>&nbsp;&nbsp;
  <a href="docs/FEATURE_ROADMAP.md#11-future-development-opportunities"><img height="36" src="https://img.shields.io/badge/macOS_(Apple_Silicon_%26_Intel)-Planned-1e293b?style=for-the-badge&logo=apple&logoColor=white" alt="macOS Planned" /></a>&nbsp;&nbsp;
  <a href="docs/FEATURE_ROADMAP.md#11-future-development-opportunities"><img height="36" src="https://img.shields.io/badge/Linux_(.deb_%2F_AppImage)-Planned-1e293b?style=for-the-badge&logo=linux&logoColor=white" alt="Linux Planned" /></a>
</p>

</div>

SSHBay connects via native OpenSSH (`ssh.exe`), resolves host-key trust through its private-DACL `%LOCALAPPDATA%\SSHBay\pinned_known_hosts` store and `~/.ssh/known_hosts` (with global `@revoked` enforcement and zero silent auto-acceptance), never asks for or stores a `sudo` password or SSH passphrase, and **never modifies `~/.ssh/config` or `~/.ssh/known_hosts` by default** (explicit opt-in backup-protected export and managed `~/.ssh/config.d/sshbay.conf` drop-in are available in Settings). Current `v0.1.x` releases target Linux hosts over SSH (with full guided helper actions on Ubuntu LTS) and include native RDP-over-SSH profiles for Windows and xrdp hosts; multi-distro Linux helpers and agentless Windows telemetry are on the roadmap. Built with Tauri 2, Rust, SQLite, and plain TypeScript without a bundled Chromium runtime.

![SSHBay Fleet Overview (Dark Theme)](docs/assets/fleet-dark.png)

---

## Install

One command downloads the release package from GitHub Releases, verifies its `SHA-256` digest against `SHA256SUMS.txt`, and launches setup:

```powershell
# Windows PowerShell
irm https://sshbay.com/install.ps1 | iex
```

```bash
# WSL (installs Windows desktop app) · macOS & Linux native builds Planned
curl -fsSL https://sshbay.com/install.sh | bash
```

**Direct Windows downloads (`.exe` / `.msi`):** Prefer downloading an installer file directly? Grab either **`SSHBay_0.1.4_x64-setup.exe`** (per-user NSIS setup, no admin prompt required) or **`SSHBay_0.1.4_x64_en-US.msi`** (per-machine `C:\Program Files\SSHBay\` Windows Installer for `msiexec` and managed rollouts) alongside `SHA256SUMS.txt` from **[GitHub Releases](https://github.com/SSHBay/sshbay/releases)**. The `v0.1.4` installers ship unsigned with verified `SHA-256` checksums; Authenticode signing is scheduled for Milestone 5.

**Platform status:** Running `install.sh` inside WSL (or Git Bash) installs the Windows desktop app on your host today. Native macOS (`arm64` & `x64` `.dmg`) and Linux (`x86_64` & `aarch64` `.deb` / `.AppImage`) desktop builds are **Planned** ([Milestone 7 (`FUT-02`)](docs/FEATURE_ROADMAP.md#11-future-development-opportunities)).

The installer contacts `api.github.com` to resolve the latest release tag and `github.com/SSHBay/sshbay/releases` (following release asset redirects to `*.githubusercontent.com`) to download the package and `SHA256SUMS.txt`. Pinning `SSHBAY_VERSION` (or `--version`) skips the GitHub API lookup, not the release download. See the [privacy policy](https://sshbay.com/privacy/) for the complete network boundaries.

Want the `.msi` package, a pinned version, or a verified download without launching setup?

```powershell
# Windows PowerShell: select .msi and pin a release tag (add $env:SSHBAY_DOWNLOAD_ONLY = "1" to save without running)
$env:SSHBAY_FORMAT = "msi"; $env:SSHBAY_VERSION = "v0.1.4"; irm https://sshbay.com/install.ps1 | iex
```

---

## Features

- **Flexible server & RDP onboarding (6 tabs in `+ Add server`)**:
  1. **OpenSSH auto-discovery**: scans `~/.ssh/config` and `Include` files read-only, displays resolved `user@host:port` endpoints and `~/.ssh/known_hosts` pin status, and supports 1-click or batch import.
  2. **Quick connect (Direct OpenSSH profiles)**: enter `Host`, `User`, `Port`, optional `IdentityFile` (with read-only `~/.ssh/` key scan, native browse dialog, and 1-click `ssh-add`), reusable **Zero-Secret Identity Profiles**, and optional `ProxyJump (-J)` (or paste an existing `ssh ...` command) with non-mutating **Test SSH & agent** latency/host-key/agent/PQ-KEX diagnostics, executed via native OpenSSH `-F none` flags without touching `~/.ssh/config`.
  3. **OpenSSH alias**: add any configured `Host` alias manually.
  4. **From PuTTY (read-only)**: imports SSH sessions from `HKCU\Software\SimonTatham\PuTTY\Sessions` while excluding Telnet/Rlogin/Raw/Serial, stripping `-A` Agent Forwarding, and flagging `.ppk` files.
  5. **CSV / JSON bulk import**: import local server lists while stripping any password/secret fields automatically.
  6. **Remote Desktop (RDP)**: configure native Windows `mstsc.exe` profiles directly from the unified 5-page RDP modal.
- **Fleet overview** with live CPU, memory, disk and uptime metrics, per-server environment tags, local alert thresholds, MAC address + local UDP **Wake-on-LAN**, and secret-free **Operator notes & runbook** per host.
- **Historical charts** (1h / 24h / 7d) built from local SQLite rollups, with configurable **Local / UTC** timestamp display (`Settings`).
- **Workloads, containers, live logs & updates**: inspect systemd units, manage single-host Docker and Podman containers and Compose stacks (`up`/`restart`/`down`), stream live logs (`journalctl -f` / `docker logs -f`), and review APT package updates with a pre-check when the remote helper is not yet installed.
- **Guided actions & 4-step helper setup wizard** showing OS compatibility (`Ubuntu LTS`), exact change plan and SHA-256 verification before anything runs through the root-owned allowlisted helper (`/usr/local/libexec/sshbay-action`), including optional opt-in guided `sshd` Post-Quantum KEX drop-in hardening (`05-sshbay-pq-kex.conf`), plus actionable 1-click error guidance across common SSH, tunnel, and helper error codes.
- **Native terminal** (ConPTY + OpenSSH) with per-server **Close on Exit**, **SSH Keepalive** (`ServerAliveInterval`), and **Default remote directory**, up to 200 saved command snippets (with standalone JSON export/import), **scrollback search (`Ctrl+Shift+F`)**, **side-by-side split view with opt-in Broadcast Input**, **drag-and-drop remote file upload**, and **transcript `.log.txt` export**.
- **SSHBay Commander & unified SFTP/SCP transfers**: keyboard-first Local <-> Remote, WSL2 (`\\wsl.localhost\<distro>`), and client-mediated Remote <-> Remote (`ForwardAgent=no`) file manager (`F2`, `F3`, `F5`-`F9`, `Alt+Enter`, `Ctrl+T`/`Ctrl+W` tabs, `Ctrl+D` Directory Hotlist, `F3` Text/Hex Viewer, `chmod`, symlink inspection, recursive directory transfers, persistent Transfer Dock queue with speed/ETA/resume/cancel, pure-Rust SFTP v3 over verified `ssh.exe -s sftp` plus verified `scp.exe` and explicit opt-in Legacy `-O` quarantine, and shell-quoted `Copy as SCP/SFTP Command`).
- **SSH tunnels & 1-click RDP-over-SSH (`OS-13` / `OS-20`)**: start and stop loopback-only local (`-L`), remote (`-R`), and dynamic SOCKS5 (`-D`) forwards with local port-conflict preflight, JSON preset export/import, and unlimited native Windows RDP (`mstsc.exe`) profiles via the shared 5-page RDP modal (opt-in per-profile `127.0.x.y` loopback IP isolation + guided CredSSP/Credential Manager wizard, Display/QHD/4K presets, Dynamic Resolution, strict NLA+TLS `authentication level:i:2` default, optional Level 1 warning mode for xrdp/LAN while Level 0 remains blocked, Restricted Admin, peripheral redirection off by default except clipboard, explicit opt-in with security warning for local drive redirection while raw USB/COM/POS remain permanently disabled, Windows Credential Manager `TERMSRV` delegation, standalone JSON export/import, and Activity Log tracking).
- **Post-Quantum SSH KEX diagnostics & verified Win32-OpenSSH opt-in (`OS-15`)**: classifies negotiated `PQ-Hybrid` vs. `Classical` KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), offers an optional Settings toggle preferring `%ProgramFiles%\OpenSSH\` only after offline `WinVerifyTrust` Microsoft Authenticode + admin-owner SID verification (with automatic `System32\OpenSSH` fallback), reports read-only `sshd -T` KEX posture on `Access & checks`, and supports opt-in allowlisted `05-sshbay-pq-kex.conf` hardening with pre-reload `sshd -t`/`-T` validation and automatic rollback.
- **Detachable multi-window tool panes (`OS-12`)**: pop out Terminal, SSHBay Commander, Live Logs, or Network & Tunnels into independent Tauri desktop windows and dock them back without dropping SSH connections.
- **Unified Assets, backup attestations & Selective Workspace Backup v2**: group SSH and RDP profiles representing the same host under **Unified Assets** without sharing credentials or permissions, inspect verified pre-v4 SQLite snapshots under Desktop Settings, record backup artifacts/drills per server, and export/import **secret-free JSON workspace backups** with 9 selectable sections, `Skip existing` / `Update existing` conflict policy, up to 200 custom snippets, Zero-Secret Identity Profiles, and automatic secret stripping.
- **Network, security and system inspectors**: read-only listening ports, structured UFW firewall rules, systemd timers, cron jobs, live processes with guarded signals, and local Windows `ssh-agent` public-key inspection.
- **Signed, opt-in application updater**: off by default (zero background phone-home unless enabled or manually checked in Settings).
- **Command palette** (`Ctrl+K`), built-in English & German (`de`) localization (plus custom JSON language packs), keyboard-accessible `?` contextual field popovers and inline guides, and full dark / light themes tested to zero `axe-core` WCAG 2.2 AA violations.
- **Serve in browser** (optional): a loopback-only (`127.0.0.1`) web view protected by a 256-bit ephemeral token. An authenticated browser session can also run server operator actions (container, Compose, process and remote file actions), and it can open SSH terminals and container exec shells, so it has a full shell on every server with the Interactive shell permission.
- Active SSH sessions, terminals, tunnels, transfers, live log streams, and RDP sessions close automatically when Windows locks or suspends.

<details>
<summary>More screenshots: Server overview charts, Add server onboarding, and Light theme</summary>

| Server Overview & Historical Charts | Multi-Method Add Server Dialog |
| --- | --- |
| ![Server Overview (Dark)](docs/assets/overview-dark.png) | ![Add Server Discovery Dialog (Dark)](docs/assets/add-server-dark.png) |

![Fleet Overview (Light Theme)](docs/assets/fleet-light.png)

</details>

---

## Security model

- Host keys come strictly from SSHBay's private-DACL `pinned_known_hosts` store (authoritative per endpoint when pinned) or `~/.ssh/known_hosts` / global `known_hosts` when unpinned; `@revoked` keys and CAs fail closed globally across all files.
- No passwords, passphrases or private keys are captured, stored or transmitted.
- Direct OpenSSH profiles invoke `ssh.exe` with `-F none` and explicit target arguments, keeping `~/.ssh/config` untouched unless the operator explicitly enables the opt-in `~/.ssh/config.d/sshbay.conf` drop-in.
- Web access binds strictly to `127.0.0.1` and requires a rotatable 256-bit ephemeral token.
- Privileged server changes (APT package list refresh, package updates, restarts of allowlisted services, and the opt-in `sshd` PQ-KEX drop-in) run through a root-owned helper with a fixed allowlist, always after a dry-run preview. Container, Compose, process and file actions run over SSH as your login user, outside the helper, once that server's Interactive shell permission is on.

See [SECURITY.md](SECURITY.md) for the complete invariants and vulnerability reporting guidelines.

---

## Architecture

| Layer | Technology | Location |
| --- | --- | --- |
| Desktop shell and backend | Tauri 2, Rust, SQLite (`rusqlite`, `user_version = 4`) | `src/desktop/` |
| User interface | Plain TypeScript + Vite + xterm.js | `src/ui/` |
| Ubuntu helper and checks | Python 3 | `src/remote/` |
| Tests & screenshot tooling | Rust, Python `unittest`, Playwright + `axe-core` | `src/desktop/`, `tests/`, `scripts/` |

---

## Build and test (Windows)

Prerequisites: Rust (stable), Node.js 22+, Python 3.10+, WebView2 (included in Windows 11), and `cargo install tauri-cli` for packaging.

```powershell
npm --prefix src/ui install
npm --prefix src/ui run build
cargo build --release --manifest-path src/desktop/Cargo.toml
./scripts/Install-SSHBayShortcut.ps1        # optional Start Menu shortcut

# Installers (NSIS .exe & WiX .msi)
cd src/desktop; cargo tauri build --bundles nsis,msi
```

Run the verification suites:

```powershell
cargo clippy --manifest-path src/desktop/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src/desktop/Cargo.toml
python -m unittest discover -s tests/remote/actions -p "test_*.py"
python -m unittest discover -s tests/remote/checks -p "test_*.py"
pwsh -NoProfile -File tests/scripts/Install-SSHBay.Tests.ps1
pwsh -NoProfile -File tests/scripts/Install-UbuntuProductionActions.Tests.ps1
pwsh -NoProfile -File tests/scripts/Sign-WindowsArtifact.Tests.ps1
pwsh -NoProfile -File tests/scripts/Prepare-ReleaseVersion.Tests.ps1
pwsh -NoProfile -File tests/scripts/Verify-BundlePackaging.Tests.ps1
npm --prefix src/ui test                     # Playwright + axe-core (WCAG 2.2 AA)
./scripts/Check-ReleaseGates.ps1 -Release   # <500 lines/file, URL, hygiene & license audit
node scripts/Capture-DocsScreenshots.mjs    # Refresh docs/assets/*.png
```

---

## Editions & License

The complete Open Source workspace is released under the [Apache License, Version 2.0](LICENSE) (with attribution and Section 6 trademark terms in [NOTICE](NOTICE)). A commercial **[SSHBay Pro](https://sshbay.com/pro)** edition is planned (`Milestone 4+` in a separate repository) to add fleet bulk operations, proactive monitoring/alerts, posture audits, long-term retention, client reporting, optional self-hosted 24/7 team monitoring, zero-knowledge E2EE sync, and shareable baseline packs on top of `sshbay_lib::extensions::SshbayExtension` without limiting or degrading any Open Source feature.
