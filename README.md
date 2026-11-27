# SSHBay

[![CI](https://github.com/SSHBay/sshbay/actions/workflows/ci.yml/badge.svg)](https://github.com/SSHBay/sshbay/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0f172a)](#build-and-test-windows)
[![Accessibility](https://img.shields.io/badge/WCAG-2.2%20AA-22c55e)](#build-and-test-windows)

A calm, native Windows desktop workspace for managing Linux (Ubuntu) servers over the OpenSSH you already use.

SSHBay connects via native OpenSSH (`ssh.exe`), trusts only host keys already pinned in `~/.ssh/known_hosts`, never asks for or stores a `sudo` password or SSH passphrase, and **never modifies `~/.ssh/config` or `~/.ssh/known_hosts`**. Built with Tauri 2, Rust, SQLite and plain TypeScript: no bundled Chromium, no resident Node server, no React.

![SSHBay Fleet Overview (Dark Theme)](docs/assets/fleet-dark.png)

## Quick links

- **[Quickstart Guide (Windows OpenSSH setup & key pinning)](docs/QUICKSTART.md)**
- **[Security Model & Reporting](SECURITY.md)**
- **[Changelog](CHANGELOG.md)** · **[Roadmap](docs/FEATURE_ROADMAP.md)** · **[SSHBay Pro (Planned)](https://sshbay.com/pro)**

---

## Features

- **Flexible server onboarding (4 workflows)**:
  1. **OpenSSH auto-discovery**: scans `~/.ssh/config` and `Include` files read-only, displays resolved `user@host:port` endpoints and `~/.ssh/known_hosts` pin status, and supports 1-click or batch import.
  2. **Quick connect (Direct OpenSSH profiles)**: enter `Host`, `User`, `Port`, and optional `IdentityFile` — or paste an existing `ssh ...` command — executed via native OpenSSH `-F none` flags without touching `~/.ssh/config`.
  3. **OpenSSH alias**: add any configured `Host` alias manually.
  4. **CSV / JSON bulk import**: import local server lists while stripping any password/secret fields automatically.
- **Fleet overview** with live CPU, memory, disk and uptime metrics, per-server environment tags and local alert thresholds.
- **Historical charts** (1h / 24h / 7d) built from local SQLite rollups.
- **Workloads and updates**: services, containers and APT packages, with selectable security/package updates.
- **Guided actions** that always show a dry-run preview and an exact change plan before anything runs, executed through a root-owned, allowlisted helper (`/usr/local/libexec/sshbay-action`) on the server.
- **Native terminal** (ConPTY + OpenSSH) with saved command snippets.
- **SSH tunnels**: start and stop `-N -L` forwards from a visual manager, and save favourites as one-click presets.
- **Backup attestations**: record backup artifacts and restore drills per server.
- **Network, security and process inspector** for listening ports, UFW firewall and live processes.
- **Read-only remote file browser** with a bounded text viewer.
- **Command palette** (`Ctrl+K`) and full dark / light themes tested to zero `axe-core` WCAG 2.2 AA violations.
- **Serve in browser** (optional): a loopback-only (`127.0.0.1`) web view protected by a 256-bit ephemeral token.
- Active SSH sessions, terminals and tunnels close automatically when Windows locks or suspends.

<details>
<summary>More screenshots: Server overview charts, Add server onboarding, and Light theme</summary>

| Server Overview & Historical Charts | Multi-Method Add Server Dialog |
| --- | --- |
| ![Server Overview (Dark)](docs/assets/overview-dark.png) | ![Add Server Discovery Dialog (Dark)](docs/assets/add-server-dark.png) |

![Fleet Overview (Light Theme)](docs/assets/fleet-light.png)

</details>

---

## Security model

- Host keys come only from your pinned `~/.ssh/known_hosts`; `@revoked` keys are rejected.
- No passwords, passphrases or private keys are captured, stored or transmitted.
- Direct OpenSSH profiles invoke `ssh.exe` with `-F none` and explicit target arguments, keeping `~/.ssh/config` untouched.
- Web access binds strictly to `127.0.0.1` and requires a rotatable 256-bit ephemeral token.
- Server-side changes run through a root-owned helper with a fixed allowlist, always after a dry-run preview.

See [SECURITY.md](SECURITY.md) for the complete invariants and vulnerability reporting guidelines.

---

## Architecture

| Layer | Technology | Location |
| --- | --- | --- |
| Desktop shell and backend | Tauri 2, Rust, SQLite (`rusqlite`, `user_version = 2`) | `src/desktop/` |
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

# Installer (NSIS)
cd src/desktop; cargo tauri build --bundles nsis
```

Run the verification suites:

```powershell
cargo clippy --manifest-path src/desktop/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src/desktop/Cargo.toml
python -m unittest discover -s tests/remote/actions -p "test_*.py"
python -m unittest discover -s tests/remote/checks -p "test_*.py"
npm --prefix src/ui test                     # Playwright + axe-core (WCAG 2.2 AA)
./scripts/Check-ReleaseGates.ps1 -Release   # <500 lines/file, URL, hygiene & license audit
node scripts/Capture-DocsScreenshots.mjs    # Refresh docs/assets/*.png
```

---

## Editions & License

The complete Open Source workspace is released under the [MIT License](LICENSE). A commercial **[SSHBay Pro](https://sshbay.com/pro)** edition is planned (`Milestone 4+` in a separate repository) to add fleet bulk operations, proactive monitoring/alerts, posture audits, long-term retention, and client reporting on top of `sshbay_lib::extensions::SshbayExtension` without limiting or degrading any Open Source feature.
