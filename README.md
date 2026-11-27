# SSHBay

A calm, native Windows desktop workspace for managing Linux (Ubuntu) servers over the OpenSSH you already use.

SSHBay reads your `~/.ssh/config`, trusts only the host keys pinned in `~/.ssh/known_hosts`, and never asks for or stores a `sudo` password or SSH passphrase. It is built with Tauri 2, Rust, SQLite and plain TypeScript: no bundled Chromium, no resident Node server, no React.

## Features

- **Fleet overview** with live CPU, memory, disk and uptime metrics, per-server tags and local alert thresholds.
- **Historical charts** (1h / 24h / 7d) built from local SQLite rollups.
- **Workloads and updates**: services, containers and packages, with selectable package updates.
- **Guided actions** that always show a dry-run preview and an exact change plan before anything runs, executed through a root-owned, allowlisted helper on the server.
- **Native terminal** (ConPTY + OpenSSH) with saved command snippets.
- **SSH tunnels**: start and stop `-N -L` forwards from a visual manager, and save favourites as one-click presets.
- **Backup attestations**: record backup artifacts and restore drills per server.
- **Network, security and process inspector** for listening ports, firewall and live processes.
- **Read-only remote file browser** with a bounded text viewer.
- **Command palette** (`Ctrl+K`) for fuzzy navigation.
- **Serve in browser** (optional): a loopback-only web view protected by a 256-bit ephemeral token.
- Live SSH sessions, terminals and tunnels close automatically when Windows locks or suspends.

## Security model

- Host keys come only from your pinned `known_hosts`; revoked keys are rejected.
- No passwords or passphrases are captured or transmitted.
- Web access binds to `127.0.0.1` only and requires the ephemeral token.
- Server-side changes go through a root-owned helper with a fixed allowlist.

See [SECURITY.md](SECURITY.md) for details and how to report a vulnerability.

## Architecture

| Layer | Technology | Location |
| --- | --- | --- |
| Desktop shell and backend | Tauri 2, Rust, SQLite (`rusqlite`) | `src/desktop/` |
| User interface | Plain TypeScript + Vite + xterm.js | `src/ui/` |
| Ubuntu helper and checks | Python | `src/remote/` |
| Tests | Rust, Python `unittest`, Playwright + axe-core | `src/desktop/`, `tests/` |

## Build and test (Windows)

Prerequisites: Rust (stable), Node.js 20+, Python 3.10+, WebView2 (included in Windows 11), and `cargo install tauri-cli` for the installer.

```powershell
npm --prefix src/ui install
npm --prefix src/ui run build
cargo build --release --manifest-path src/desktop/Cargo.toml
./scripts/Install-SSHBayShortcut.ps1        # optional Start Menu shortcut

# Installer (NSIS)
cd src/desktop; cargo tauri build --bundles nsis
```

Run the test suites:

```powershell
cargo test --manifest-path src/desktop/Cargo.toml
python -m unittest discover -s tests/remote/actions -p "test_*.py"
python -m unittest discover -s tests/remote/checks -p "test_*.py"
npm --prefix src/ui test        # Playwright + axe-core (WCAG 2.2 AA)
```

## Editions & License

The core is released under the [MIT License](LICENSE). A commercial **[SSHBay Pro](https://sshbay.com/pro)** edition is planned to add fleet bulk operations, proactive monitoring/alerts, posture audits, long-term retention, and client reporting on top of the complete Open Source core without limiting any Open Source feature.
