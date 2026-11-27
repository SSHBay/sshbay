# Changelog

All notable changes to **SSHBay Open Source** will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Multi-method **Add server** experience (`UX-03`):
  - Read-only OpenSSH config auto-discovery across `~/.ssh/config` and `Include` directives with `known_hosts` key-pin status indicators and 1-click / bulk import.
  - **Quick connect** direct OpenSSH profiles (`Host`, `User`, `Port`, optional `IdentityFile`) plus interactive `ssh ...` command parser, executed via `-F none` without modifying `~/.ssh/config`.
  - Local **CSV / JSON bulk import** with automatic password/secret stripping and explicit user warning.
  - Guided empty-fleet onboarding cards and method tiles.
- Brand & documentation polish (`WEB-03`):
  - New **Terminal Bay** Windows application icon suite (`sshbay.ico`, PNG icons, SVG favicon, sidebar brand mark).
  - Updated `README.md` with badges and reproducible Playwright screenshots (`scripts/Capture-DocsScreenshots.mjs`), `docs/QUICKSTART.md`, and this `CHANGELOG.md`.

### Changed
- SQLite schema version bumped to `user_version = 2` with automatic, data-preserving migration adding optional `direct_*` columns to `servers`.
- Deferred Authenticode code signing (`COM-03`) to Milestone 4; `v0.1.0` will publish an unsigned NSIS installer alongside SHA-256 checksums.

## [0.1.0-baseline] - 2026-11-27

### Added
- Complete **SSHBay Open Source** workspace (Apache-2.0 License) for managing Ubuntu Linux servers over Windows native OpenSSH (`Tauri 2 + Rust + SQLite + plain TypeScript + xterm.js + Python`).
- Fleet overview, 1h/24h/7d SQLite historical charts, systemd/Docker/PM2 workload viewer with bounded logs, APT package inventory, two-step dry-run/approve guided actions via root-owned allowlisted remote helper (`/usr/local/libexec/sshbay-action`), native ConPTY terminal with snippets, managed local SSH tunnels + presets, read-only remote file browser, HTTP health checks, backup attestations, `Ctrl+K` command palette, dark/light themes (WCAG 2.2 AA), loopback-only Web Access, and `SSHBay Pro` overview view (`https://sshbay.com/pro`).
