# SSHBay Edition Comparison

Authoritative source for what each edition contains. Priorities and effort live in [FEATURE_ROADMAP.md](FEATURE_ROADMAP.md); strategy in [PRODUCT_STRATEGY.md](PRODUCT_STRATEGY.md).

> **No Pro-exclusive feature is shipped yet.** Every Pro row below is `Planned (Pro)`. The in-app comparison is rendered directly from the typed catalog in `src/ui/src/pro-catalog.ts` (`status: "planned"`), never claiming unbuilt features as available.

## Boundary principles (Approved)

- Everything SSHBay does today stays in Open Source, forever.
- Open Source covers one operator managing servers by hand, well. Pro covers doing the same work faster, across many servers, unattended, with history, reports and integrations.
- No artificial caps on existing behaviour. (The current limits such as 128 servers, 20 packages per operation, 32 tunnel presets per server and 8 recovery attestations per server are safety and sanity bounds in the code, not upsell limits. Do not tighten them to create a Pro gap.)
- Essential security fixes ship to both editions at the same time.

## Comparison

Status values: `Implemented (OS)`, `Planned (OS)`, `Planned (Pro)`, `Planned (OS & Pro)`. Public product catalog and website disclosures follow a strict four-stage lifecycle (`Planned` -> `In Development` -> `Preview` -> `Available`); features move to `Available` only after implementation, automated testing, independent security review, and release approval.

### Server management and fleet

| Capability | Open Source (Apache-2.0) | SSHBay Pro | Status |
| --- | --- | --- | --- |
| Server registry (5-way onboarding: `~/.ssh/config` + `Include` discovery, Direct OpenSSH `-F none` / `ProxyJump`, manual alias, read-only PuTTY registry import, CSV/JSON import), search, environment tags, notes, MAC/Wake-on-LAN & reusable Zero-Secret Identity Profiles | Yes (up to 128 servers) | Same | Implemented (OS) |
| Pinned host-key trust (`pinned_known_hosts` authoritative private store + fallback `~/.ssh/known_hosts`, global `@revoked`, controlled rotation, opt-in `~/.ssh/config.d/sshbay.conf` drop-in), per-server View / Guided actions / Shell permissions | Yes | Same | Implemented (OS, Unreleased on `main` post-`v0.1.4`) |
| Unified Asset Model & multi-transport grouping (`OS-16` / `AR-05`, `ADR-008`: multiple SSH and RDP profiles per system across Linux, Windows, macOS, Other, Unknown; manual Merge/Split; explicit `ManagementState`) | Yes | Same (extended with `(asset_id, identity_epoch)` security inventory, audits, advisories & fleet views) | Implemented (OS) |
| Fleet-wide bulk operations with staged rollout (canary, tag groups) | No | Yes | Planned (Pro) |
| Client / project workspaces | No | Yes | Planned (Pro) |

### Monitoring and history

| Capability | Open Source (Apache-2.0) | SSHBay Pro | Status |
| --- | --- | --- | --- |
| Live CPU, memory, disk, uptime while the app is open | Yes | Same | Implemented (OS) |
| Live Container & Systemd Log Streaming (`-f`) and Compose Stack Actions (`OS-09`) | Yes | Same | Implemented (OS) |
| Systemd Timers, Cron, Firewall & SSH-Agent Key Inspector (`OS-10`) | Yes | Same | Implemented (OS) |
| 1h / 24h / 7d history from local SQLite rollups (7-day retention) | Yes | Same | Implemented (OS) |
| Local threshold flags (CPU / RAM / disk) in Fleet and Overview | Yes | Same | Implemented (OS) |
| Long-term retention (beyond 7 days), trends, capacity forecasting | No | Yes | Planned (Pro) |

### Health checks and alerting

| Capability | Open Source (Apache-2.0) | SSHBay Pro | Status |
| --- | --- | --- | --- |
| Public HTTPS health checks run on demand (private/loopback targets blocked) | Yes | Same | Implemented (OS) |
| Helper local loopback HTTP checks (`OS-05` via explicit helper allowlist) | Yes | Same | Implemented (OS) |
| Scheduled background checks and external alerts (HTTPS webhooks for Discord, Slack, Telegram, ntfy & generic HMAC-SHA256, plus Windows notifications & SMTP email) | No | Yes | Planned (Pro) |

### Guided operations, processes, containers and automation

| Capability | Open Source (Apache-2.0) | SSHBay Pro | Status |
| --- | --- | --- | --- |
| Systemd and Docker workload inventory, bounded 60-line logs | Yes | Same | Implemented (OS) |
| Interactive process management (inspect sockets/cmdline/cgroup, guarded signals protecting system daemons) | Yes | Same (plus fleet bulk signals) | Implemented (OS) |
| Single-host Docker & Podman management (lifecycle, tail logs, exec shell, inspect, images, volumes, networks, Compose) | Yes | Same (plus multi-host Compose/GitOps rollouts & drift) | Implemented (OS) / Planned (PRO-10) |
| APT update view (security / Ubuntu / third-party / held) | Yes | Same | Implemented (OS) |
| Guided allowlisted restarts, APT package list refresh, version-pinned package updates (up to 20 packages), and opt-in `sshd` Post-Quantum KEX drop-in (`05-sshbay-pq-kex.conf`) with dry-run, SHA-256 manifest, approval and verification via the root-owned helper | Yes | Same | Implemented (OS) |
| Scheduled maintenance windows and unattended allowlisted automation | No | Yes | Planned (Pro) |

### Security and compliance

| Capability | Open Source (Apache-2.0) | SSHBay Pro | Status |
| --- | --- | --- | --- |
| On-demand diagnostics: listening ports, firewall, sessions, top processes, container stats, and SSH Post-Quantum KEX (`OS-15` client/connection diagnostics, verified Win32-OpenSSH opt-in & guided `sshd` PQ-KEX drop-in) | Yes | Same | Implemented (OS) |
| Windows lock/suspend closes sessions, terminals and tunnels | Yes | Same | Implemented (OS) |
| Cross-platform agentless security posture audits, hardening checks & drift detection (`PRO-03`: Linux SSH/UFW/ports/containers; Windows Defender/Firewall/BitLocker/NLA/Updates/Secure Boot-TPM/SMB over PowerShell-SSH; macOS FileVault/Gatekeeper/SIP/XProtect/Firewall/Updates over SSH; explicit permission & `ManagementState` distinction) | No | Yes | Planned (Pro) |
| Cross-platform Security & Advisories workspace & local vulnerability/lifecycle correlation (`PRO-19`: opt-in searchable/filterable/sortable feed across Ubuntu USN/OVAL, MSRC CSAF v3.0, Apple GDMF + Apache-2.0 SOFA, Homebrew, CISA KEV, FIRST EPSS, license-filtered OSV; zero inventory upload, zero HTML scraping, desktop-only allowlisted source links) | No | Yes | Planned (Pro) |

### Terminal, files and tunnels

| Capability | Open Source (Apache-2.0) | SSHBay Pro | Status |
| --- | --- | --- | --- |
| Native ConPTY + OpenSSH terminal (per-server Close-on-Exit, Keepalive, default directory), saved command snippets (up to 200 custom, JSON export/import) | Yes | Same | Implemented (OS) |
| Terminal Split-Broadcast Mode & Drag-and-Drop File Upload (`OS-11`) | Yes | Same | Implemented (OS) |
| SSH tunnel manager (`-N -L`, `-R`, `-D` SOCKS5, up to 32 presets per server) | Yes | Same | Implemented (OS) |
| Dual-pane file manager over SSH ("SSHBay Commander", `OS-08`: Local <-> Remote & Remote <-> Remote, keyboard-first, F3 Text/Hex viewer, SHA-256 transfers, chmod) | Yes | Same (plus Pro Commander Power-Tools) | Implemented (OS) / Planned (PRO-15) |
| Shared SFTP/SCP Transfer Engine (`FUT-03` / `ADR-010`: SFTP v3 over verified `ssh.exe -s sftp`, Modern SCP & explicit opt-in Legacy `scp -O`, bounded session Transfer Queue, recursive directory transfers, interactive client-mediated `Server A <-> Server B` copy with `ForwardAgent=no`, WSL2 local pane, and parameterized transfer templates with Wrong-Shell Guard) | Yes | Same (shared core transfer engine) | Implemented (OS, Unreleased on `main` post-`v0.1.4`) |
| Detachable & Re-dockable Multi-Window Tool Panes (`OS-12`) | Yes | Same | Implemented (OS) |
| Pro Commander Power-Tools (`PRO-15`: Persistent Cross-Restart Transfer Workflows, Fleet 1-to-N File Distribution, Asymmetric Directory Sync & Compare, Multi-Rename Tool, `F4` Validated Diff Edit, Remote Archive Browsing, FTPS with unencrypted FTP disabled by default if introduced, and Client Transfer Audit Exports) | No | Yes | Planned (Pro) |
| Validated remote config editing with diff, syntax check and auto-backup | No | Yes | Planned (Pro) |

### Remote desktop and hybrid Windows fleets

| Capability | Open Source (Apache-2.0) | SSHBay Pro | Status |
| --- | --- | --- | --- |
| Native RDP launcher & 1-click RDP-over-SSH tunnel (`-L`) with opt-in per-profile `127.0.x.y` loopback IP isolation + guided CredSSP wizard (`OS-20`), 5-page Display/Security/Redirection/Experience modal, strict NLA (Level 2 default, optional Level 1 warn), zero stored passwords (CredMan/CredSSP), opt-in Drive Redirection warning, standalone JSON export/import, session control & lock teardown (`OS-13`) | Yes | Same | Implemented (OS; `OS-20` Unreleased on `main` post-`v0.1.4`) |
| RD Gateway launch augmentation, parent/child policy template inheritance, RDP session audit reports, plus embedded multi-session Rust `IronRDP` workspace & agentless Windows Server telemetry over native Windows OpenSSH (`PRO-16`) | No | Yes | Planned (Pro) |

### Reporting and exports

| Capability | Open Source (Apache-2.0) | SSHBay Pro | Status |
| --- | --- | --- | --- |
| Operation activity log (90-day local history) | Yes | Same | Implemented (OS) |
| Manual backup and restore-drill attestations (up to 8 per server) | Yes | Same | Implemented (OS) |
| Per-server operator notes & selective secret-free JSON workspace backup v2 (`Skip`/`Update` conflict mode) | Yes | Same | Implemented (OS) |
| Client-ready reports and exports (PDF / Markdown / CSV / JSON) | No | Yes | Planned (Pro) |

### Workspace and team

| Capability | Open Source (Apache-2.0) | SSHBay Pro | Status |
| --- | --- | --- | --- |
| Command palette (`Ctrl+K`), dark / light / system themes | Yes | Same | Implemented (OS) |
| Multi-language Settings selector (extensible i18n catalogs across all languages) & built-in contextual help (`?` tunnel/workflow guides) | Yes | Same | Implemented (OS) |
| Loopback-only "Serve in browser" with a 256-bit ephemeral token | Yes | Same | Implemented (OS) |
| Signed, opt-in GitHub Releases updater (off by default, zero background phone-home) | Yes | Same (Pro channel) | Implemented (OS) |
| Encrypted multi-device settings sync (E2EE), shared zero-secret baseline/policy packs | No | Yes | Planned (Pro) |
| Self-hosted 24/7 headless monitor & team RBAC server + external HTTPS probes | No | Yes | Planned (Pro) |
| Local CLI (`sshbay-cli`) and opt-in local automation engine (`ADR-011`) | Single-asset Unified Asset queries (`os_family`/`management_state`), asset status, read-only health checks, tunnel and operation listing, doctor diagnostics, and JSON output over an opt-in mutually authenticated Windows Named Pipe (disabled by default; `OS-14`) | Extends the shared CLI/Named Pipe engine with fleet status summaries, cross-platform posture and advisory queries/collection, fleet diagnostics, and scoped client audit report exports (`PRO-11`) | Implemented (OS, Unreleased post-`v0.1.4`) / Planned (Pro) |

### AI assistance and controlled AI-agent integration

| Capability | Open Source (Apache-2.0) | SSHBay Pro | Status |
| --- | --- | --- | --- |
| Controlled local MCP gateway for external AI agents (`PRO-17`, `sshbay-mcp`, `ADR-007` & `ADR-008`): opt-in `stdio`-only server over User-SID + session-authenticated local IPC with architecturally enforced read-only Unified Asset telemetry/log/posture/advisory tools (explicit `os_family`, `identity_epoch`, and `management_state`), dry-run-only `propose_change_plan` for eligible Linux helper targets (re-validated and manually approved solely in SSHBay UI), default cross-platform pseudonymization with consistent aliases, and zero secret or shell exposure | No | Yes | Planned (Pro) |
| Phased opt-in in-app AI operations assistant (`PRO-12`, `ADR-007` & `ADR-008`): BYOK API keys (with desktop-only static `https://` key-page links) & local models, central cross-platform pseudonymization and explicit pre-send redaction preview, Phase 1 read-only log/error/advisory/posture diagnostic cards + safe in-app view jumps, and Phase 2 update/advisory/report summaries + separately opt-in Copy-only command drafts (`bash`/`sh`/`zsh`/`pwsh`/`powershell`/`cmd`) in an additive Pro AI draft table (zero shell execution, zero PTY write, no analytics) | No | Yes | Planned (Pro) |

### Licensing and support

| Capability | Open Source (Apache-2.0) | SSHBay Pro | Status |
| --- | --- | --- | --- |
| License | Apache-2.0 | Commercial (Perpetual fallback + 1-year updates, offline Ed25519 key) | Planned (Pro, ADR-004) |
| Support | Community (GitHub issues) | Priority support | Planned (Pro) |
