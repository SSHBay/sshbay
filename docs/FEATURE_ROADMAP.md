# SSHBay Feature Roadmap

Authoritative source for prioritized work items, editions, dependencies, and current status. Strategy rules live in [PRODUCT_STRATEGY.md](PRODUCT_STRATEGY.md), edition boundaries in [EDITION_COMPARISON.md](EDITION_COMPARISON.md), and architectural trade-offs in [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md).

> **Collaborative Roadmap Notice:** This is a living document reviewed, refined, and reprioritized together between the owner and coding agents step by step. Every item below is **Proposed** unless explicitly marked **Approved**, **In Progress**, or **Implemented**. Do not begin implementing commercial licensing or Pro features outside explicit milestone approvals.

## Status & Field Legend

- **Priority:** `P0` (Critical / Next), `P1` (High), `P2` (Medium), `P3` (Low / Exploratory)
- **Edition:** `Open Source` (Apache-2.0), `Pro` (Commercial), `Shared` (Core infrastructure benefiting both)
- **Effort:** `S` (≤ 1-2 days), `M` (3-5 days), `L` (1-2 weeks), `XL` (2+ weeks)
- **Status:** `Proposed`, `Approved`, `In Progress`, `Implemented`, `Deferred`

---

## 1. Open Source Features

| ID | Item | Priority | Edition | Expected User Benefit | Effort | Dependencies | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| OS-01 | Dedicated in-app "SSHBay Pro" view, sidebar entry, palette command, and Settings card | P0 | Open Source | Transparently explains Pro benefits & edition comparison from a typed status catalog without nagging | S | SH-01, AR-01 | Implemented |
| OS-02 | Clean first-run onboarding when zero servers are registered (replacing hardcoded default seed) | P0 | Open Source | New public users start with a clear empty state and guided `~/.ssh/config` import instead of an unfamiliar alias | S | - | Implemented |
| OS-03 | Remote helper 4-step installation wizard UX, non-Ubuntu distribution clear capability notices, `ProxyJump (-J)` & SSH connection test diagnostics | P1 | Open Source | Smooths guided-actions setup on fresh Ubuntu hosts, clarifies supported distros, and validates bastion/`known_hosts` reachability before saving | M | - | Implemented |
| OS-04 | Expanded SSH tunnels (`-L`/`-R`/`-D` SOCKS5), port-conflict preflight, preset JSON import/export, terminal search/split/export, SHA-256 file download, operator notes & secret-free backup, plus signed opt-in updater | P1 | Open Source | Gives solo operators complete daily-driver SSH ergonomics locally without credentials leaving OpenSSH | M | - | Implemented |
| OS-05 | Optional local-probe endpoint support (via explicit helper allowlist) alongside public HTTPS checks | P2 | Open Source | Lets solo operators verify loopback-bound services before/after restarts without exposing ports publicly | M | AR-04 | Implemented |
| OS-06 | Interactive process management in Network & tunnels and Workloads - search, sort (CPU/RAM/PID/User), inspect (`cmdline`, open sockets, systemd cgroup, PPID/RSS), and guarded signals (`SIGTERM`, `SIGHUP`, `SIGKILL`, `renice +5`) protecting PID 1, `sshd`, and critical system daemons | P1 | Open Source | Replaces manual `kill` / `htop` SSH detours with inspected, least-privilege process lifecycle control | M | AR-04 | Implemented |
| OS-07 | Single-host Docker & Podman container management (inspired by Portainer, Podman Desktop, OrbStack, and Rancher Desktop `rancher-sandbox/rancher-desktop`) - container lifecycle (`start`/`stop`/`restart`/`pause`/`unpause`/`rm`), tail logs with search/timestamps, one-click `exec` shell in native ConPTY, inspect (mounts, ports, networks, redacted env), plus Images, Volumes, Networks, and single-host Compose Stacks | P1 | Open Source | Brings clean container, image, volume, network, and Compose management for Ubuntu servers directly into SSHBay Open Source | L | AR-04 | Implemented |
| OS-08 | Modern Dual-Pane SFTP File Manager ("SSHBay Commander") built natively in Apache-2.0 Rust + TypeScript, inspired by Midnight Commander, Total Commander, and Double Commander (`doublecmd/doublecmd`) - Local <-> Remote & Remote <-> Remote dual panes, multi-tabs, Directory Hotlist, keyboard-first shortcuts (`F2`, `F3`, `F5`-`F9`, `Alt+Enter`), drag-and-drop, `F3` Text/Hex viewer, `chmod`/symlink/SHA-256 inspection, breadcrumbs, quick filters, and streaming verified transfers | P1 | Open Source | Replaces clunky separate SFTP clients with a fast, modern dual-pane commander directly inside SSHBay Open Source | XL | - | Implemented |
| OS-09 | Live Container & Systemd Log Streaming (`-f` follow mode) and Single-Host Compose Stack Actions (`up`/`down`/`restart`) | P1 | Open Source | Eliminates repetitive manual log reloads and lets solo operators control single-host Compose stacks cleanly | M | OS-07 | Implemented |
| OS-10 | Systemd Timers, Cron Jobs, UFW/Firewall Rules & SSH-Agent Key Inspector (read-only by default) | P2 | Open Source | Gives operators single-click visibility into scheduled tasks, host firewall posture, and active SSH agent identities | M | - | Implemented |
| OS-11 | Terminal Split-Broadcast Mode & Drag-and-Drop File Upload into Remote Directory | P2 | Open Source | Sends commands across split terminals simultaneously and lets operators upload files cleanly via drag-and-drop | M | OS-08 | Implemented |
| OS-12 | Detachable & Re-dockable Multi-Window Tool Panes (pop out Terminal, Files/Commander, Logs, or Network & Tunnels into independent Tauri desktop windows and dock back into main workspace) | P1 | Open Source | Lets multi-monitor operators keep live terminal, logs, or file transfers floating alongside other tools | L | SH-02 | Implemented |
| OS-13 | Native RDP Launcher & 1-Click RDP-over-SSH Tunnel (`-L`): shared 5-page RDP modal (`+ Add server -> RDP`, `+ New RDP profile`, `Edit`), Display/Resize/Scale/Color Depth presets, strict NLA/TLS (`authentication level:i:2` default, optional Level 1 warn, Level 0 forbidden), Restricted Admin, opt-in Redirection with explicit Drive Redirection warning (raw USB/COM/POS disabled), Bandwidth/Experience profiles, Zero-Secret Identity Profiles & CredMan delegation, read-only PuTTY SSH import, `~/.ssh` key picker + `ssh-add`, WoL, per-server Close-on-Exit/Keepalive/Default Dir, Selective Backup v2 & standalone catalogs, and `?` info popovers | P2 | Open Source | Gives hybrid-fleet operators Royal-TS-grade RDP and SSH ergonomics while keeping credentials strictly inside Windows CredSSP and OpenSSH `ssh-agent` | M | OS-04 | Implemented |
| OS-14 | Single-server CLI (`sshbay-cli`) & opt-in loopback-only local automation API (disabled by default, `127.0.0.1` bind, authenticated access control) for connection management, status queries, SSH tunnel control, and machine-readable JSON output | P2 | Open Source | Gives solo operators scriptable single-server workflows on the same Rust core without paywalling security basics or local CLI automation | M | AR-01 | Proposed |
| OS-15 | Post-Quantum SSH key-exchange (`PQ-KEX`) visibility, verified Win32-OpenSSH client opt-in & guided `sshd` hardening (`ADR-006` Phases 1-3: `ssh -Q kex` + negotiated KEX diagnostics, offline `WinVerifyTrust` Microsoft-signed `%ProgramFiles%\OpenSSH` opt-in with `System32` fallback, read-only `sshd -T` posture check, and explicit-policy allowlisted `configureSshdPqKex` drop-in `05-sshbay-pq-kex.conf` with pre-reload `sshd -t`/`-T` and automatic rollback) | P1 | Open Source | Makes hybrid PQ key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) transparent and safely actionable on both Windows clients and Ubuntu hosts without pop-ups or hype | M | - | Implemented |

## 2. Pro-Exclusive Features

*(Commercial & architectural foundations approved in ADR-001 & ADR-004; Pro modules will live in the private Pro repository `SSHBay/sshbay-pro` starting Milestone 4.)*

| ID | Item | Priority | Edition | Expected User Benefit | Effort | Dependencies | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PRO-01 | Fleet Bulk Guided Operations & Staged Rollouts (canary host first, tag-group batching, aggregate dry-run manifest) | P1 | Pro | Eliminates repetitive per-server clicks when patching or restarting services across 5-50+ servers | L | AR-02, AR-04 | Implemented (private Pro) |
| PRO-02 | Proactive Background Monitoring, Scheduled Health/TLS Probes & External Alerting (Windows Toasts, Webhooks, Slack/Discord/Ntfy/SMTP) | P1 | Pro | Surfaces downtime, expiring TLS certs, and threshold breaches proactively while SSHBay is minimized/open | L | AR-02, SH-02 | Implemented (private Pro) |
| PRO-03 | Agentless Security Posture Audits, Port/Service Drift Detection & CVE Correlation (with actionable finding cards & typed 1-click view jumps) | P1 | Pro | Flags newly exposed listeners, SSH hardening regressions, failed logins, and unpatched vendor CVEs across the fleet with direct 1-click jumps to the relevant host view | L | AR-02, UX-09 | Proposed (M5) |
| PRO-04 | Long-Term Metric Retention (90d-1y), Capacity Forecasting & Client/Audit Exports (PDF / Markdown / CSV / JSON) | P1 | Pro | Turns local SQLite history and verified change logs into client-ready maintenance reports and disk-exhaustion forecasts | M | AR-02, AR-03 | Implemented (private Pro) |
| PRO-05 | Scheduled Maintenance Windows & Unattended Allowlisted Automation | P2 | Pro | Runs approved, version-pinned maintenance profiles safely within defined time windows with automatic pause on drift | XL | PRO-01, PRO-02, AR-04 | Proposed (M5) |
| PRO-06 | Fleet-Wide Read-Only Diagnostic Runner & Multi-Host Config/Package Diffing (progressive per-host slot rendering & 1-click action jumps) | P2 | Pro | Compares packages, ports, sysctl, and unit states across staging vs. production or client fleets without layout jumps as SSH results stream in | M | AR-02, UX-09 | Proposed (M5) |
| PRO-07 | Verified Backup & Snapshot Freshness Integrations (Restic/Borg/S3/Cloud Provider APIs) | P2 | Pro | Upgrades manual backup attestations with read-only metadata verification of real snapshot ages and sizes | L | AR-02 | Proposed |
| PRO-08 | Validated Remote Config Editing with Diff Preview, Syntax Check (`nginx -t`, `sshd -t`, etc.) & Auto-Backup | P2 | Pro | Replaces error-prone manual terminal edits with previewed, syntax-validated, rollback-safe file edits | L | AR-04 | Proposed |
| PRO-09 | Zero-Knowledge E2EE Multi-Device Workspace Sync (BYO Storage, Argon2id + XChaCha20-Poly1305) & External HTTPS Uptime Probes | P2 | Pro | Separates client server groups cleanly and syncs non-secret workspace metadata and endpoint probes across devices while SSH keys stay strictly local | L | AR-02, AR-03 | Proposed (M5) |
| PRO-10 | Fleet-wide Container / Docker & Podman Compose GitOps Stacks, cross-host image/config drift, registry CVE scanning & Systemd Timer orchestration | P3 | Pro | Extends single-host container management (`OS-07`) into multi-host stack rollouts, drift checks, and timer orchestration | L | OS-07, AR-04 | Proposed |
| PRO-11 | Fleet CLI & Automation Extensions atop `OS-14` - parallel multi-server batch operations, scheduled automation tasks and workflows, advanced policy templates, compliance checks, and extended audit-report exports on the shared CLI/API core | P2 | Pro | Scales the shared `sshbay-cli` and local API into fleet-wide automation, compliance checks, and standardized team policy profiles without duplicating core logic | L | OS-14, AR-02 | Proposed |
| PRO-12 | Privacy-First AI Operations Assistant (Opt-In, Local LLM / BYOK, Explicit Redaction Preview & Constrained Streaming Diagnostic Cards inspired by `thesysdev/openui` 1.0 spec) | P3 | Pro | Streams fault-tolerant, allowlisted diagnostic cards (severity/unit findings with log jumps, package/config diff tables, and safe read-only in-app navigation buttons - zero shell execution, zero mutations, zero external URLs) via a zero-dependency line parser over `ui-extensions.ts` + `dom.ts` after explicit user-approved redaction | M | PRO-03, PRO-06, AR-02, UX-09 | Proposed |
| PRO-13 | Self-Hosted 24/7 Headless Monitor & Team Server (`sshbay-monitor`, RBAC, always-on health/TLS alerting when desktops are closed) | P2 | Pro | Gives solo operators and agencies continuous 24/7 monitoring & Slack/Discord/webhook alerting on their own infrastructure under a flat self-hosted team tier | L | AR-01, PRO-02 | Proposed (M5) |
| PRO-14 | Zero-Secret Shareable Baseline & Policy Packs (signed bundles for alert thresholds, snippets, tunnel templates & helper allowlists) | P2 | Pro | Lets operators and teams standardize and onboard new servers in seconds with zero credentials inside shared packs | M | PRO-09 | Proposed (M5) |
| PRO-15 | Pro Commander Power-Tools - Asymmetric Directory Sync & Compare, Multi-Rename Tool, Server-to-Server Transfer, `F4` Remote File Edit with Pre-Save Diff, Background Transfer Queue, Remote Archive Browsing, and FTP/FTPS protocol support | P2 | Pro | Turns SSHBay Commander (`OS-08`) into a full enterprise remote workstation for fleet file ops and legacy FTP/FTPS targets | XL | OS-08, AR-02 | Proposed |
| PRO-16 | Embedded Multi-Session Rust `IronRDP` Workspace & Agentless Windows Server Telemetry over Native Windows OpenSSH - tabbed/split-screen RDP sessions inside SSHBay (cross-platform + loopback Web Access, native Windows SSPI for zero-vault NLA auth, RD Gateway, policy templates, session audit metadata) paired with read-only CPU/RAM/disk/services/updates telemetry over built-in Windows OpenSSH | P2 | Pro | Brings Windows servers into the full SSHBay operational cockpit (embedded multi-session RDP + agentless telemetry) without password vaults or WinRM setup | XL | OS-13, AR-02 | Proposed |

## 3. Shared Technical Improvements

| ID | Item | Priority | Edition | Expected User Benefit | Effort | Dependencies | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SH-01 | Central Edition Config module (`edition.rs` / `get_edition_info`) & typed feature-availability registry | P0 | Shared | Single source of truth for edition (`open-source` / `pro`), URLs, and truthful `Available` vs. `Planned` flags | S | - | Implemented |
| SH-02 | Split large orchestrator files (`src/ui/src/main.ts`, `src/desktop/src/commands.rs`) | P0 | Shared | Prevents CI `<500` line gate breakage before adding any new views, IPC commands, or Pro extension seams | S | - | Implemented |
| SH-03 | Explicit SQLite schema versioning (`PRAGMA user_version` / migration runner) in `storage_schema.rs` | P1 | Shared | Guarantees safe, tested schema evolution and additive `pro_*` tables without corrupting user data | M | - | Implemented |
| SH-04 | Configurable UI timezone / date display preference (`Local` vs. `UTC` in `dom.ts` & Settings) | P2 | Shared | Lets global operators align timestamps cleanly with server UTC or local workstation time | S | - | Implemented |

## 4. Security and Privacy Improvements

| ID | Item | Priority | Edition | Expected User Benefit | Effort | Dependencies | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SEC-01 | Narrow allowlisted `open_external_link` command (enum key only, strict `https://`, keeping `open_url_in_browser` loopback-only) | P0 | Shared | Safely opens `https://sshbay.com/pro` without weakening loopback isolation or allowing arbitrary URL injection | S | SH-01 | Implemented |
| SEC-02 | Pre-release secrets, personal-identifier, and private-operations separation across source, tests, and docs | P0 | Shared | Ensures zero personal aliases, keys, private ops notes, or commercial docs sit in the public Apache-2.0 repo | S | - | Implemented |
| SEC-03 | Automated dependency vulnerability & Apache-2.0 license compliance audit (`Check-ReleaseGates.ps1` offline Rust + npm audit) | P1 | Shared | Verifies every transitive dependency is compatible with Apache-2.0 & commercial Pro and blocks `.example` placeholder URLs | S | - | Implemented |
| SEC-04 | Clean remote helper path & naming alignment (`sshbay-action`, `/usr/local/lib/sshbay-actions`, protocol v1) | P1 | Shared | Ships clean public branding for Ubuntu production helpers and installers ahead of `v0.1.0` | M | - | Implemented |

## 5. User Experience Improvements

| ID | Item | Priority | Edition | Expected User Benefit | Effort | Dependencies | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| UX-01 | Calm "SSHBay Pro" showcase view matching existing dark-first / light CSS tokens and WCAG 2.2 AA standards | P0 | Open Source | Delivers an informative, respectful product comparison with keyboard navigation and zero visual clutter | S | SH-01, SEC-01 | Implemented |
| UX-02 | Settings "Edition & licensing" card replacing the static `Apache-2.0 Open Source` status pill in `settings.ts` | P0 | Shared | Provides a clean, predictable place to inspect current edition, open the Pro overview, and (later) manage licenses | S | SH-01 | Implemented |
| UX-03 | Fleet empty-state first-run walkthrough for importing `~/.ssh/config` hosts (`Include` + `known_hosts` status), Direct OpenSSH quick connect/`ssh` parser, and local CSV/JSON import | P1 | Open Source | Reduces friction for first-time GitHub downloaders and multi-server setups on Windows | S | OS-02 | Implemented |
| UX-04 | Subtle contextual Pro annotations on relevant screens (Fleet, Settings alerts, Charts, Activity) | P2 | Open Source | Educates users about Pro workflows only once those Pro features actually exist and are verified | S | PRO-01..04 | Deferred |
| UX-05 | Full multi-language UI localization (i18n) with Settings language selector supporting all languages (pluggable JSON catalogs, system/custom packs, EN template export + JSON import, `Intl` formatting, RTL/LTR layout support) | P2 | Shared | Lets operators worldwide use SSHBay in their native language without changing the clean offline architecture | L | SH-02 | Implemented |
| UX-06 | Built-in contextual in-app help & interactive guides (topbar `?` searchable help modal + collapsible `?` guides on Network & tunnels for `-L` Local, `-R` Remote, `-D` Dynamic SOCKS5, loopback bind vs. `GatewayPorts`, plus Workloads, Terminal, Files, Access & checks, Fleet, and Settings) | P1 | Open Source | Explains non-obvious OpenSSH and server concepts right where operators configure them without leaving the app | M | - | Implemented |
| UX-07 | Interactive shell onboarding ergonomics - one-click `Enable interactive shell` + `Access & checks` shortcut in Terminal view plus `Allow interactive SSH terminal` checkbox in Add Server modal | P1 | Open Source | Eliminates confusion on first terminal launch while keeping guided helper actions explicitly opt-in | S | - | Implemented |
| UX-08 | Actionable Error Guidance & Updates Helper Pre-Check (`error-guidance.ts` mapping RPC error codes to "Why?" / "What to do" explanations and 1-click actions, plus Updates view null-capabilities guard with `Setup helper`) | P1 | Open Source | Turns raw RPC errors into 1-click recovery actions and prevents blind helper errors on the Updates view | S | UX-06 | Implemented |
| UX-09 | Actionable Diagnostic & Audit Finding Cards with Progressive Slot Rendering (extending `error-guidance.ts` "Why / What to do" + typed 1-click view jumps to Workloads, Network & tunnels, Updates dry-run, and Log viewer, paired with stable named-slot skeletons during multi-step SSH checks) | P2 | Shared | Makes deterministic SSH diagnostics, posture audits (`PRO-03`), and fleet diffs (`PRO-06`) immediately actionable without raw text walls or layout shifts | S | UX-08 | Proposed |

## 6. Architecture and Infrastructure

| ID | Item | Priority | Edition | Expected User Benefit | Effort | Dependencies | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| AR-01 | Dual-Repo Open Core + Private Pro architecture (`ADR-001` Option B) and Rust `SshbayExtension` seam | P0 | Shared | Prevents proprietary code/credentials from ever entering the Apache-2.0 repo while keeping shared code maintainable | M | SH-02 | Implemented |
| AR-02 | TypeScript view/nav/palette/settings UI plugin registry in Apache-2.0 core matching `SshbayExtension` | P1 | Shared | Lets the private Pro wrapper layer cleanly atop Open Source UI without duplicating views or routing | M | AR-01, SH-02 | Implemented |
| AR-03 | Additive `pro_*` SQLite table namespace & OS ↔ Pro database round-trip preservation tests | P1 | Shared | Guarantees zero-loss upgrades from OS to Pro and safe fallback if reverting to OS | M | SH-03 | Implemented |
| AR-04 | Backwards-compatible helper capability negotiation (`capabilityVersion: 2`, `features`, `allowedLocalProbes`, `protocol: 1` preserved) | P2 | Shared | Allows server-side extensions like `localProbe` without breaking existing OS helper deployments | M | SEC-04 | Implemented |

## 7. Testing and Quality Assurance

| ID | Item | Priority | Edition | Expected User Benefit | Effort | Dependencies | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| QA-01 | Playwright + `axe-core` coverage for `SSHBay Pro` view, Settings edition card, and central URL verification | P0 | Open Source | Guarantees WCAG 2.2 AA compliance (0 violations) and verifies no unimplemented features are marked available | S | OS-01 | Implemented |
| QA-02 | Release-gate test preventing builds with `.example` placeholder URL in production release configuration | P0 | Shared | Enforces placeholder replacement automatically before public tagging (`Check-ReleaseGates.ps1 -Release`) | S | SH-01 | Implemented |
| QA-03 | Sanitized Playwright, Python & Rust test fixtures (no personal usernames/aliases) across CI matrix | P0 | Shared | Keeps public CI reproducible and free of personal environment assumptions | S | SEC-02 | Implemented |
| QA-04 | Automated dual-edition CI build & SQLite migration round-trip test harness (in `SSHBay/sshbay-pro`) | P1 | Pro | Verifies both OS and Pro installers build cleanly and preserve user data across upgrades | M | AR-01, AR-03 | Implemented (private Pro) |

## 8. Commercial Licensing and Distribution

| ID | Item | Priority | Edition | Expected User Benefit | Effort | Dependencies | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| COM-01 | Owner decision lock-in: Perpetual Fallback + 1yr updates, 100% offline Ed25519 + SHA-256 revocation list + 14/30d guarantee (ADR-004) | P0 | Pro | Aligns business model with local-first privacy & zero phone-home principles before engineering licensing code | S | - | Implemented |
| COM-02 | Offline Ed25519 signed license verification (`SBPRO1`), compiled SHA-256 revocation hash list & UI license activation flow | P1 | Pro | Allows air-gapped and privacy-sensitive users to activate Pro without mandatory phone-home telemetry | M | COM-01, AR-01 | Implemented (private Pro) |
| COM-03 | Windows Authenticode code-signing & distribution for GitHub Releases NSIS (`.exe`) and WiX (`.msi`) installers + optional Microsoft Store MSIX (`v0.1.x` ships unsigned with `SHA256SUMS.txt` and SLSA build provenance; modular secret-gated `Sign-WindowsArtifact.ps1` + RFC-3161 verification hook wired in `release.yml`, certificate activation in Milestone 5) | P1 | Shared | Eliminates Windows SmartScreen and Smart App Control blocks across Open Source and Pro installs | M | COM-01 | Planned (M5) |
| COM-04 | Merchant of Record (Paddle / Lemon Squeezy) checkout, automated Ed25519 license key issuance webhook, and pre-sale legal gate on `sshbay.com` (final seller/billing entity verification, single selected MoR, fixed 14- or 30-day refund window, and published standalone SSHBay Pro EULA) | P2 | Pro | Handles global VAT/sales tax, enforceable commercial licensing, and automated license key delivery with minimal operational overhead | M | COM-01, COM-02 | Proposed (M5) |

## 9. Website and Marketing

| ID | Item | Priority | Edition | Expected User Benefit | Effort | Dependencies | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| WEB-01 | Register official domain (`sshbay.com`) and replace placeholder URL in `src/desktop/src/edition.rs` (`https://sshbay.com/pro`) | P0 | Shared | Ensures all in-app links, docs, and installer metadata point to the official brand domain | S | COM-01 | Implemented |
| WEB-02 | Launch official SSHBay website (`https://sshbay.com` / `/pro`: screenshots, comparison, pricing, docs, changelog, support) | P1 | Shared | Ensures the in-app "Learn more about SSHBay Pro" target resolves live before public promotion | L | WEB-01, COM-01 | Proposed (M3-M5) |
| WEB-03 | README refresh with badges, automated Playwright screenshots, `docs/QUICKSTART.md`, `CHANGELOG.md`, and Pro link | P1 | Open Source | Improves GitHub conversion and community trust upon public launch | S | OS-02, WEB-01 | Implemented |

## 10. Public Release Preparation

| ID | Item | Priority | Edition | Expected User Benefit | Effort | Dependencies | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| REL-01 | Complete [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) hygiene separation & initialize clean local Git history on `main` | P0 | Open Source | Prepares a clean, Apache-2.0-compliant repository with zero private docs, credentials, or personal operational logs | M | SEC-02, QA-03 | Implemented |
| REL-02 | Push public GitHub repo (`github.com/sshbay`) and tag `v0.1.0` Open Source release with unsigned NSIS installer & SHA-256 checksums | P1 | Open Source | Establishes SSHBay Open Source publicly once `sshbay.com` landing page, UX onboarding & verified NSIS package are ready | S | REL-01, UX-03, WEB-03 | Implemented |

## 11. Future Development Opportunities

| ID | Item | Priority | Edition | Expected User Benefit | Effort | Dependencies | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| FUT-01 | Debian, RHEL/Rocky/AlmaLinux, and Alpine Linux collector/helper adapters | P1 | Shared | Expands SSHBay beyond Ubuntu LTS to mixed Linux server fleets ahead of desktop platform ports (Milestone 6) | XL | AR-04 | Proposed |
| FUT-02 | Cross-platform desktop releases via Tauri 2: macOS (`arm64` Apple Silicon & `x64` Intel `.dmg`) and Linux (`x86_64` & `aarch64` `.AppImage` / `.deb`) alongside Windows, including POSIX PTY replacement for Windows ConPTY, cross-platform ACL/power-lock handlers, and native `/usr/bin/ssh` integration | P2 | Shared | Opens SSHBay to macOS and Linux operators with native lightweight bundles without changing the Rust/TS architecture (Milestone 7) | XL | AR-01 | Proposed |
| FUT-03 | Native SFTP/SCP guided file upload/download with checksum verification | P3 | Pro | Extends read-only file inspection into audited artifact transfers | L | AR-04 | Proposed |
| FUT-04 | Hardware security key / FIDO2 SSH UX diagnostics & Tailscale/WireGuard fleet awareness | P3 | Pro | Improves visibility for modern zero-trust server access setups | M | - | Proposed |

---

## Milestone Sequence

| Milestone | Scope | Exit Gate | Status |
| --- | --- | --- | --- |
| **Milestone 1** | Foundation & OSS Pro Presentation: `SH-02`, `SH-01`, `SEC-01`, `OS-01`, `OS-02`, `UX-01`, `UX-02`, `QA-01`, `QA-03` | All Cargo, Python, Vite, Playwright + axe-core, and `<500` line checks pass | **Completed** |
| **Milestone 2** | Brand, Architecture & Commercial Lock-In: Final rename to **SSHBay** (`WEB-01` `sshbay.com`), `SEC-04`/`ADR-005` helper rename (`sshbay-action`), `ADR-001` & `ADR-004` (`COM-01`) sign-off, `SH-03` + `AR-03` SQLite versioning, `SEC-03` offline license audit, `QA-02` release-gate guard, 3-repo physical file separation (`SEC-02`), and clean local `git init` (`REL-01`) | Full suite + Clippy `-D warnings` + `Check-ReleaseGates.ps1 -Release` pass; clean local `main` commit created | **Completed** |
| **Milestone 3** | Public SSHBay Open Source `v0.1.0` Launch Prep: `UX-03` first-run walkthrough, `WEB-03` screenshots/README polish, `https://sshbay.com` & `/pro` website prep (`WEB-02` baseline), pre-release Open Source polish + full owner end-to-end testing, followed by `REL-02` public GitHub push, `v0.1.0` release (unsigned NSIS installer + SHA-256 checksums; `COM-03` signing deferred to M5), and live Cloudflare Workers deployment | Verified OS feature set passes owner end-to-end test; live `https://sshbay.com/pro` deployed; NSIS installer + SHA-256 checksums published on `github.com/SSHBay/sshbay` | **Completed** |
| **Milestone 4** | Pro Core & Commercial MVP Wave (in `SSHBay/sshbay-pro`): `AR-02` UI plugin registry, `COM-02` offline `SBPRO1` Ed25519 + SHA-256 revocation verification, `PRO-01` Fleet Bulk Ops, `PRO-02` Proactive Monitoring & Alerts, `PRO-04` Long-Term Retention & Client Reports, `QA-04` | Verified private Pro build upgrading seamlessly over OSS `%LOCALAPPDATA%\SSHBay\control.sqlite3` | **Completed** |
| **Milestone 5** | Pro Security, Automation, Signing & Full Website: `PRO-03` Security Posture & CVE Audits, `PRO-05` Scheduled Maintenance Windows, `PRO-06` Fleet Diagnostics & Diffing, `COM-03` Windows Authenticode signing + Clean-VM Smart App Control verification, full `WEB-02` website + `COM-04` MoR checkout launch | Pro commercial release ready for public sale with signed Windows installers, standalone Pro EULA, and finalized MoR/entity legal disclosures on `sshbay.com` | **Next** |
| **Milestone 6** | Multi-Distro Linux Server Support: `FUT-01` (Debian, RHEL/Rocky/AlmaLinux, and Alpine Linux collector and allowlisted helper adapters) | Verified read-only telemetry and allowlisted helper parity across Debian, RHEL-family, and Alpine Linux targets | Planned |
| **Milestone 7** | Cross-Platform Desktop Releases: `FUT-02` (macOS `arm64`/`x64` `.dmg` & Linux `x86_64`/`aarch64` `.AppImage`/`.deb`) | Verified macOS & Linux OpenSSH/PTY builds with parity tests against Windows v0.1+ baseline | Planned |
