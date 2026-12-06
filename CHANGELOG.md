# Changelog

All notable changes to **SSHBay Open Source** will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Unified Secure SFTP/SCP File Transfer Engine & Multi-Endpoint Commander (`OS-19` / `FUT-03` / `ADR-010`, `WP-B3A` & `WP-B3B`):**
  - Added a pure-Rust SFTP v3 wire codec over verified `ssh.exe -s sftp` stdio (`sftp_codec.rs`, `sftp_session.rs`, `transfer_sftp.rs`) alongside verified `scp.exe` and explicit opt-in `LegacyScp` (`-O`, isolated per-transfer staging against `CVE-2019-6111` and strict metacharacter rejection against `CVE-2020-15778`; zero silent downgrade).
  - Added a bounded session Transfer Queue (`transfer_manager.rs`, persistent `Transfer Dock`, `kind = "fileTransfer"` Activity entries) with live throughput/ETA, pause/resume/cancel, SHA-256 integrity verification, recursive directory transfers, WebView2/Explorer drag-and-drop upload (`dnd-bridge.ts`), client-mediated `Server A <-> Server B` cross-host bridge (`ForwardAgent=no`, zero private keys on remote hosts), `\\wsl.localhost\<distro>` local pane support, and shell-quoted `Copy as SCP/SFTP Command` generation.
  - Extended `ssh_win32_verify.rs` to verify all five OpenSSH binaries (`ssh.exe`, `scp.exe`, `sftp.exe`, `ssh-keygen.exe`, `ssh-add.exe`) coherently from `%SystemRoot%\System32\OpenSSH\` or opted-in Microsoft-signed `%ProgramFiles%\OpenSSH\`.
- **Private Host-Key Trust Store, Auth Modes, Structured Pre-Auth Diagnostics & Active-Terminal Key Auth (`OS-17` / `UX-10` / `UX-11` / `ADR-009`, `WP-B1`):**
  - Added `%LOCALAPPDATA%\SSHBay\pinned_known_hosts` with atomic replacement, private Windows DACL, `independent` vs `tofu` provenance metadata in `app_meta`, Host Identity Verification and controlled mismatch-rotation modals (bumping `servers.generation` and `managed_assets.identity_epoch` inside `BEGIN IMMEDIATE` and tearing down active sessions), and optional `.bak`-backed export to `~/.ssh/known_hosts`.
  - Added Quick Connect authentication modes (allowing password/keyboard-interactive hosts directly inside interactive ConPTY terminals while keeping `SSH_ASKPASS_REQUIRE=never` on all background SSH/SFTP/SCP/collector/tunnel processes), 12-class pre-auth SSH diagnostics, minimal-Linux `LiveSession` handling, and guided active-terminal `.pub` SSH public-key authorization (never transmitting private keys or editing `sshd_config`).
- **Ubuntu `DepCache` Update Qualification Accuracy (`OS-18`, `WP-B2`):**
  - Improved Ubuntu update classification using `apt_pkg.DepCache` atomic multi-package `mark_upgrade()` solving to separate `installable`, `held`, `phased`, and stale APT state with actionable `noEligibleUpdate` blocker guidance and 1-click APT refresh.
- **Commander Keyboard Ergonomics, Responsive Layout & Collapsible Sidebar Rail (`UX-12`, `SH-08`, `UX-13`, `WP-B4`..`WP-B6`):**
  - Added capture-phase shortcut management (`shortcuts.ts`), deterministic post-render focus/scroll restoration (`focus-restore.ts`), accessible single-tab-stop Commander file lists plus opt-in Classic Commander Keyboard Mode (`F6` strictly Move/Rename) with `?` shortcut cheat sheet, container-query responsive layout (`minHeight: 460`, ultrawide caps, `layout-prefs.ts`), and a collapsible/pinnable sidebar navigation rail with narrow-viewport drawer fallback.
- **RDP Loopback Isolation, Helper Setup Wizard v2, Opt-In OpenSSH Drop-In & Transfer Templates (`OS-20`, `OS-21`, `UX-14`..`UX-16`, `WP-B7`..`WP-B10`):**
  - Added opt-in per-profile RDP loopback IP allocation (`127.0.x.y`) with a guided Windows CredSSP / Credential Manager setup wizard isolating `TERMSRV/127.0.x.y` credentials across concurrent SSH-tunneled Windows hosts.
  - Upgraded Helper Setup Wizard v2 with Windows PowerShell 5.1 fallback, 0-service APT-only installs, Identity Profile flags, capability drift badges, and `-Uninstall`.
  - Added opt-in managed `~/.ssh/config.d/sshbay.conf` drop-in management (`ADR-009`) with diff preview, `ssh -G` validation, explicit one-time `Include` approval, `.bak` backup, rollback, and complete removal while keeping Direct OpenSSH runtime profiles isolated with `-F none`.
  - Added inline snippet editing/filtering/secret-pattern warnings and 10 built-in plus up to 64 custom parameterized SCP/SFTP transfer templates (exported and imported through Workspace Backup v2 `transferTemplates`) guarded by the Wrong-Shell Guard blocking local Windows `scp` templates from pasting into remote SSH terminals.
- **Typed `CoreFocusTarget` Deep-Link Navigation (`focus-target-nav.ts`, `ui-extensions.ts`, `view-router.ts`):**
  - Extended `RouterActions.navigate` and `UiExtensionHostContext.navigate` with an optional backward-compatible 3rd `focusTarget?: CoreFocusTarget | null` parameter (`file`, `port`, `unit`, `package`, `check`) using single-shot token-guarded consumption and strict remote path sanitization across `Files`, `Network`, `Workloads`, `Updates`, and `Access & checks`.

### Fixed
- **OpenSSH `SessionType=default` flag conflict on SFTP and SSH/RDP tunnels (`sftp_client.rs`, `tunnels.rs`):**
  - Excluded `-o SessionType=default` when spawning `ssh.exe -s sftp` (`SftpClient::connect`) and `ssh.exe -N` port-forwarding / RDP-over-SSH bastion tunnels (`TunnelManager::start_on_bind`), preventing native Windows OpenSSH exit code 255 (`Cannot specify -s with -N/SessionType` and `Cannot specify -N with -s/SessionType`).
- **Conditional Tauri updater plugin registration (`lib.rs`):**
  - Registered `tauri_plugin_updater` in `run_with_context` only when all loaded `SshbayExtension` instances report `supports_core_updater() == true` and `tauri.conf.json` provides a `plugins.updater` object, preventing startup panics in extension desktop wrappers that disable the Open Source updater.

### Security
- **Unified Authoritative SSH Host-Key Trust Resolution (`ssh_trust_resolve.rs`):**
  - Consolidated target and `ProxyJump` hop host-key resolution across initial connect, background pollers, file transfers, guided actions, terminals, host-key probes, and Pro collectors so global `@revoked` entries (including revoked `@cert-authority` lines) always win fail-closed and private `pinned_known_hosts` entries strictly shadow superseded keys or CAs in `~/.ssh/known_hosts`.

## [0.1.4] - 2026-12-05

### Added
- **Unified Asset Model, Synchronized SQLite Schema v4 Migration & Cross-Platform SSH Probe Guard (`AR-05` + `OS-16` / `ADR-008` `WP-1b`; `storage_barrier.rs`, `storage_backup.rs`, `storage_v4.rs`, `collector_fence.rs`, `asset_model.rs`, `asset_sync.rs`, `asset_query.rs`, `asset_store.rs`, `asset_backup.rs`, `commands_assets.rs`, `ssh_os_probe.rs`, `src/ui/src/views/assets-panel.ts`, `settings-backups.ts`):**
  - Added `STRICT` SQLite tables `managed_assets` and `asset_transports` under synchronized `PRAGMA user_version = 4` with non-empty NUL-free UUID checks, control-character-free `display_name` checks, `os_source = 'probe_verified'` invariants, canonical lowercase 64-hex JSON-array `bound_target_hash`, and partial unique primary transport indexing (`ORDER BY created_at ASC, id ASC LIMIT 1` sibling promotion).
  - Enforced a per-database drain-counted maintenance barrier and every-open `PRAGMA user_version` gate prior to WAL mode (`open_hardened_connection_v4` omits `SQLITE_OPEN_CREATE` and rejects `< 4`/`> 4`; store openers delegate `< 4`/missing files to `Store::open`; relative database paths normalize empty parent to `"."` without rewriting caller working-directory ACLs).
  - Executed `BEGIN IMMEDIATE` upgrades by creating and verifying `<db_filename>.pre-v4-<UTC>.bak` via a dedicated `VACUUM INTO ?1` connection (`PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL;`, skipping empty `.bak` creation on fresh installs) before converging `v1`-`v3` core tables, running error-propagating legacy profile imports, migrating existing SSH and RDP profiles 1:1 without auto-merging, checking foreign keys, and enabling WAL with explicit private Windows DACLs.
  - Added schema backup listing (also readable over browser Web Access for status), plus desktop-only (`403 desktopOnlyCommand` over browser Web Access) confirmed deletion and staged `.restore-tmp` pre-v4 downgrade recovery stopping loopback Web Access, cancelling/awaiting tracked background tasks, asserting `PRAGMA wal_checkpoint(TRUNCATE)` (`busy == 0`) and `PRAGMA journal_mode = DELETE`, removing residual sidecars, and preserving post-upgrade state in `.pre-downgrade-v4-<UTC>.bak`.
  - Added local-timeout SSH OS identification (`ssh_os_probe.rs`, zero `/usr/bin/timeout` or `/usr/bin/python3` dependency), POSIX-gated `build_default_dir_command_for_os` (`linux`/`macos` only), deterministic `unsupportedPlatform` guards across Linux-only remote collector/file/Commander/container/diagnostic/helper RPCs, composite `CollectorFence` discard across async target-binding, polling, capabilities, and check persistence, loopback RDP bastion-detach launch blocking, transactional Merge/Split/bastion-safe Delete UI, and idempotent Workspace Backup v2 `assets` re-binding.
- **Actionable diagnostic & audit finding cards, progressive named slots & generic `AR-02` contextual UI slot (`UX-09` / `ADR-007` `WP-1`; `src/ui/src/diagnostic-cards.ts`, `diagnostic-nav.ts`, `ui-extensions.ts`, `error-guidance.ts`):**
  - Structured plain-DOM finding cards with `"Why?"` / `"What to do:"` guidance and runtime-validated typed internal view jumps across `Overview` (`Health & findings` jumping directly to bounded workload logs, pre-selected `Updates` dry-run candidates, `Network & tunnels`, `Files`, and `Activity`), `Network & tunnels` (inactive firewall and non-standard wildcard listener posture checks), `Access & checks` (`Test SSH & agent` classical-KEX guidance), and extended `error-guidance.ts` recovery rules (`planNotFound`, `containerNotFound`, `diagnosticsFailed`, etc.).
  - Progressive named-slot rendering (`createNamedSlotGroup`) with indeterminate `<progress>` indicators (`aria-busy`, `forced-colors: active`, and `prefers-reduced-motion: reduce` support) eliminating layout jumps during multi-step SSH connection tests, host diagnostics, and schedule/firewall inspections.
  - Minimal, provider-agnostic `contextualActions` / `renderContextualSlot` extension hook in `src/ui/src/ui-extensions.ts` across `error-notice`, `diagnostic-finding`, `workload-logs` (bounded & live stream), and `updates-summary` surfaces with full error isolation and zero extra DOM in standalone Open Source builds.

### Changed
- **Asset merge, split, link and delete require the identity epoch (`ADR-008`):** `merge_assets`, `split_asset_transport`, `link_asset_transport` and `delete_asset` take a mandatory `expectedIdentityEpoch` from the desktop app and from browser Web Access. A call without it fails with `400 invalidArguments`, and a call whose epoch no longer matches fails with `409 staleGeneration` before any write. The Unified Assets panel sends the epoch of the asset the operator saw.
- **Security and helper docs match the code:** `SECURITY.md` and `README.md` name the four change kinds the root helper accepts. Both, and `CONTRIBUTING.md`, state that container, Compose, process and remote file actions run over SSH as the login user behind the Interactive shell permission, without the helper. A new Known limits section in `SECURITY.md` says that these operator actions do not appear in the Activity view and that an authenticated Web Access session can run them. Docs and the app say "no analytics, no crash reports" instead of "zero telemetry".

### Fixed
- **Unified Assets dialogs:** The merge dialog names the asset that stays before you confirm, and merge, link and delete errors show inside the open dialog instead of closing it.
- **Asset and schema backup lists show load errors:** A failed list call shows an error banner with a Reload button instead of an empty list.
- **Schema backup restore ends in a blocking exit step:** After a pre-v4 restore the dialog stays locked and ends in an Exit SSHBay step that calls the desktop-only `confirm_recovery_exit`, so nobody keeps working on the replaced database.
- **German WP-1b strings:** Hard-coded Unified Assets, schema backup and error guidance strings moved to the English and German catalogs, which keep the same keys.

### Security
- **Web Access fails closed:** Every core command has an explicit Web Access decision. A command without an `Allowed` decision, including unknown commands and extension commands the extension did not classify, returns `403 desktopOnlyCommand` over browser Web Access. `SshbayExtension::web_access_policy` replaces `is_desktop_only_command`: its default keeps a command desktop-only, and any extension `DesktopOnly` decision wins.
- **Workspace Backup v2 import keeps access grants local (`ADR-008`):** An import never restores Guided actions or Interactive shell grants from the backup file. Servers that already exist keep their stored grants, new servers get the default grants, and the grant fields in the file are ignored.

## [0.1.3] - 2026-12-02

### Added
- **Shared 5-page RDP modal & `+ Add server -> Remote Desktop (RDP)` tab (`src/ui/src/views/rdp-modal.ts`, `rdp-modal-sections.ts`, `src/desktop/src/rdp_types.rs`, `rdp_file.rs`):** Unified RDP creation and editing across `+ Add server -> Remote Desktop (RDP)`, `+ New RDP profile`, and `Edit` with `Connection`, `Display Options` (Windowed `1600x900` default, Full screen, Multi-Monitor, Classic through QHD/Ultrawide/4K presets and Custom `640x480`-`7680x4320`, Dynamic Resolution / Smart Sizing / Scroll Bars, 32/24/16/15-bit Color Depth, Automatic / 100%-200% Scale Factor), `Security & Auth` (Strict NLA+TLS Level 2 default, optional Level 1 with warning banner, Level 0 permanently forbidden, Restricted Admin), `Redirection & Experience` (Clipboard default on, Admin/console, Audio, opt-in Mic/Printers/Smartcards+WebAuthn, Keyboard hook, explicit opt-in Local Drive Redirection with red security warning while raw USB/COM/POS remain permanently disabled, Bandwidth/Experience profiles, Auto-Reconnect), and `Notes`.
- **Zero-Secret Identity Profiles & OS-native Credential Delegation (`src/desktop/src/identity_store.rs`, `ssh_identities.rs`, `rdp.rs`):** Reusable local SQLite `ssh` and `rdp` identity profiles storing zero passwords or private keys, 1-click Windows Credential Manager launch (`TERMSRV`) with optional fixed local tunnel port, read-only `~/.ssh/` key scan (filenames & SHA-256 fingerprints), native file browse picker, and 1-click `Load into Windows ssh-agent (ssh-add)`.
- **Read-only PuTTY import & extended SSH/Terminal options (`src/desktop/src/putty_import.rs`, `wol.rs`, `storage_v3.rs`):** Read-only `HKCU\Software\SimonTatham\PuTTY\Sessions` importer (SSH-only; skips Telnet/Rlogin/Raw/Serial, strips `-A` Agent Forwarding, flags `.ppk` files), per-server `Close on Exit` (`always` / `cleanOnly` / `keep`), `SSH Keepalive` (`ServerAliveInterval`), `Default remote directory` (Terminal & Commander), Description/Notes in Add/Edit Server, and MAC address + local UDP Wake-on-LAN.
- **Selective Workspace Backup v2, standalone JSON catalogs & accessible `?` contextual help (`src/desktop/src/backup.rs`, `backup_import.rs`, `src/ui/src/info-popover.ts`):** Backward-compatible Backup v2 with 8 selectable sections, `Skip existing` / `Update existing` conflict policy, up to 200 custom snippets, recursive secret stripping, standalone `Export JSON` / `Import JSON` buttons on Snippets and RDP cards, Tab-focusable / Escape-isolated `?` info popovers, and full 383-key English/German i18n parity (`i18n-en-wave3.ts` + `i18n-locale-de-wave3.ts`).
- **Post-Quantum SSH KEX diagnostics, verified Win32-OpenSSH opt-in & guided `sshd` hardening (`OS-15` / `ADR-006` Phases 1-3; `src/desktop/src/ssh_kex.rs`, `ssh_win32_verify.rs`, `src/remote/actions/sshd_kex.py`, `src/ui/src/views/settings-kex.ts`):** Cached local OpenSSH `ssh -Q kex` detection, negotiated `debug1: kex: algorithm:` classification in Connection Test UI, optional Settings toggle preferring Microsoft-signed `%ProgramFiles%\OpenSSH\` verified offline via `WinVerifyTrust` + admin-owner SID check (with coherent `ssh.exe`/`ssh-keygen.exe`/`ssh-add.exe` resolution and automatic `System32\OpenSSH` fallback), read-only host `sshd -T` KEX posture reporting in `Access & checks`, and explicit opt-in allowlisted `configureSshdPqKex` helper action writing `/etc/ssh/sshd_config.d/05-sshbay-pq-kex.conf` with pre-reload `sshd -t`/`-T` verification, `systemctl reload` (never `restart`), and automatic rollback on failure.
- **Release & documentation sync tooling (`scripts/Prepare-ReleaseVersion.ps1`, `tests/scripts/Prepare-ReleaseVersion.Tests.ps1`, `scripts/Check-ReleaseGates.ps1`, `.github/workflows/release.yml`):** Automated version/docs parity checks, `CHANGELOG.md` release-notes extraction, and cross-repo release dispatch trigger.

### Fixed
- **RDP Direct transport host reset (`src/ui/src/views/rdp-modal-sections.ts`):** Switching a new RDP profile from `SSH -L` back to `Direct RDP` now clears an auto-filled `127.0.0.1` target host while preserving manually typed hosts (`hostAutoFilled` flag).
- **Terminal scrollback search focus (`src/ui/src/views/terminal.ts`):** Avoided stealing focus back to `xterm.js` inside `onShow` `requestAnimationFrame` when the terminal search strip is open.
- **In-app Help & Access permission descriptions (`src/ui/src/views/help-panel.ts`, `src/ui/src/views/access-settings.ts`, `src/ui/src/i18n-en-wave2.ts`):** Corrected the root action helper policy path to `/etc/sshbay-actions/policy.json`, corrected SSHBay Commander pane-switching and rename shortcuts (`F9` / `Alt+Left`/`Alt+Right` and `F2` instead of `Tab`), expanded contextual guides across Workloads, Terminal, Network, Fleet, Access, and Settings, and updated `Access & checks` permission descriptions for Wave 2 features.

### Changed
- Aligned `README.md`, `docs/QUICKSTART.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/EDITION_COMPARISON.md`, `docs/ARCHITECTURE_DECISIONS.md`, `docs/FEATURE_ROADMAP.md`, `src/ui/src/pro-catalog.ts`, and `scripts/Capture-DocsScreenshots.mjs` with shipped `v0.1.2` and Wave 2 capabilities and security guards.

## [0.1.2] - 2026-12-01

### Fixed
- **Windows ConPTY natural exit on `exit` (`src/desktop/src/terminal.rs`):** Added a child waiter thread that flushes final output bytes (`logout`) and releases `MasterPty` (`ClosePseudoConsole`) and the writer channel outside the session mutex once `ssh.exe` exits, so typing `exit` or `Ctrl+D` closes the terminal session cleanly instead of leaving the PTY reader blocked.
- **Terminal scrollback search shortcut (`Ctrl+Shift+F`):** Attached `xterm.js` `attachCustomKeyEventHandler` in `src/ui/src/views/terminal.ts` and moved `window` shortcut listeners in `src/ui/src/app.ts` and `src/ui/src/detached-app.ts` to the capture phase with `KeyF` / `!altKey` checks so `Ctrl+Shift+F` opens and closes terminal search reliably even when the terminal input has focus.
- **Saved command snippets category UX & single-line guard:** Changed the category field to start empty with a clear placeholder (`Category (opt., e.g. Logs)`), `maxLength: 32`, and a `<datalist>` of existing categories (defaulting to `Custom` when left blank). Rejected embedded newlines (`\r`/`\n`) and control characters in `src/desktop/src/snippets.rs` (capped at 200 custom snippets) and sanitized `Insert` so inspecting a snippet never executes commands prematurely.
- **Security & reliability hardening across Core, Helper, Installers, and CI:** Hardened nested `ProxyJump` escaping and `Include`/`IdentityFile` UNC/traversal checks, local/remote Commander symlink and protected-path guards, loopback Web Access HTTP parsing, Python remote helper contract validation, duplicate-checksum and HTTPS downgrade checks in `scripts/install.ps1` and `scripts/install.sh`, WiX `MsiChannel` isolation, `SshbayExtension::supports_core_updater`, and GitHub Actions release workflow script-injection/test gates.

## [0.1.1] - 2026-12-01

### Fixed
- Windows `.msi` installer (`Error 1317` on `%LOCALAPPDATA%\SSHBay\scripts`): added `NT AUTHORITY\SYSTEM` (`S-1-5-18`) and `BUILTIN\Administrators` (`S-1-5-32-544`) alongside the current user in the protected local data DACL (`src/desktop/src/acl.rs`), and added a WiX `SetDirectory` fragment (`src/desktop/wix/per-machine-installdir.wxs`) so per-machine `.msi` installs target `C:\Program Files\SSHBay\` instead of inheriting a per-user NSIS `%LOCALAPPDATA%` path.
- One-line PowerShell installer (`scripts/install.ps1` and WSL launch path in `scripts/install.sh`): replaced `Start-Process -Wait` with `$proc.WaitForExit()` so Windows PowerShell 5.1 returns and removes its temporary folder as soon as setup exits, even when `sshbay.exe` is launched at the end of installation, and accepted MSI exit code `3010` (`ERROR_SUCCESS_REBOOT_REQUIRED`).
- Set `icons/sshbay.ico` as the NSIS installer and uninstaller icon in `src/desktop/tauri.conf.json`.

## [0.1.0] - 2026-11-30

### Added
- **One-line per-platform installers & Windows `.msi` package support**:
  - Added fail-closed `SHA-256`-verifying installer scripts (`scripts/install.ps1` for Windows PowerShell 5.1/7 and `scripts/install.sh` for WSL/Git Bash, with `Planned` status guidance on native macOS/Linux until Milestone 6) plus automated loopback fixture tests (`tests/scripts/Install-SSHBay.Tests.ps1`).
  - Enabled WiX `.msi` bundling alongside NSIS `.exe` in `src/desktop/tauri.conf.json` and `.github/workflows/release.yml` (generating and uploading `SHA256SUMS.txt` for all release installers).
  - Added a per-platform `## Install` guide to `README.md` and `docs/QUICKSTART.md` covering one-line installs, direct `.exe`/`.msi` downloads, and explicit network boundaries.
- **Native RDP Launcher & 1-Click RDP-over-SSH Tunnel (`OS-13`)**:
  - Unlimited RDP host profiles stored locally in SQLite (with secret-free workspace backup export/import), supporting both 1-click pinned-host-key SSH `-L` bastion tunnels (including automatic bastion connect/teardown and auto free local port allocation) and direct LAN/VPN targets.
  - Hardened ephemeral user-DACL `.rdp` files enforcing strict NLA/TLS (`enablecredsspsupport:i:1`, `authentication level:i:2`), disabled local drive/smartcard/USB/mic redirection, zero stored passwords (delegated to native Windows CredSSP / Credential Manager), session focus/disconnect controls, `Ctrl+K` launch entries, Activity Log tracking, and automatic cleanup on exit or Windows lock/suspend.
- **Wave 2 Open Source workspace capabilities (`UX-08`, `OS-08`..`OS-12`)**:
  - Actionable RPC error guidance banner with 1-click remediation buttons and Updates view null-capabilities pre-check (`UX-08`).
  - **SSHBay Commander (`OS-08`)**: dual-pane Local <-> Remote and Remote <-> Remote file manager over SSH with multi-tabs, Directory Hotlist, `F3` Text/Hex Viewer, `chmod`, symlink inspection, and SHA-256 verified OpenSSH streaming transfers.
  - **Live Log Streaming & Compose Stack Actions (`OS-09`)**: real-time `journalctl -f` / `docker logs -f` follow panels with in-place DOM filtering and single-host Compose `up`/`restart`/`down`.
  - **Read-Only System & Agent Inspectors (`OS-10`)**: structured UFW rules, systemd timers, cron jobs, and local Windows `ssh-agent` public-key inspection.
  - **Terminal Split-Broadcast & Drag-and-Drop Upload (`OS-11`)** and **Detachable / Re-dockable Multi-Window Tool Panes (`OS-12`)**.
- Multi-method **Add server** experience (`UX-03`):
  - Read-only OpenSSH config auto-discovery across `~/.ssh/config` and `Include` directives with `known_hosts` key-pin status indicators and 1-click / bulk import.
  - **Quick connect** direct OpenSSH profiles (`Host`, `User`, `Port`, optional `IdentityFile`) plus interactive `ssh ...` command parser, executed via `-F none` without modifying `~/.ssh/config`.
  - Local **CSV / JSON bulk import** with automatic password/secret stripping and explicit user warning.
  - Guided empty-fleet onboarding cards and method tiles.
- Brand & documentation polish (`WEB-03`):
  - New **Terminal Bay** Windows application icon suite (`sshbay.ico`, PNG icons, SVG favicon, sidebar brand mark).
  - Updated `README.md` with badges and reproducible Playwright screenshots (`scripts/Capture-DocsScreenshots.mjs`), `docs/QUICKSTART.md`, and this `CHANGELOG.md`.

### Security
- Hardened `ProxyJump (-J)` hop chains into nested `-o ProxyCommand` invocations enforcing `-F none`, `BatchMode=yes`, `StrictHostKeyChecking=yes`, and hashed `known_hosts` lookup via `ssh-keygen -F` on every hop.
- Blocked all local `SSHBay Commander` operations inside `~/.ssh` and `%LOCALAPPDATA%\SSHBay` (including via NTFS junctions and symlinks), and restricted deletes on filesystem roots and protected OS directories.
- Bound spawned OpenSSH and `mstsc.exe` child processes to a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), added startup cleanup for interrupted RDP operations, applied private user ACLs to `control.sqlite3*` and `web-server.json`, and blocked `install_app_update` plus local Commander mutations in browser Web Access.
- Improved Ubuntu production action helper reliability with `DefiniteFailure` classification, stale unresolved operation retirement when `dpkg --audit` is clean, TLS SNI on loopback HTTPS probes, and preservation of configured `localProbes` across helper upgrades.
- Upgraded bundled SQLite via `rusqlite 0.43` (`libsqlite3-sys 0.40`) to address `CVE-2026-119375` (`RUSTSEC-2026-0459`).

### Changed
- SQLite schema version bumped to `user_version = 3` with automatic, data-preserving migrations adding optional `direct_*` columns and RDP profiles.
- Deferred Authenticode code signing (`COM-03`) to Milestone 5; `v0.1.0` published unsigned NSIS (`.exe`) and WiX (`.msi`) installers alongside `SHA256SUMS.txt` checksums.

## [0.1.0-baseline] - 2026-11-27

### Added
- Complete **SSHBay Open Source** workspace (Apache-2.0 License) for managing Ubuntu Linux servers over Windows native OpenSSH (`Tauri 2 + Rust + SQLite + plain TypeScript + xterm.js + Python`).
- Fleet overview, 1h/24h/7d SQLite historical charts, systemd/Docker/PM2 workload viewer with bounded logs, APT package inventory, two-step dry-run/approve guided actions via root-owned allowlisted remote helper (`/usr/local/libexec/sshbay-action`), native ConPTY terminal with snippets, managed local SSH tunnels + presets, read-only remote file browser, HTTP health checks, backup attestations, `Ctrl+K` command palette, dark/light themes (WCAG 2.2 AA), loopback-only Web Access, and `SSHBay Pro` overview view (`https://sshbay.com/pro`).
