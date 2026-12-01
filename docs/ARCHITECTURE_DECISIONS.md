# SSHBay Architecture Decisions

Authoritative source for architecture and licensing mechanics.

## Current architecture (Milestone 4, 2026-12-01)

- **Desktop shell and backend:** Tauri 2 + Rust in `src/desktop/` (`sshbay_lib`, v0.1.2, identifier `com.sshbay.desktop`, productName `SSHBay`). One IPC command `invoke_cmd` goes to `dispatch_command` in `commands.rs`, which delegates across `commands_extra.rs`, `commands_tools.rs`, `commands_commander.rs`, and `commands_wave2.rs` before falling back to `extensions.rs`. The same dispatcher also serves the optional loopback web access (`web_server.rs`). `extensions.rs` + `run_with_context` in `lib.rs` define the Apache-2.0 `SshbayExtension` trait / `ExtensionRegistry` seam (command dispatch, edition metadata override, retention override, metric sample hook, background scheduler hook, and optional runtime manager handles).
- **Storage:** SQLite (`rusqlite`, bundled) in `%LOCALAPPDATA%\SSHBay\control.sqlite3`, protected private DACL (current user, `SYSTEM`, and `Administrators` in `acl.rs`, with automatic one-time migration from legacy `Hostward` and `VpsControl` directories). Schema is explicitly versioned via `PRAGMA user_version` (`CURRENT_SCHEMA_VERSION = 3`) in `storage_schema.rs` and fails closed on newer unsupported versions.
- **UI:** plain TypeScript + Vite + xterm.js in `src/ui/` (`sshbay-ui`). Views are functions routed by `view-router.ts`, with `ui-extensions.ts` (`AR-02`) providing the Apache-2.0 `UiExtension` / `UiExtensionRegistry` seam (`startSshbayUi(mount, extensions)`) for sidebar navigation, `ext:*` views, command palette items, settings slots, and event hooks.
- **Server side:** Python helper in `src/remote/actions/`, installed as `/usr/local/libexec/sshbay-action`, protocol version 1, verbs `capabilities`, `inspect`, `accept`, `status`, `localProbe`.
- **Tests and CI:** Rust tests + `cargo clippy --all-targets -- -D warnings`, Python `unittest`, Playwright + axe-core, plus `./scripts/Check-ReleaseGates.ps1 -Release`. CI fails any file in `src/desktop/src` or `src/ui/src` with 500 or more lines.

## ADR-001: Repository and code separation (Approved)

| Option | Pros | Cons |
| --- | --- | --- |
| A. One repo, Pro behind feature flags | Simplest to build | Proprietary source sits in the public repo, or flags can be flipped; high leak risk. Violates the "no accidental publication" requirement. |
| **B. Public Apache-2.0 core repo + private Pro repo that depends on a pinned core version (Approved)** | Hard physical separation; Pro code and license server config can never reach GitHub by accident; core stays contributor-friendly | Needs small extension seams in core; two release pipelines; Pro must track core versions |
| C. Runtime plugin DLLs | Single installer for both | Rust has no stable ABI, Windows code-signing and loading risk, large security surface, premature for v0.1 |

Decision: Option B approved.
- **Public Apache-2.0 repo (`SSHBay/sshbay`):** holds only Apache-2.0 core, extension boundary (`SshbayExtension`), docs, and automated tests.
- **Private Pro repo (`SSHBay/sshbay-pro`):** holds proprietary Pro crates/UI, `COMMERCIAL_STRATEGY.md`, licensing keys/revocation list, and commercial website source.
- **Private personal operations archive (kept strictly outside the public repository):** holds personal server operational notes and maintenance scripts, physically separated from public git history.

## ADR-002: Upgrade path and data preservation (Core Versioning Implemented; Installer Continuity Approved)

- Both editions share `%LOCALAPPDATA%\SSHBay` and `control.sqlite3` (with one-time migration from legacy `%LOCALAPPDATA%\Hostward` and `%LOCALAPPDATA%\VpsControl`).
- Explicit schema versioning via `PRAGMA user_version` (`CURRENT_SCHEMA_VERSION = 3` in `storage_schema.rs`) is implemented with idempotent upgrades and fails closed (`unsupportedSchemaVersion`) if a database was created by a newer build.
- Pro adds only `pro_*` tables and never alters core tables. Result: Open Source → Pro keeps every server, tag, snippet, preset, history row and setting; Pro → Open Source still opens the same data and ignores `pro_*` tables (`additive_pro_tables_survive_open_source_round_trip` unit test verified).
- Identifier locked to `com.sshbay.desktop` so Windows installers upgrade cleanly in place.

## ADR-003: Central edition configuration and external link opener (Implemented)

- `src/desktop/src/edition.rs` centrally holds `EDITION_ID`, `EDITION_NAME` (`"SSHBay Open Source"`), `LICENSE_NAME`, `APP_VERSION`, and `PRO_WEBSITE_URL = "https://sshbay.com/pro"`.
- The UI fetches these via `get_edition_info` and opens `"pro"` only via `open_external_link` (strict allowlist `"pro"` + `https://`), leaving `open_url_in_browser` strictly loopback-only (`http://127.0.0.1:`).
- `Check-ReleaseGates.ps1 -Release` and `edition::tests` (`SSHBAY_RELEASE_CHECK=1`) block any `.example` / placeholder domain before release.

## ADR-004: Commercial licensing and offline verification (Approved; Implemented in Private Pro Repo in Milestone 4)

Do not implement licensing code in the public Apache-2.0 repo. When implementing Pro in the private Pro repository (`SSHBay/sshbay-pro`, Milestone 4):

- **Pricing & license type:** **Perpetual Fallback License + 1 Year of Pro Updates & Support** (Personal + Business/Agency seats). Buyers keep the last Pro version released before their update window expires forever.
- **Offline activation & refund model (Option B):** 100% offline **Ed25519 signed license key** (`SBPRO1.<payload>.<signature>`) issued immediately upon purchase (zero mandatory phone-home or telemetry), paired with:
  1. A **14/30-day money-back guarantee** handled cleanly by the Merchant of Record, plus
  2. A **compiled SHA-256 `license_id` revocation hash list** inside future Pro updates so refunded/charged-back keys cannot receive future Pro releases while staying 100% offline and privacy-preserving.
- **Checkout / VAT:** Merchant of Record (**Paddle** or **Lemon Squeezy**); private Ed25519 signing keys live strictly outside all source repositories.

## ADR-005: Helper naming and protocol versioning (Approved & Implemented)

- Cleaned legacy internal naming ahead of `v0.1.0` public release: `/usr/local/libexec/vps-control-action` → `/usr/local/libexec/sshbay-action`, `/usr/local/lib/sshbay-actions`, `/etc/sshbay-actions/policy.json`, `/var/lib/sshbay-actions`, `/etc/sudoers.d/sshbay-actions`, transient systemd unit prefix `sshbay-action-<operationId>`.
- Wire protocol remains `1` with verbs `capabilities`, `inspect`, `accept`, `status`, `localProbe`.
- Future Pro helper capabilities will be advertised additively via `capabilities` or a new protocol version while preserving backwards compatibility for existing OS deployments.

## ADR-006: Post-Quantum Hybrid Key Exchange (OS-15 Phases 2 and 3) (Proposed - Awaiting Owner Approval)

### Context and empirical baseline (verified 2026-12-01)

- **Windows 11 inbox OpenSSH client:** `%SystemRoot%\System32\OpenSSH\ssh.exe` on Windows 11 Pro Build 26200 (25H2, Optional Feature `OpenSSH-Client-Package~31bf3856ad364e35~amd64~~10.0.26100.10068`) reports `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2` (`FileVersion 9.5.6.4`, Authenticode `Status=Valid`, `IsOSBinary=True`, signer `CN=Microsoft Windows`). Its `ssh -Q kex` lists only classical KEX algorithms (`curve25519-sha256`, `ecdh-sha2-nistp*`, `diffie-hellman-*`) and zero PQ-hybrid algorithms. Every SSHBay session therefore negotiates classical KEX against PQ-capable Ubuntu 24.04/26.04 hosts ("store now, decrypt later" exposure).
- **Microsoft Win32-OpenSSH GitHub MSI/ZIP releases:** `PowerShell/Win32-OpenSSH` publishes Microsoft-signed builds (verified `10.4.0.0p1-Preview`, `OpenSSH_for_Windows_10.4p1 Win32-OpenSSH-GitHub, LibreSSL 4.3.3`, Authenticode `Status=Valid`, signer `CN=Microsoft Corporation`, issuer `CN=Microsoft Code Signing PCA 2024`). Its `ssh -Q kex` includes `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, and `sntrup761x25519-sha512@openssh.com`. The official MSI installs to `%ProgramFiles%\OpenSSH\`.
- **Phase 1 (Implemented):** `src/desktop/src/ssh_kex.rs` probes `ssh -Q kex` and `ssh -V` once per client binary path, parses `debug1: kex: algorithm:` on the diagnostic path (`ssh_diagnostics.rs`, leaving normal sessions free of `-v`), and displays a calm factual KEX status in the connection diagnostics UI.
- **Phase 3 read-only check (Implemented):** `src/remote/actions/sshd_kex.py` probes `sshd -V` and `sshd -T` (`kexalgorithms`) read-only and exposes `sshdKex` additively in `ProductionHost.capabilities()`.

### Phase 2 proposal: Optional `%ProgramFiles%\OpenSSH\ssh.exe` client selection (Awaiting Owner Approval)

| Option | Pros | Cons / Risks |
| --- | --- | --- |
| A. Keep `%SystemRoot%\System32\OpenSSH\ssh.exe` hardcoded | Zero extra binary validation; always OS-maintained via Windows Update | Users on Windows 11 24H2/25H2 remain stuck on OpenSSH 9.5p2 without PQ-hybrid KEX until Microsoft updates the inbox feature |
| **B. Optional Settings toggle preferring `%ProgramFiles%\OpenSSH\ssh.exe` with strict security gates (Proposed)** | Immediate ML-KEM-768 + sntrup761 PQ-hybrid KEX for users who install Microsoft's official Win32-OpenSSH MSI; zero bundling or redistribution liability; automatic fallback to `System32\OpenSSH` if unavailable | Must verify regular file (no symlinks/junctions), admin-only directory ACL (`ProgramFiles`), and Microsoft Authenticode signature (`WinVerifyTrust` / `CN=Microsoft Corporation`) before executing; never search arbitrary `PATH` |
| C. Bundle Win32-OpenSSH binaries inside SSHBay installer | Zero user setup | Doubles installer size, puts OpenSSH CVE patching burden on SSHBay releases, conflicts with native OS client security model |

#### Phase 2 security invariants (required if Option B is approved)
1. **No arbitrary PATH lookup and no user-writable custom path:** Allow only the two fixed root-protected paths: `%ProgramFiles%\OpenSSH\ssh.exe` (when opt-in preference is enabled) and `%SystemRoot%\System32\OpenSSH\ssh.exe` (default / fallback).
2. **File & signature verification before first execution:** Check `check_regular_file` (blocks symlinks/reparse points), verify parent directory is under `%ProgramFiles%\OpenSSH`, and verify valid Authenticode signature chained to Microsoft (`CN=Microsoft Corporation` or `CN=Microsoft Windows`) before caching the resolved binary.
3. **Coherent companion binary resolution:** All OpenSSH tool call sites must resolve from the same selected directory (`ssh.exe`, `ssh-keygen.exe`, `ssh-add.exe`) so key formats, KEX lists, and agent communication stay consistent:
   - `ssh.exe` (`ssh_executable()`): `ssh.rs` (alias resolution, `run_ssh`, ProxyJump), `tunnels.rs`, `terminal.rs`, `log_stream.rs`, `commander_types.rs`, `ssh_proxyjump.rs`, `ssh_proxyjump_cmd.rs`, `ssh_diagnostics.rs`, `ssh_kex.rs`.
   - `ssh-keygen.exe`: `ssh_proxyjump.rs`, `ssh_identities.rs`.
   - `ssh-add.exe`: `ssh_diagnostics.rs`, `system_inspect.rs`, `ssh_identities.rs`.
4. **Windows `ssh-agent` compatibility note:** The Windows inbox `ssh-agent` service uses named pipe `\\.\pipe\openssh-ssh-agent` which is compatible with Win32-OpenSSH 10.x clients; verify interoperability with existing user keys during Phase 2 QA.

### Phase 3 proposal: Guided server-side `sshd` PQ-KEX drop-in hardening (Awaiting Owner Approval)

Currently `src/remote/actions/production_policy.py` and `src/desktop/src/action_types.rs` explicitly include `ssh.service` and `sshd.service` in `FORBIDDEN_SERVICES` to prevent SSH lockouts. Enabling PQ-hybrid KEX on a server where an old hardening drop-in restricted `KexAlgorithms` requires touching sshd configuration and reloading `ssh.service`, which crosses that lockout boundary.

#### Proposed narrow helper action (`configureSshdPqKex`, not yet implemented)
1. **Eligibility precondition:** Only offered when read-only `sshdKex` reports `status == "classicalOnly"` AND `reason == "configOverride"` (OpenSSH >= 9.0 installed, meaning the server binary already supports PQ-hybrid KEX and no package upgrade is needed).
2. **Allowlisted drop-in only:** Write a single root-owned (`0600`) drop-in file `/etc/ssh/sshd_config.d/99-sshbay-pq-kex.conf` containing only a strict allowlisted `KexAlgorithms` line (starting with `mlkem768x25519-sha256` on OpenSSH >= 9.9 or `sntrup761x25519-sha512@openssh.com` on 9.0-9.8, followed by `curve25519-sha256` fallback so classical clients are never locked out). Never edit `/etc/ssh/sshd_config` in place.
3. **Preview & SHA-256 manifest:** Dry-run computes exact drop-in contents and SHA-256 of existing `/etc/ssh/sshd_config.d/*` state for explicit operator approval.
4. **Validation & safe reload with automatic rollback:** Run `/usr/sbin/sshd -t` before any reload; if `sshd -t` fails, delete the new drop-in and abort with `DefiniteFailure`. Reload (never `restart`, preserving active sessions) via `systemctl reload ssh.service` (or `sshd.service`), then verify a local loopback TCP handshake or `sshd -T` confirms the effective `kexalgorithms`; on verification failure, restore the previous drop-in state and reload back.
5. **Policy gate:** Keep `ssh.service` and `sshd.service` forbidden for generic `serviceRestart`; require an explicit boolean opt-in in `/etc/sshbay-actions/policy.json` (e.g. `sshd.allowPqKexDropIn: true`, default `false`).

### Decision status

- **Phase 1 (OS client + connection KEX detection & calm UI):** Implemented.
- **Phase 2 (`%ProgramFiles%\OpenSSH` optional client switch):** **Proposed - awaiting explicit Owner sign-off before changing `ssh_executable()`.**
- **Phase 3 read-only check (`sshd_kex.py`):** Implemented.
- **Phase 3 server mutation (`configureSshdPqKex`):** **Proposed - awaiting explicit Owner sign-off before implementation.**
- **Phase 4 (Pro fleet PQ-KEX posture audit & reports):** Deferred until Phases 1 to 3 are approved and completed.
