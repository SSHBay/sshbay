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
