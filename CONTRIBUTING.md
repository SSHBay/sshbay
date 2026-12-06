# Contributing to SSHBay

Thanks for helping build **SSHBay**. The Open Source core is licensed under **Apache-2.0**; contributions are accepted under the same license.

---

## Project layout

| Path | Responsibility |
| --- | --- |
| `src/desktop/` | Tauri 2 shell, Rust backend, SQLite store (`user_version = 4`), OpenSSH process runner, `sshbay_lib::extensions::SshbayExtension` seam |
| `src/ui/` | Zero-framework plain TypeScript + Vite + `xterm.js` frontend |
| `src/remote/` | Allowlisted Ubuntu production action helper (`actions/`) and probe scripts (`checks/`) |
| `tests/` | Python helper/check `unittest` suites, PowerShell installer tests, Playwright + `axe-core` UI tests |
| `scripts/` | Build, installer, screenshot, and offline release-gate scripts |

---

## Edition boundaries & product ethics

- **SSHBay Open Source (Apache-2.0)** is complete on its own. Never gate, throttle, or degrade Open Source capabilities, and keep essential security fixes unified across editions.
- Commercial Pro extensions (`SSHBay Pro`, planned in a separate repository atop `sshbay_lib::extensions::SshbayExtension`) must not leak proprietary licensing code, keys, or unreleased Pro promises into this public repository.
- Unbuilt Pro capabilities shown in comparisons (`src/ui/src/pro-catalog.ts`, `docs/EDITION_COMPARISON.md`) must stay marked **Planned**.
- Official Pro link policy: `PRO_WEBSITE_URL` is centralized in `src/desktop/src/edition.rs` (`https://sshbay.com/pro`, ADR-003). External browser opens use the narrow allowlisted `open_external_link` command (`https://` only), while `open_url_in_browser` stays restricted to `http://127.0.0.1:`.

---

## Hard security invariants

Changes violating [SECURITY.md](SECURITY.md) will not be accepted:

1. Never capture, store, or transmit `sudo` passwords, SSH passphrases, or private keys (strip password/secret fields during imports too).
2. Never modify `~/.ssh/config` or `~/.ssh/known_hosts` by default (direct OpenSSH profiles run via `-F none` + explicit flags, host keys pin into `%LOCALAPPDATA%\SSHBay\pinned_known_hosts` with authoritative precedence and global `@revoked` fail-closed enforcement, and optional host-key export or the `~/.ssh/config.d/sshbay.conf` drop-in require explicit operator confirmation with `.bak` backup).
3. Bind Web Access strictly to `127.0.0.1` with a rotatable 256-bit ephemeral token.
4. Keep privileged server changes routed through the helper (`/usr/local/libexec/sshbay-action`, root-owned and allowlisted, protocol v1) after a two-step preview (`dry-run` manifest + explicit user approval). Operator actions (container, Compose, process and remote file changes) run as the SSH login user behind the per-server Interactive shell permission. A new change path of either kind needs an ADR in `docs/ARCHITECTURE_DECISIONS.md`.
5. Preserve SQLite schema compatibility (`PRAGMA user_version` + idempotent additive migrations in `src/desktop/src/storage_schema.rs` and `src/desktop/src/storage_v4.rs`).

---

## Code standards

- **Strict file size gate:** EVERY file in `src/desktop/src/` and `src/ui/src/` must stay **strictly under 500 lines** (`Check-ReleaseGates.ps1` and CI enforce this). Split cohesive modules rather than growing large files.
- Zero Rust compiler warnings, zero `clippy -- -D warnings` lints, zero `tsc --noEmit` errors.
- Zero `axe-core` WCAG 2.2 AA violations across all UI views and dialogs.
- Keep all product UI copy in clear, calm English, and never commit personal server aliases, keys, credentials, or local workspace paths.

---

## Local development & full verification

Prerequisites: Rust (stable) + `cargo`, Node.js 22+, Python 3.10+, WebView2 (Windows 11), and `cargo install tauri-cli` for NSIS (`.exe`) and WiX (`.msi`) packaging.

Hot-reload UI work: `npm --prefix src/ui run dev`, then `cargo tauri dev` from `src/desktop`.

Run the full verification suite before opening a PR:

```powershell
npm --prefix src/ui install
npm --prefix src/ui run build                                                       # TypeScript check + Vite production bundle
cargo clippy --manifest-path src/desktop/Cargo.toml --all-targets -- -D warnings   # Zero-warning lint gate
cargo test --manifest-path src/desktop/Cargo.toml                                  # Rust backend tests
python -m unittest discover -s tests/remote/actions -p "test_*.py"                 # Remote helper action tests
python -m unittest discover -s tests/remote/checks -p "test_*.py"                  # Remote check tests
pwsh -NoProfile -File tests/scripts/Install-SSHBay.Tests.ps1                       # Installer script SHA-256 & URL tests
pwsh -NoProfile -File tests/scripts/Install-UbuntuProductionActions.Tests.ps1      # Ubuntu helper installer script tests
pwsh -NoProfile -File tests/scripts/Sign-WindowsArtifact.Tests.ps1                 # Windows signing hook tests
pwsh -NoProfile -File tests/scripts/Prepare-ReleaseVersion.Tests.ps1               # Release version sync & changelog tests
npm --prefix src/ui test                                                           # Playwright + axe-core (WCAG 2.2 AA)
./scripts/Check-ReleaseGates.ps1 -Release                                          # Line limit, URL, hygiene & license audit
```

## Pull request checklist

- [ ] Tests added or updated, and every suite above passes
- [ ] All source files in `src/desktop/src/` and `src/ui/src/` stay under 500 lines
- [ ] Zero compiler/Clippy/TypeScript warnings and zero `axe-core` violations
- [ ] No secrets, credentials, `.env` files, or local developer machine paths committed
- [ ] Security-relevant changes explained in the PR description
