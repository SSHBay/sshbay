# SSHBay Release Checklist

Authoritative pre-public-release and per-release gate checklist. **Do not push a public GitHub repository or publish installers until every blocking item (`[ ]`) for that release scope is verified.**

---

## 1. Public Repository Hygiene & Private Asset Separation

- [x] **Separate commercial strategy (`docs/private/`):** Moved commercial strategy docs to the separate private Pro repository and kept `docs/private/` in `.gitignore`.
- [x] **Separate personal operational logs & maintenance scripts:** Moved internal operational logs, legacy plans/fixtures, and personal maintenance scripts to a private operations archive outside this public repository.
- [x] **Remove personal defaults from application source:** Replaced seeded default server profile with clean empty-state onboarding (`OS-02`).
- [x] **Sanitize test fixtures:** Generic example fixtures used across Rust, Python, and Playwright tests.
- [x] **Initialize clean local Git history:** Run `git init -b main` on the sanitized tree with zero private files, personal hostnames, or historical operational logs in commits.
- [x] **Final secret scan before first remote push:** Audit `git log` / tree with `gitleaks` or regex scan prior to pushing publicly to `github.com/sshbay`.

## 2. Website URL & Truthful Claims Gate

- [x] **Official domain registered & configured centrally:** `PRO_WEBSITE_URL` set to `https://sshbay.com/pro` in `src/desktop/src/edition.rs` (ADR-003).
- [x] **Automated URL & release-gate check passes:** `./scripts/Check-ReleaseGates.ps1 -Release` and `SSHBAY_RELEASE_CHECK=1 cargo test --manifest-path src/desktop/Cargo.toml` pass cleanly.
- [x] **Website live check (Milestone 3 blocker before public v0.1.0 launch):** Confirm `https://sshbay.com/pro` resolves live over HTTPS (HTTP 200) before publishing links or tagging `v0.1.0`.
- [x] **Truthful feature status audit:** All unbuilt Pro capabilities in `src/ui/src/pro-catalog.ts` and `docs/EDITION_COMPARISON.md` are marked `Planned`.

## 3. Architecture, Data Safety & Upgrade Integrity

- [x] **Edition boundary check:** No Open Source capability gated or degraded; security fixes shared across editions.
- [x] **SQLite schema versioning & data migration:** `%LOCALAPPDATA%\SSHBay\control.sqlite3` automatically migrates once from legacy `Hostward` or `VpsControl` directories; `PRAGMA user_version = 4` + verified pre-v4 `VACUUM INTO` snapshot + fail-closed guard + `pro_*` round-trip tests pass.
- [x] **Clean helper naming & protocol v1:** `/usr/local/libexec/sshbay-action` + installer scripts (`scripts/Install-UbuntuProductionActions.*`) updated consistently ahead of `v0.1.0`.
- [x] **External link security check:** `open_url_in_browser` stays `http://127.0.0.1:` loopback-only; `open_external_link` allows only allowlisted `"pro"` over `https://`.

## 4. Security, Privacy & License Compliance

- [x] **Security invariants verified (`SECURITY.md`):** No credential capture, strict pinned `known_hosts`, `127.0.0.1`-only web access, root-owned allowlisted helper, outbound SSRF protections, Windows lock/suspend teardown.
- [x] **Zero-warning Clippy CI gate enabled:** `cargo clippy --manifest-path src/desktop/Cargo.toml --all-targets -- -D warnings` enforced in `.github/workflows/ci.yml`.
- [x] **Offline Apache-2.0 & third-party license audit passes (`./scripts/Check-ReleaseGates.ps1 -Release`):** Zero GPL/AGPL/LGPL/SSPL/BUSL or unspecified licenses across Windows-target Rust crates and `package-lock.json` (`MPL-2.0` Rust transitive crates and dev-only npm tools compatible with Apache-2.0 & Pro attribution).
- [x] **Release-tag vulnerability audit:** Run online `cargo audit` and `npm audit` before public tagging.

## 5. Automated Test & CI Quality Gates

Re-run cleanly on the release commit before packaging:

- [x] **Frontend type-check & production bundle:** `npm --prefix src/ui run build` -> 0 errors/warnings.
- [x] **Rust backend tests & Clippy:** `cargo test --manifest-path src/desktop/Cargo.toml` and `cargo clippy --manifest-path src/desktop/Cargo.toml --all-targets -- -D warnings` -> all pass, 0 warnings.
- [x] **Remote Python & installer script tests:** `python -m unittest discover -s tests/remote/actions -p "test_*.py" -v`, `tests/remote/checks`, and all five PowerShell suites (`tests/scripts/Install-SSHBay.Tests.ps1`, `tests/scripts/Install-UbuntuProductionActions.Tests.ps1`, `tests/scripts/Sign-WindowsArtifact.Tests.ps1`, `tests/scripts/Prepare-ReleaseVersion.Tests.ps1`, `tests/scripts/Verify-BundlePackaging.Tests.ps1`) -> 100% pass.
- [x] **Playwright UI + Accessibility (WCAG 2.2 AA):** `npm --prefix src/ui test` -> all pass, `axe-core` = `0` violations, English/German key parity verified.
- [x] **CI `<500` line rule & release gates:** `./scripts/Check-ReleaseGates.ps1 -Release` -> exit 0.

## 6. Packaging, Signing & Release Distribution (Milestone 3)

- [x] **Build NSIS (`.exe`) & WiX (`.msi`) installers with bundled CLI:** Build `cargo build --release --manifest-path src/desktop/Cargo.toml --bin sshbay-cli` and run `cd src/desktop; cargo tauri build --bundles nsis,msi --config tauri.signing.conf.json` (Tauri natively bundles and signs `[[bin]] sshbay-cli` alongside `sshbay.exe`). Verify MSI COM tables (`File`, `Component`, `Upgrade`, `InstallExecuteSequence`), `msiexec /a` administrative extraction, `7z x` NSIS extraction, and ephemeral-cert signing via `tests/scripts/Verify-BundlePackaging.Tests.ps1` without installing onto the workstation.
- [x] **Code signing (`COM-03`) & supply-chain provenance:** `v0.1.x` ships unsigned NSIS `.exe` and WiX `.msi` installers with published `SHA256SUMS.txt` checksums and SLSA build provenance (`actions/attest@v4` covering inner `sshbay.exe` and `sshbay-cli.exe` plus outer `.exe`, `.msi`, and `SHA256SUMS.txt`; standalone sidecar binaries are never published outside the installers). A modular, secret-gated Authenticode + RFC-3161 signing and verification hook (`scripts/Sign-WindowsArtifact.ps1` + `src/desktop/tauri.signing.conf.json`) is wired into `release.yml`, verifying outer installers AND extracted inner binaries from both `.msi` and `.exe` payloads before release publication when `SSHBAY_SIGN_REQUIRED=true`.
- [x] **Sync website checksums:** Update `sshbay.com` (`index.html`) file sizes and SHA-256 digests from the CI-published `v0.1.0` `SHA256SUMS.txt` before flipping the release public.
- [ ] **Clean-VM install smoke test:** Install on clean Windows, verify onboarding, and verify upgrade/reinstall preserves `%LOCALAPPDATA%\SSHBay\` (`install.ps1` download and SHA-256 verification passed in Windows 11 24H2 Sandbox; full installer execution awaits `COM-03` Authenticode signing in Milestone 5 because Windows 11 24H2 Smart App Control blocks unsigned `.exe` binaries).
- [x] **Documentation & screenshots ready:** `README.md` screenshots/steps updated, `docs/QUICKSTART.md` and `CHANGELOG.md` created (`SHA-256` checksums & public website readiness remain before `v0.1.0` tagging).
- [x] **Post-Public GitHub Security Activation (Launch Reminder):** Immediately after flipping `SSHBay/sshbay` from Private to Public, enable **Private vulnerability reporting** under **Settings → Advanced Security** on `SSHBay/sshbay`, and re-apply the Org Advanced Security configuration (`Secret scanning`, `Push protection`, `CodeQL`, `Dependabot`).

## 7. Per-Release Recurring Sync (Every `vX.Y.Z` Tag)

Run these steps for every new release tag so GitHub repository docs and `sshbay.com` stay aligned with the shipped binaries:

1. **Pre-tag GitHub docs & feature audit (`SSHBay/sshbay`):** Diff `git log <previous-tag>..HEAD --stat` and update `CHANGELOG.md`, `README.md` (`## Features` and install notes), `docs/QUICKSTART.md`, `docs/EDITION_COMPARISON.md`, `docs/FEATURE_ROADMAP.md`, `SECURITY.md`, in-app `src/ui/src/views/help-panel.ts`, and `src/ui/src/pro-catalog.ts` (keep unshipped Pro and platform items labeled `Planned`). Re-run `node scripts/Capture-DocsScreenshots.mjs` if UI layouts changed.
2. **Atomic version bump & pre-tag gate:** Run `pwsh -NoProfile -File ./scripts/Prepare-ReleaseVersion.ps1 -Version X.Y.Z [-PromoteChangelog]`, then verify `pwsh -NoProfile -File ./scripts/Check-ReleaseGates.ps1 -Release -ExpectedTag vX.Y.Z` plus all Rust, UI, Python, and Playwright suites pass with zero warnings.
3. **Tag push & Draft release verification:** Push `main` and tag `vX.Y.Z`. Confirm `.github/workflows/release.yml` uploads the `.exe`, `.msi`, `latest.json`, `SHA256SUMS.txt`, SLSA provenance attestations, and `CHANGELOG.md` release notes to the Draft GitHub Release.
4. **Website sync & editorial review (`SSHBay/sshbay-web`):** Review the auto-opened `release/sync-vX.Y.Z` Pull Request (or run `pnpm run sync:release -- --tag vX.Y.Z` locally) to update `release.json`, direct `.exe`/`.msi` download links, byte/MiB sizes, `SHA-256` checksums, `public/install.ps1`, and `public/install.sh`. Review the `CHANGELOG.md` entries in the PR against `index.html` (`#features`, `#workspace` screenshots, `#helper-guard`, `#editions`), `pro/index.html`, and `PRODUCT.md`, then verify `pnpm run check`, `pnpm run test`, and `pnpm run deploy:dry-run` pass.
   - **Next Core release (`v0.1.5+`, Track B sync checklist - `sshbay-web` intentionally left untouched while `v0.1.4` remains published):** When the next authorized Core release ships Track B (`WP-B0` through `WP-B11`), update `sshbay-web` `index.html`, `pro/index.html`, `PRODUCT.md`, and refreshed Playwright screenshots to cover: (a) private `pinned_known_hosts` trust store (`ADR-009`) with authoritative precedence and optional `~/.ssh/config.d/sshbay.conf` drop-in, (b) pure-Rust SFTP v3 + verified `scp.exe` / explicit `-O` Transfer Dock, recursive transfers, WSL2 local pane, client-mediated `Server A <-> Server B` bridge, and parameterized transfer templates with Wrong-Shell Guard (`ADR-010`), (c) opt-in per-profile RDP loopback IP isolation (`127.0.x.y`) + CredSSP wizard and Helper Setup Wizard v2, (d) collapsible sidebar rail and responsive layout, and (e) updated `PRO-15` Pro Commander differentiators (keeping unshipped Pro features and macOS/Linux desktop builds truthfully marked `Planned`).
5. **Publish GitHub Release before live website deploy:** Flip the GitHub Release from Draft to Public (`gh release edit vX.Y.Z --repo SSHBay/sshbay --draft=false --latest`) and verify the direct `.exe` and `.msi` download URLs return HTTP 200 before running `pnpm run deploy` on `sshbay.com`.

## 8. Outstanding Cross-Track Hardware, Platform & Commercial Release Gates

Track these unverified release gates truthfully before any next public Core or Milestone 5 commercial Pro release:

- [ ] **Live Windows Server / Windows 11 OpenSSH & RDP + RD Gateway validation:** Validate Core/Pro SSH posture probes (`src/posture/windows.rs`, standard user vs admin, UAC, PowerShell quoting/encoding), live RDP `127.0.x.y` CredSSP launch, and Pro RD Gateway launch on a live Windows Server host.
- [ ] **Live macOS Intel & Apple Silicon OpenSSH validation:** Validate SSH Remote Login OS probe, SFTP/Commander, and Pro macOS posture checks (`src/posture/macos.rs`) on live macOS targets.
- [ ] **Physical OS drag-and-drop & multi-monitor DPI visual verification:** Verify Windows Explorer file drag-and-drop into WebView2 Terminal/Commander and multi-DPI scaling (`125%`, `150%`, ultrawide) in a packaged native Windows desktop build.
- [ ] **Manual WCAG 2.2 AA accessibility audit:** Complete manual screen-reader (NVDA/Narrator), keyboard-only, 200% to 400% zoom/reflow, and Windows High Contrast (`forced-colors`) checks beyond automated `axe-core`.
- [ ] **Windows Authenticode signing (`COM-03`) & Clean-VM Smart App Control install:** Activate OV/EV/Cloud HSM signing and verify clean Windows 11 Smart App Control installation.
- [ ] **Milestone 5 commercial launch prerequisites (`COM-04` / `WEB-04`):** Finalize seller/billing entity, single Merchant of Record, refund window, standalone Pro EULA, and truthful website sync.
