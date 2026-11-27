# SSHBay Project Instructions

Project-level instructions for coding agents working in the public **SSHBay Open Source** repository (`C:\Projects\VPSControl`, to be mirrored/renamed to `sshbay`).

## Product & Editions

- **SSHBay Open Source:** Free, complete, MIT-licensed Windows desktop workspace for managing Linux (Ubuntu) servers over native OpenSSH (Tauri 2 + Rust + SQLite + plain TypeScript/Vite + xterm.js + Python remote helper).
- **SSHBay Pro:** Planned commercial edition (developed in separate private repo `C:\Projects\sshbay-pro`) adding fleet bulk operations, proactive alerting, posture audits, long-term retention, and reporting on top of `sshbay_lib::extensions::SshbayExtension`. Not yet implemented.
- **Current state:** Local Git initialized on `main` (pre-public, not yet pushed to GitHub). Never treat SSHBay as already publicly released.

## Authoritative Docs (Single Source of Truth)

- @docs/PRODUCT_STRATEGY.md — **Read when:** planning UI/UX, Pro presentation, positioning, or website URL changes.
- @docs/EDITION_COMPARISON.md — **Read when:** deciding whether a feature belongs in Open Source or Pro, or rendering comparison UI.
- @docs/FEATURE_ROADMAP.md — **Read when:** picking, updating, or reprioritizing milestones and roadmap items.
- @docs/ARCHITECTURE_DECISIONS.md — **Read when:** touching edition separation, SQLite schema migrations, IPC boundaries, external URLs, licensing, or helper protocol.
- @docs/RELEASE_CHECKLIST.md — **Read when:** preparing for public GitHub push, packaging, or any release.
- Private commercial strategy lives outside this repo at `C:\Projects\sshbay-pro\docs\COMMERCIAL_STRATEGY.md` — **NEVER copy, commit, or quote private commercial notes in this public MIT repo.**
- @SECURITY.md and @CONTRIBUTING.md — **Read when:** changing SSH, auth, web access, helper verbs, or submitting changes.

## Hard Constraints (MUST NOT)

- **Security invariants:** MUST NOT capture/store `sudo` passwords or SSH passphrases, modify `~/.ssh/config` or `~/.ssh/known_hosts`, bind Web Access beyond `127.0.0.1`, bypass the root-owned allowlisted remote helper (`/usr/local/libexec/sshbay-action`) for server mutations, or open arbitrary external URLs via `open_url_in_browser` (must stay `http://127.0.0.1:` only).
- **Edition ethics:** MUST NOT artificially limit, degrade, or paywall existing Open Source features; MUST NOT add pop-ups, recurring upgrade nags, or dark patterns; MUST NOT withhold essential security fixes from Open Source.
- **Truthful status:** MUST NOT advertise unimplemented Pro features as available — mark unbuilt capabilities `Planned` everywhere.
- **No premature commercial/architecture lock-in:** Keep commercial licensing implementation deferred to Milestone 4 in the private `C:\Projects\sshbay-pro` repo (per `ADR-004`).
- **Central Pro URL policy:** Official Pro URL is `https://sshbay.com/pro` centralized in `src/desktop/src/edition.rs` (ADR-003). Keep `./scripts/Check-ReleaseGates.ps1 -Release` passing and verify `https://sshbay.com/pro` is live before tagging `v0.1.0`.
- **Privacy & repo hygiene:** MUST NOT add `docs/private/`, `tasks/`, credentials, personal server aliases, or private operational logs to this public repository.
- **CI code limits:** Keep EVERY file in `src/desktop/src/` and `src/ui/src/` strictly `< 500` lines (`observations.rs` is near the limit — split before adding code). Zero compiler/Clippy/TS warnings; zero `axe-core` WCAG 2.2 AA violations; keep all product UI text in English.

## Conventions & Workflow

- **Collaborative 9-step milestone loop:** Review current code → identify opportunities → present reasoning → discuss trade-offs → get owner approval on material product/architecture choices → implement → test/validate → update roadmap/strategy docs → recommend next milestone.
- **Verify after code edits:**
  - `npm --prefix src/ui run build`
  - `cargo clippy --manifest-path src/desktop/Cargo.toml --all-targets -- -D warnings`
  - `cargo test --manifest-path src/desktop/Cargo.toml`
  - `python -m unittest discover -s tests/remote/actions -p "test_*.py"`
  - `python -m unittest discover -s tests/remote/checks -p "test_*.py"`
  - `npm --prefix src/ui test` (Playwright + axe-core)
  - `./scripts/Check-ReleaseGates.ps1 -Release`
  - Verify `< 500` lines per file in `src/desktop/src/` and `src/ui/src/`.
