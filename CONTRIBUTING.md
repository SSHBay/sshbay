# Contributing to SSHBay

Thanks for helping. SSHBay is MIT-licensed; contributions are accepted under the same license.

## Prerequisites

- Rust (stable) and `cargo`
- Node.js 20+
- Python 3.10+
- Windows: WebView2 runtime; for the installer, `cargo install tauri-cli` (NSIS is downloaded by Tauri)

## Local development

```powershell
npm --prefix src/ui install
npm --prefix src/ui run build          # type-check + bundle the UI
cargo test --manifest-path src/desktop/Cargo.toml
python -m unittest discover -s tests/remote/actions -p "test_*.py"
python -m unittest discover -s tests/remote/checks -p "test_*.py"
npm --prefix src/ui test               # Playwright + axe-core
```

For hot-reload UI work: `npm --prefix src/ui run dev`, then `cargo tauri dev` from `src/desktop`.

## Conventions

- Every source file in `src/desktop/src/` and `src/ui/src/` stays under 500 lines. Split by feature instead.
- Zero compiler warnings and zero TypeScript errors.
- The UI must pass axe-core WCAG 2.2 AA checks.
- Never add code that captures `sudo` passwords or SSH passphrases, or that edits `~/.ssh/config` or `known_hosts`.
- Keep the Ubuntu helper protocol backwards-compatible, or document the migration.
- Fix lint, type and test findings of every severity, not only the serious ones.

## Pull request checklist

- [ ] Tests added or updated, and all suites above pass
- [ ] No file over 500 lines, no new warnings
- [ ] No secrets, credentials or `.env` files committed
- [ ] Security-relevant changes explained in the PR description
