## Summary

Briefly describe what changed and why.

## Security Invariants Check

- [ ] No `sudo` passwords, SSH passphrases, RDP passwords, or imported secret fields are requested, logged, or stored.
- [ ] `~/.ssh/config` and `~/.ssh/known_hosts` are never modified; pinned host-key checks stay enforced.
- [ ] Loopback Web Access stays strictly bound to `127.0.0.1` with ephemeral token authentication.
- [ ] Keep privileged server changes routed through the helper (`/usr/local/libexec/sshbay-action`) with dry-run preview. Operator actions run as the SSH login user behind the per-server Interactive shell permission, and a new change path of either kind comes with an ADR.
- [ ] No private commercial strategy notes, personal hostnames, or local paths are included in this public Apache-2.0 repository.

## Verification

- [ ] `npm --prefix src/ui run build`
- [ ] `cargo clippy --manifest-path src/desktop/Cargo.toml --all-targets -- -D warnings`
- [ ] `cargo test --manifest-path src/desktop/Cargo.toml`
- [ ] `python -m unittest discover -s tests/remote/actions -p "test_*.py"` and `tests/remote/checks`
- [ ] `npm --prefix src/ui test` (Playwright + `axe-core` WCAG 2.2 AA, 0 violations)
- [ ] `./scripts/Check-ReleaseGates.ps1 -Release` (including `< 500` lines per file in `src/desktop/src/` and `src/ui/src/`)
