# SSHBay Local CLI and Automation (`OS-14`)

`sshbay-cli` is SSHBay Open Source's native Windows CLI. It talks to a running SSHBay Desktop instance over an opt-in, mutually authenticated Windows Named Pipe so scripts and operators can query Unified Assets, inspect server status and operations, list tunnels, and run read-only checks using the exact same Rust core, SQLite database, pinned host-key resolver (`ssh_trust_resolve.rs`), and permission model as the desktop UI.

## Security Model and Defaults

- **Disabled by default:** Local automation stays off until you explicitly enable it inside the local SSHBay Desktop window under **Settings -> Local CLI & Automation** (`#settings-automation`). Browser Web Access cannot enable, configure, pair, or revoke automation clients (`403 desktopOnlyCommand`).
- **Transport:** Windows Named Pipe (`\\.\pipe\sshbay-automation-v1-<tag>`) created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and a protected current-user `TokenUser` SID-only DACL (no `Everyone`, `Users`, `Authenticated Users`, `SYSTEM`, or `Administrators` ACEs). No TCP port is opened.
- **Two-layer mutual server authentication before secrets move:**
  1. **Process & binary verification (`automation_pipe_win.rs`):** `sshbay-cli` inspects the pipe server PID via `GetNamedPipeServerProcessId` and `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, verifies identical Windows user SID (`EqualSid`), verifies a non-reparse co-located Desktop executable (`sshbay.exe` or `sshbay-pro-desktop.exe` under `ServerExePolicy::ProductionStrict`), and checks Windows Authenticode leaf certificate SHA-256 consistency (`authenticode_leaf_sha256`). Signed releases enforce matching Authenticode leaf SHA-256 thumbprints and reject unsigned peers, while unsigned `v0.1.x` preview builds verify co-located non-reparse executables, same user SID, and mutual HMAC until `COM-03` Authenticode signing is enabled.
  2. **Cryptographic challenge-response (`automation_crypto.rs`):** Before sending requests, client and server complete an HMAC-SHA256 mutual challenge-response bound via domain-separated tags (`sshbay-ipc-v1:server-challenge`, `sshbay-ipc-v1:pair-server-challenge`, etc.) over `(pipe_name, client_kind, slug, client_nonce, server_nonce, lifecycle_epoch)` and either the 60-second pairing code (`PairChallenge` / `PairOk` confirmation MAC) or the derived 32-byte per-client key (`Challenge` server MAC + per-request/response MACs).
  3. This blocks pipe squatting, server impersonation, endpoint hijacking, replay, and unauthorized credential collection by non-SSHBay processes.
- **Client identity separation:** Every client is registered with an immutable `ClientKind` (`cli` or `mcp`) and an explicit least-privilege scope list:
  - CLI scopes: `read:inventory`, `read:status`, `read:checks`, `read:operations`, `collect:live` (plus Pro CLI scopes `pro:fleet:read`, `pro:fleet:collect`, `pro:reports:export`).
  - MCP scopes: `mcp:read`, `mcp:propose:plan`.
  - CLI credentials cannot call MCP-only capabilities, and MCP credentials cannot call CLI-only capabilities (`wrongClientKind` / `wrongClientKindScope`).
- **Fail-closed workstation lifecycle:** Automation refuses requests during startup until Desktop readiness completes, and immediately aborts active sessions, wipes pending pairing sessions, and bumps `lifecycle_epoch` on Windows lock (`WTS_SESSION_LOCK`), suspend (`PBT_APMSUSPEND`), console or RDP disconnect, logoff, client revocation/deletion, or shutdown. A system resume event alone never clears `workstation_locked`; SSHBay requires verified unlock (`mark_workstation_unlocked_if_epoch`) or explicit operator confirmation.

## Honest Trust-Boundary Disclosures

- **Same-user Windows malware boundary:** Windows Named Pipe DACLs, `GetNamedPipeServerProcessId`, Authenticode verification, and mutual HMAC challenge-response protect against unprivileged local users, remote SMB clients, and unauthenticated or squatting processes. They cannot stop hostile code already running with full privileges inside the **same Windows user account** (same-user code can inspect Windows Credential Manager entries owned by that user, attach to user-session processes, or inject into interactive sessions). Treat workstation account compromise as full compromise of any automation credentials stored in that user profile.
- **External AI agents holding a CLI credential:** If you grant an external AI agent or shell tool direct access to a paired `sshbay-cli` credential (Windows Credential Manager entry, stdin token, or `SSHBAY_AUTOMATION_TOKEN`), that agent can invoke any scope granted to that CLI client outside the narrower MCP gateway boundary. Use dedicated least-privilege scopes for scripts and keep separate `mcp`-kind registrations for AI integrations.

## Pairing and Credentials

1. Open SSHBay Desktop -> **Settings -> Local CLI & Automation** and turn on **Enable local Named Pipe automation**.
2. Click **Pair CLI client**, choose a slug (for example `workstation-cli`) and least-privilege scopes, and copy the one-time 60-second pairing code (`sbp_...`).
3. Run pairing from PowerShell (`--code` and `--token` are hard-banned on the command line and exit with code `2` so secrets never enter process argv or shell history):

```powershell
# Interactive masked prompt or piped over stdin:
Write-Output "<one-time-pairing-code>" | sshbay-cli --client workstation-cli auth pair --code-stdin
```

Pairing stores the derived per-client secret in Windows Credential Manager under the current Windows user (`SSHBay/cli/<pipe_tag>/<slug>`).

### Temporary Script Tokens and Precedence

For short-lived scripts, create a time-bounded script token (`sba_v1_...`) in Settings and pass it over stdin rather than process arguments or persistent environment variables:

```powershell
# Preferred: read temporary token from stdin
Get-Content -Raw .\token.txt | sshbay-cli --client ci-readonly --token-stdin --json assets list
```

Credential resolution precedence:
1. `--token-stdin` (preferred for temporary script credentials; reads up to 4096 UTF-8 bytes from stdin).
2. `SSHBAY_AUTOMATION_TOKEN` environment variable (fallback when stdin carries other data).
3. Windows Credential Manager paired credential for `--client <slug>` (or `SSHBAY_AUTOMATION_CLIENT`, defaulting to `default`).

## Command Reference (`OS-14`)

Global flags: `--json`, `--client <slug>`, `--token-stdin`, `--no-color`, `--help`, `--version`.

| Command | Capability / Mode | Required Scope | Behavior |
| --- | --- | --- | --- |
| `sshbay-cli doctor` | Offline + pipe check | None | Checks local pipe identity, Desktop process trust, and CredMan entry presence |
| `sshbay-cli automation status` | Local + optional `auth.whoami` | Optional CLI cred | Reports offline pipe verification plus live client identity when paired |
| `sshbay-cli completion <pwsh\|bash\|zsh>` | Offline | None | Prints shell completion script |
| `sshbay-cli auth pair [--code-stdin]` | Mutual-auth pairing | 60s pairing code | Completes pairing and saves derived secret in Windows Credential Manager |
| `sshbay-cli auth whoami` | `auth.whoami` | Any CLI cred | Verifies server identity, lifecycle epoch, allowlists, and granted scopes |
| `sshbay-cli auth logout` | Local CredMan | None | Removes stored client credential from Windows Credential Manager |
| `sshbay-cli status` | `core.status` | `read:status` | Returns scoped workspace and automation summary counts |
| `sshbay-cli assets list [--tag T] [--os O]` | `core.assets.list` | `read:inventory` | Lists allowed Unified Assets with `id`, `identityEpoch`, `osFamily`, `managementState`, and transports |
| `sshbay-cli assets show <asset-id>` | `core.assets.get` | `read:inventory` | Returns allowed Unified Asset details (never returns passwords, private keys, or secrets) |
| `sshbay-cli assets status <asset-id>` | `core.assets.status` | `read:status` | Returns connection state, metrics snapshot, workload summary, and update counts |
| `sshbay-cli checks list [--asset <id>]` | `core.checks.list` | `read:checks` | Lists configured HTTPS/local health checks for allowed assets |
| `sshbay-cli checks show <asset-id>` | `core.checks.list` | `read:checks` | Shows configured checks for a single allowed asset |
| `sshbay-cli checks run <asset-id>` | `core.checks.run` | `read:checks` + `collect:live` | Runs configured read-only health checks for an allowed asset |
| `sshbay-cli tunnels list [--asset <id>]` | `core.tunnels.list` | `read:status` | Lists configured SSH tunnel presets and active tunnel status |
| `sshbay-cli operations list [--asset <id>] [--limit N]` | `core.operations.list` | `read:operations` | Lists recorded guided operation history scoped to allowed assets |
| `sshbay-cli operations show <op-id>` | `core.operations.status` | `read:operations` | Returns status details for one allowed guided operation |

## Exit Codes

| Code | Constant | Meaning |
| --- | --- | --- |
| `0` | `OK` | Success |
| `2` | `USAGE` | Usage error, invalid arguments, or banned secret CLI flag (`--token` / `--code`) |
| `3` | `NOT_RUNNING` | Desktop unreachable, automation disabled, or Named Pipe unavailable |
| `4` | `AUTH_OR_LOCKED` | Workstation locked, auth/pairing failure, server identity mismatch, revoked/expired client, or invalidated session |
| `5` | `FORBIDDEN` | Scope denied, wrong `ClientKind`, asset not in allowlist, license required, or rate limited |
| `6` | `NOT_FOUND` | Asset, server, operation, or capability not found |
| `7` | `CONFLICT_OR_STALE` | Stale generation/policy, asset identity or OS conflict, or concurrency limit reached |
| `8` | `PROBE_OR_REMOTE_ERROR` | Remote probe failure, server not connected, SSH failure, or timeout |
| `9` | `INTERNAL` | Unexpected internal error |
| `130` | `INTERRUPTED` | Interrupted by `Ctrl+C` |

## Packaging and Supply Chain

`sshbay-cli.exe` is compiled as a native multi-bin target (`[[bin]] name = "sshbay-cli"`) inside `src/desktop/Cargo.toml` and bundled side-by-side with `sshbay.exe` inside the official Windows NSIS (`.exe`) and WiX (`.msi`) installers. Tauri invokes `src/desktop/tauri.signing.conf.json` (`scripts/Sign-WindowsArtifact.ps1`) on `sshbay-cli.exe`, `sshbay.exe`, and both outer installers during release builds. Release CI verifies Authenticode signatures on extracted inner binaries inside both `.msi` and `.exe` payloads and attests inner (`sshbay.exe`, `sshbay-cli.exe`) and outer (`*.exe`, `*.msi`, `SHA256SUMS.txt`) build provenance via `actions/attest@v4`. Standalone CLI binaries are not published outside the official installer release process.
