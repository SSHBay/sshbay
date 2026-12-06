//! Production helper command builder (PS 5.1 + pwsh 7), bundle SHA-256 drift detection,
//! and desktop-only local PowerShell review console launcher (`WP-B8`).

use crate::error::{AppError, AppResult};
use crate::helper::{find_project_root, ps_single_quote, validate_services, HELPER_MODULES};
use crate::identity_store::IdentityStore;
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, run_ssh};
use crate::storage::{ServerProfile, Store};
use crate::storage_v3::get_meta_string;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HelperShellKind {
    #[default]
    Powershell,
    Pwsh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HelperCommandMode {
    #[default]
    Apply,
    DryRun,
    UninstallDryRun,
    Uninstall,
}

#[derive(Debug, Clone, Default)]
pub struct HelperCommandOptions {
    pub shell: HelperShellKind,
    pub mode: HelperCommandMode,
    pub prefer_program_files_openssh: bool,
    pub identity_file_override: Option<String>,
    pub allow_sshd_pq_kex: Option<bool>,
}

/// Resolves an attached SSH Identity Profile's `identity_file` when present.
pub fn resolve_profile_identity_file(db_path: &Path, profile: &ServerProfile) -> Option<String> {
    if let Some(ref direct) = profile.direct {
        if let Some(ref explicit) = direct.identity_file {
            if !explicit.trim().is_empty() {
                return Some(explicit.clone());
            }
        }
    }
    let id = profile.ssh_options.identity_profile_id.as_deref()?;
    let store = IdentityStore::open(db_path).ok()?;
    let ident = store.get(id).ok()?;
    if ident.kind != "ssh" {
        return None;
    }
    ident.identity_file.filter(|s| !s.trim().is_empty())
}

pub fn read_prefer_program_files_openssh(db_path: &Path) -> bool {
    get_meta_string(db_path, "prefer_program_files_openssh")
        .ok()
        .flatten()
        .as_deref()
        == Some("true")
}

/// Builds a PowerShell 5.1 (`powershell.exe -NoProfile -ExecutionPolicy Bypass -File ...`)
/// or PowerShell 7 (`pwsh -NoProfile -File ...`) command for the helper installer script.
pub fn build_helper_command(
    project_root: &Path,
    profile: &ServerProfile,
    services: &[String],
    opts: &HelperCommandOptions,
) -> String {
    let script = project_root
        .join("scripts")
        .join("Install-UbuntuProductionActions.ps1");
    let script_str = script.to_string_lossy();
    let script_clean = script_str.strip_prefix(r"\\?\").unwrap_or(&script_str);
    let prefix = match opts.shell {
        HelperShellKind::Powershell => {
            format!("powershell.exe -NoProfile -ExecutionPolicy Bypass -File {}", ps_single_quote(script_clean))
        }
        HelperShellKind::Pwsh => {
            format!("pwsh -NoProfile -File {}", ps_single_quote(script_clean))
        }
    };
    let mut parts = vec![prefix];
    if let Some(ref direct) = profile.direct {
        parts.push(format!("-HostName {}", ps_single_quote(&direct.host)));
        parts.push(format!("-User {}", ps_single_quote(&direct.user)));
        parts.push(format!("-Port {}", direct.port));
        if let Some(ref pj) = direct.proxy_jump {
            parts.push(format!("-ProxyJump {}", ps_single_quote(pj)));
        }
    } else {
        parts.push(format!("-Alias {}", ps_single_quote(&profile.alias)));
    }
    if let Some(ref id_file) = opts.identity_file_override {
        parts.push(format!("-IdentityFile {}", ps_single_quote(id_file)));
        parts.push("-IdentitiesOnly".into());
    }
    if opts.prefer_program_files_openssh {
        parts.push("-PreferProgramFilesOpenSsh".into());
    }
    match opts.mode {
        HelperCommandMode::Uninstall => {
            parts.push("-Uninstall".into());
            parts.push("-Apply".into());
        }
        HelperCommandMode::UninstallDryRun => {
            parts.push("-Uninstall".into());
        }
        HelperCommandMode::DryRun | HelperCommandMode::Apply => {
            if !services.is_empty() {
                parts.push(format!("-AllowedServices {}", ps_single_quote(&services.join(","))));
            }
            match opts.allow_sshd_pq_kex {
                Some(true) => parts.push("-AllowSshdPqKex".into()),
                Some(false) => parts.push("-DisableSshdPqKex".into()),
                None => {}
            }
            if opts.mode == HelperCommandMode::Apply {
                parts.push("-Apply".into());
            }
        }
    }
    parts.join(" ")
}

/// Computes a deterministic SHA-256 digest over the 12 LF-normalized Python helper modules.
pub fn compute_local_bundle_sha256(project_root: &Path) -> AppResult<String> {
    let mut hasher = Sha256::new();
    for name in HELPER_MODULES {
        let src = project_root
            .join("src/remote/actions")
            .join(format!("{name}.py"));
        let text = std::fs::read_to_string(&src)?.replace("\r\n", "\n");
        hasher.update(format!("{name}.py\0").as_bytes());
        hasher.update(text.as_bytes());
        hasher.update(b"\0");
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Probes the SHA-256 digest of installed `/usr/local/lib/sshbay-actions/*.py` modules over pinned SSH.
pub async fn probe_remote_helper_sha256(
    data_dir: &Path,
    observations: &ObservationManager,
    server_id: &str,
) -> Option<String> {
    let (binding, target) = crate::commander_types::verified_fresh_binding(observations, server_id).await.ok()?;
    let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key).ok()?;
    let modules_py = HELPER_MODULES
        .iter()
        .map(|m| format!("'{m}'"))
        .collect::<Vec<_>>()
        .join(",");
    let cmd = format!(
        "/usr/bin/python3 -I -c \"import hashlib,pathlib; h=hashlib.sha256(); d=pathlib.Path('/usr/local/lib/sshbay-actions'); [((h.update((n+'.py\\0').encode()), h.update((d/(n+'.py')).read_bytes().replace(b'\\r\\n',b'\\n')), h.update(b'\\0'))) for n in ({modules_py},)]; print(h.hexdigest())\" 2>/dev/null"
    );
    let out = run_ssh(&binding, Some(&lease.path), &cmd, None, Duration::from_secs(6), 4096).await.ok()?;
    if out.exit_code != 0 || out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return None;
    }
    let hex_hash = out.stdout.trim();
    if hex_hash.len() == 64 && hex_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex_hash.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn classify_helper_drift(installed: bool, local: Option<&str>, remote: Option<&str>) -> String {
    if !installed {
        return "unknown".into();
    }
    match (local, remote) {
        (Some(l), Some(r)) if l.eq_ignore_ascii_case(r) => "upToDate".into(),
        (Some(_), Some(_)) => "updateAvailable".into(),
        _ => "unknown".into(),
    }
}

/// Builds a non-executing PowerShell review script encoded for `-EncodedCommand`.
/// Decodes the command from UTF-8 Base64 at runtime so no character can affect PowerShell lexing.
pub fn build_review_console_script(command: &str) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(command.as_bytes());
    format!(
        "$cmd = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}')); Write-Host 'SSHBay Helper Setup (Local Windows Console - Review Only)' -ForegroundColor Cyan; Write-Host 'No command was executed automatically. Copy or run the command below:' -ForegroundColor Yellow; Write-Host ''; Write-Host $cmd; Write-Host ''"
    )
}

#[cfg(windows)]
fn resolve_windows_powershell_exe(shell: HelperShellKind) -> std::path::PathBuf {
    use std::path::PathBuf;
    match shell {
        HelperShellKind::Powershell => {
            let root = std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
            root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
        }
        HelperShellKind::Pwsh => {
            if let Some(pf) = std::env::var_os("ProgramFiles") {
                let candidate = PathBuf::from(pf).join(r"PowerShell\7\pwsh.exe");
                if crate::acl::check_regular_file(&candidate).is_ok() {
                    return candidate;
                }
            }
            PathBuf::from("pwsh.exe")
        }
    }
}

#[cfg(windows)]
fn encode_utf16le_base64(script: &str) -> String {
    use base64::Engine;
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Desktop-only: opens a visible local Windows PowerShell console echoing the validated helper command
/// for operator review. Never executes the command silently and never requests local UAC elevation.
pub fn open_helper_powershell_console(
    store: &Store,
    server_id: &str,
    requested_services: &[String],
    shell: HelperShellKind,
    mode: HelperCommandMode,
    allow_sshd_pq_kex: Option<bool>,
) -> AppResult<String> {
    let services = validate_services(requested_services)?;
    let profile = store.get_server(server_id)?;
    if !profile.access.view {
        return Err(AppError::forbidden("serverAccessDenied", "Server view access is disabled."));
    }
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Production action helper console")?;
    let root = find_project_root().ok_or_else(|| {
        AppError::unavailable("helperSourcesUnavailable", "Local production helper sources could not be located.")
    })?;
    let opts = HelperCommandOptions {
        shell,
        mode,
        prefer_program_files_openssh: read_prefer_program_files_openssh(store.db_path()),
        identity_file_override: resolve_profile_identity_file(store.db_path(), &profile),
        allow_sshd_pq_kex,
    };
    let command = build_helper_command(&root, &profile, &services, &opts);
    let review_script = build_review_console_script(&command);

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        let encoded = encode_utf16le_base64(&review_script);
        let exe = resolve_windows_powershell_exe(shell);
        let mut proc = std::process::Command::new(&exe);
        proc.args(["-NoProfile", "-NoExit", "-EncodedCommand", &encoded])
            .creation_flags(CREATE_NEW_CONSOLE);
        proc.spawn().map_err(|e| {
            AppError::unavailable(
                "consoleLaunchFailed",
                format!("Could not open {}: {e}. Copy and paste the command manually.", exe.display()),
            )
        })?;
    }
    #[cfg(not(windows))]
    {
        let _ = review_script;
        return Err(AppError::unavailable(
            "platformUnsupported",
            "Opening a local PowerShell console is supported on Windows desktop only.",
        ));
    }
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_discovery::DirectSshConfig;
    use crate::storage::{ServerAccess, ServerProfile};
    use crate::storage_v3::ServerSshOptions;

    fn sample_profile(direct: bool) -> ServerProfile {
        ServerProfile {
            id: "srv-1".into(),
            display_name: "Prod".into(),
            alias: "prod-01".into(),
            direct: if direct {
                Some(DirectSshConfig {
                    host: "203.0.113.10".into(),
                    user: "ops".into(),
                    port: 2222,
                    identity_file: None,
                    proxy_jump: Some("bastion".into()),
                })
            } else {
                None
            },
            generation: 1,
            policy_revision: 1,
            access: ServerAccess { view: true, guided_actions: true, interactive_shell: true },
            target: None,
            notes: None,
            ssh_options: ServerSshOptions::default(),
        }
    }

    #[test]
    fn builds_ps51_pwsh_zero_service_pqkex_clear_and_uninstall_commands() {
        let root = Path::new(r"C:\Tools\SSHBay");
        let prof = sample_profile(true);
        let ps51 = build_helper_command(
            root,
            &prof,
            &[],
            &HelperCommandOptions {
                shell: HelperShellKind::Powershell,
                mode: HelperCommandMode::Apply,
                prefer_program_files_openssh: true,
                identity_file_override: Some(r"C:\Users\ops\.ssh\id_ed25519".into()),
                allow_sshd_pq_kex: Some(false),
            },
        );
        assert!(ps51.starts_with("powershell.exe -NoProfile -ExecutionPolicy Bypass -File "));
        assert!(!ps51.contains("-AllowedServices"));
        assert!(ps51.contains("-IdentityFile 'C:\\Users\\ops\\.ssh\\id_ed25519' -IdentitiesOnly"));
        assert!(ps51.contains("-PreferProgramFilesOpenSsh"));
        assert!(ps51.contains("-DisableSshdPqKex"));
        assert!(!ps51.contains("-AllowSshdPqKex:$false"));
        assert!(ps51.ends_with(" -Apply"));

        let dry = build_helper_command(
            root,
            &sample_profile(false),
            &["nginx.service".into()],
            &HelperCommandOptions {
                shell: HelperShellKind::Pwsh,
                mode: HelperCommandMode::DryRun,
                ..Default::default()
            },
        );
        assert!(dry.starts_with("pwsh -NoProfile -File "));
        assert!(dry.contains("-Alias 'prod-01'"));
        assert!(dry.contains("-AllowedServices 'nginx.service'"));
        assert!(!dry.contains("-Apply"));

        let uninst_dry = build_helper_command(
            root,
            &prof,
            &[],
            &HelperCommandOptions {
                shell: HelperShellKind::Powershell,
                mode: HelperCommandMode::UninstallDryRun,
                ..Default::default()
            },
        );
        assert!(uninst_dry.ends_with(" -Uninstall"));
        assert!(!uninst_dry.contains("-Apply"));

        let uninst = build_helper_command(
            root,
            &prof,
            &[],
            &HelperCommandOptions {
                shell: HelperShellKind::Powershell,
                mode: HelperCommandMode::Uninstall,
                ..Default::default()
            },
        );
        assert!(uninst.contains("-Uninstall -Apply"));
    }

    #[test]
    fn local_bundle_sha256_and_drift_classification_work() {
        let root = find_project_root().expect("project root");
        let h1 = compute_local_bundle_sha256(&root).unwrap();
        let h2 = compute_local_bundle_sha256(&root).unwrap();
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
        assert_eq!(classify_helper_drift(true, Some(&h1), Some(&h2)), "upToDate");
        assert_eq!(classify_helper_drift(true, Some(&h1), Some(&"0".repeat(64))), "updateAvailable");
        assert_eq!(classify_helper_drift(false, Some(&h1), Some(&h1)), "unknown");
        assert_eq!(classify_helper_drift(true, Some(&h1), None), "unknown");
    }

    #[test]
    fn review_console_script_never_invokes_command_directly_and_blocks_unicode_quotes() {
        let evil = "powershell.exe -File 'C:\\a\u{2019}; calc.exe; \u{2019}.ps1' -Apply";
        let script = build_review_console_script(evil);
        assert!(script.contains("FromBase64String('"));
        assert!(script.contains("Write-Host $cmd"));
        assert!(!script.contains("calc.exe"));
        assert!(!script.contains("& $cmd"));
        assert!(!script.contains("Invoke-Expression"));
        let quoted = ps_single_quote("a\u{2018}b\u{2019}c'd");
        assert_eq!(quoted, "'a\u{2018}\u{2018}b\u{2019}\u{2019}c''d'");
    }
}
