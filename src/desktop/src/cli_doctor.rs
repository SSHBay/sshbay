//! Zero-inventory offline diagnostics (`sshbay-cli doctor`, `automation status`, and shell completions).
//! Never opens `control.sqlite3` or inspects server/asset inventory.

use crate::acl::{check_regular_file, current_user_sid_string, is_reparse_point_meta};
use crate::automation_credman::read_credential;
use crate::automation_crypto::{derive_pipe_name, pipe_tag_for_data_dir};
use crate::automation_pipe_win::ServerExePolicy;
use crate::automation_types::{AutomationConfig, ClientKind};
use crate::error::{AppError, AppResult};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn is_safe_data_dir_readonly(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir)
        .map(|m| m.is_dir() && !is_reparse_point_meta(&m))
        .unwrap_or(false)
}

/// Resolves the SSHBay data directory path without creating or opening SQLite inventory.
pub fn resolve_data_dir_readonly() -> AppResult<PathBuf> {
    #[cfg(any(test, debug_assertions, feature = "test-hooks"))]
    if let Some(override_dir) = std::env::var_os("SSHBAY_DEV_DATA_DIR").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(override_dir);
        if !p.is_absolute() {
            return Err(AppError::forbidden(
                "unsafeDataDir",
                "Isolated data directory override must be an absolute path.",
            ));
        }
        return Ok(p);
    }
    let base = dirs::data_local_dir().ok_or_else(|| {
        AppError::forbidden(
            "dataDirUnavailable",
            "Could not resolve local application data directory.",
        )
    })?;
    Ok(base.join("SSHBay"))
}

/// Computes `(data_dir, pipe_tag, pipe_name)` for the current Windows user without reading inventory.
pub fn resolve_user_pipe_identity() -> AppResult<(PathBuf, String, String)> {
    let data_dir = resolve_data_dir_readonly()?;
    let sid = current_user_sid_string()?;
    let tag = pipe_tag_for_data_dir(&sid, &data_dir);
    let pipe_name = derive_pipe_name(&sid, &data_dir);
    Ok((data_dir, tag, pipe_name))
}

fn read_config_flag_only(data_dir: &Path) -> Option<AutomationConfig> {
    if !is_safe_data_dir_readonly(data_dir) {
        return None;
    }
    let cfg_path = data_dir.join("automation-config.json");
    if check_regular_file(&cfg_path).is_err() || !cfg_path.is_file() {
        return None;
    }
    std::fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|s| serde_json::from_str::<AutomationConfig>(&s).ok())
}

/// Runs zero-inventory local diagnostics for `sshbay-cli doctor` / offline `automation status`.
pub async fn run_offline_doctor(client_slug: &str, policy: ServerExePolicy) -> AppResult<Value> {
    let (data_dir, pipe_tag, pipe_name) = resolve_user_pipe_identity()?;
    let data_dir_exists = data_dir.is_dir();
    let cfg = read_config_flag_only(&data_dir);
    let automation_enabled_in_config = cfg.as_ref().is_some_and(|c| c.enabled);
    let openssh = crate::ssh_win32_verify::open_ssh_source_status();
    let cred_present = read_credential(ClientKind::Cli, &pipe_tag, client_slug)
        .ok()
        .flatten()
        .is_some();

    #[cfg(windows)]
    let (pipe_reachable, server_verified, server_detail) =
        match crate::automation_pipe_client::probe_pipe_server_identity(&pipe_name, policy).await {
            Ok(v) => (
                true,
                true,
                format!(
                    "Verified SSHBay Desktop server (PID {}, exe {})",
                    v.server_pid,
                    v.server_exe.display()
                ),
            ),
            Err(e) if e.code == "desktopNotRunning" => (false, false, e.message),
            Err(e) => (true, false, format!("{}: {}", e.code, e.message)),
        };

    #[cfg(not(windows))]
    let (pipe_reachable, server_verified, server_detail) = (
        false,
        false,
        "Windows Named Pipe IPC is only supported on Windows.".to_string(),
    );

    Ok(json!({
        "offlineSafe": true,
        "cliVersion": env!("CARGO_PKG_VERSION"),
        "dataDir": data_dir.to_string_lossy(),
        "dataDirExists": data_dir_exists,
        "pipeName": pipe_name,
        "automationEnabledInConfig": automation_enabled_in_config,
        "pipeReachable": pipe_reachable,
        "pipeServerVerified": server_verified,
        "pipeDetail": server_detail,
        "clientSlug": client_slug,
        "credentialStoredInCredMan": cred_present,
        "openssh": {
            "activeSource": openssh.active_source,
            "activeSshPath": openssh.active_ssh_path,
            "programFilesVerified": openssh.program_files_verified,
            "detail": openssh.verification_detail,
        }
    }))
}

/// Generates static shell completion scripts offline.
pub fn completion_script(shell: &str) -> &'static str {
    match shell {
        "pwsh" => r#"Register-ArgumentCompleter -Native -CommandName sshbay-cli -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $cmds = @('status','doctor','automation','auth','assets','checks','tunnels','operations','fleet','reports','completion','version','help')
    $cmds | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
"#,
        "bash" => r#"_sshbay_cli() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "status doctor automation auth assets checks tunnels operations fleet reports completion version help" -- "$cur") )
    fi
}
complete -F _sshbay_cli sshbay-cli
"#,
        _ => r#"#compdef sshbay-cli
_arguments '1:command:(status doctor automation auth assets checks tunnels operations fleet reports completion version help)'
"#,
    }
}
