//! `FT-2A` Desktop-only interactive Local OpenSSH Console (`scp.exe`) fallback launcher.
//! Enforces `Decision 2A` pinned host keys, zero password custody, and honest external-console status.

use crate::commander_local_guard::{ensure_allowed_local_commander_path, is_local_link_or_reparse};
use crate::commander_remote::validate_remote_segment;
use crate::commander_types::validate_local_transfer_path;
use crate::error::{AppError, AppResult};
use crate::scp_provider::{
    build_scp_common_args, format_scp_remote_target, validate_legacy_scp_remote_path,
    validate_scp_operand_not_flag,
};
use crate::scp_quarantine::prewalk_local_scp_upload_dir;
use crate::sftp_path::{ensure_safe_sftp_mutate, join_sftp_path, normalize_sftp_input_path};
use crate::ssh::{resolve_profile_with_identity, scp_executable};
use crate::ssh_auth::get_server_auth_mode;
use crate::ssh_trust_store::acquire_known_endpoint_lease;
use crate::storage::Store;
use crate::transfer_types::TransferProtocol;
use serde::Serialize;
use std::path::Path;
use std::time::Duration;
use tokio::process::Command;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleScpLaunchResult {
    pub launched: bool,
    pub external_console: bool,
    pub pid: Option<u32>,
    pub protocol_used: String,
    pub notice: String,
}

pub async fn launch_console_scp_transfer(
    data_dir: &Path,
    store: &Store,
    server_id: &str,
    direction: &str,
    local_path: &str,
    remote_path: &str,
    protocol: TransferProtocol,
) -> AppResult<ConsoleScpLaunchResult> {
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_ssh_transfer_server(store.db_path(), server_id, "Local OpenSSH console transfer")?;
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required for file transfers."));
    }
    let is_upload = match direction {
        "upload" => true,
        "download" => false,
        _ => return Err(AppError::bad_request("invalidDirection", "Direction must be 'upload' or 'download'.")),
    };
    if is_upload && !profile.access.interactive_shell {
        return Err(AppError::forbidden("shellDenied", "Interactive shell access is required to upload files."));
    }

    let lpath = validate_local_transfer_path(local_path)?;
    ensure_allowed_local_commander_path(&lpath)?;
    let legacy = protocol == TransferProtocol::LegacyScp;
    let rpath = if legacy {
        validate_legacy_scp_remote_path(remote_path)?
    } else {
        normalize_sftp_input_path(remote_path)?
    };

    let (is_dir, effective_local) = if is_upload {
        let meta = std::fs::symlink_metadata(&lpath)
            .map_err(|e| AppError::not_found("notFound", format!("Local path not found: {e}")))?;
        if is_local_link_or_reparse(&meta) {
            return Err(AppError::forbidden("symlinkBlocked", "Refusing to upload symlinks or NTFS reparse points."));
        }
        let raw_name = lpath
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| AppError::bad_request("invalidPath", "Local source must have a valid UTF-8 name."))?;
        let safe_name = validate_remote_segment(raw_name)?;
        let preview_dest = join_sftp_path(&rpath, &safe_name);
        ensure_safe_sftp_mutate(&preview_dest, None)?;
        if meta.is_dir() {
            prewalk_local_scp_upload_dir(&lpath)?;
        }
        (meta.is_dir(), lpath)
    } else {
        let meta = std::fs::symlink_metadata(&lpath)
            .map_err(|e| AppError::bad_request("notADirectory", format!("Destination directory unavailable: {e}")))?;
        if is_local_link_or_reparse(&meta) || !meta.is_dir() {
            return Err(AppError::bad_request("notADirectory", "Download target must be an existing non-symlink directory."));
        }
        // CVE-2019-6111 guard for Legacy SCP console downloads: isolate inside a dedicated subfolder.
        if legacy {
            let sub = lpath.join(format!("scp-download-{}", &Uuid::new_v4().simple().to_string()[..8]));
            std::fs::create_dir(&sub)?;
            (false, sub)
        } else {
            (false, lpath)
        }
    };

    let binding = resolve_profile_with_identity(&profile, store.db_path()).await?;
    let auth_mode = get_server_auth_mode(store.db_path(), server_id).unwrap_or_default();
    let (lease, _, _) = acquire_known_endpoint_lease(data_dir, &binding)?;
    let mut args = build_scp_common_args(&binding, &lease.path, auth_mode, legacy, is_dir, false, 0, false)?;
    let lstr = effective_local.to_string_lossy().into_owned();
    validate_scp_operand_not_flag(&lstr)?;
    let rspec = format_scp_remote_target(&binding, &rpath)?;
    args.push("--".into());
    if is_upload {
        args.push(lstr);
        args.push(rspec);
    } else {
        args.push(rspec);
        args.push(lstr);
    }

    let scp = scp_executable()?;
    let mut cmd = Command::new(scp);
    cmd.args(&args)
        .env_remove("SSH_ASKPASS")
        .env_remove("SSH_SK_PROVIDER")
        .env_remove("OPENSSH_STDIO_MODE");
    #[cfg(windows)]
    {
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        cmd.creation_flags(CREATE_NEW_CONSOLE);
    }
    let mut child = cmd
        .spawn()
        .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not launch local OpenSSH scp.exe console."))?;
    let pid = child.id();

    tokio::spawn(async move {
        let _keep_lease = lease;
        let _ = tokio::time::timeout(Duration::from_secs(1800), child.wait()).await;
    });

    let notice = if !is_upload && legacy {
        format!(
            "Opened native Windows OpenSSH console (scp.exe -O) targeting isolated folder {} with pinned host-key verification. Progress and completion are shown in the console window, not in the internal Transfer Queue.",
            effective_local.display()
        )
    } else {
        "Opened native Windows OpenSSH console (scp.exe) with pinned host-key verification. Progress and completion are shown in the console window, not in the internal Transfer Queue.".into()
    };

    Ok(ConsoleScpLaunchResult {
        launched: true,
        external_console: true,
        pid,
        protocol_used: if legacy { "legacyScp".into() } else { "modernScp".into() },
        notice,
    })
}
