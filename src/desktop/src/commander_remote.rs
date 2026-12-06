//! Safe remote file operations for SSHBay Commander over native OpenSSH.
//! All arguments travel as JSON on stdin to a static Python runner (zero shell interpolation).
//! Enforces View vs Interactive-shell permissions, pinned host keys, drift checks, traversal checks,
//! and root/$HOME delete guards on both source and destination paths.

use crate::collector_scripts::wrap_python_timeout;
use crate::commander_local::{format_hex_dump, CommanderEntry, CommanderFilePreview, CommanderFileStat};
use crate::commander_remote_script::REMOTE_COMMANDER_PY;
use crate::commander_types::verified_fresh_binding;
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, run_ssh};
use crate::storage::Store;
use base64::Engine;
use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

const PROTECTED_REMOTE_ROOTS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root",
    "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommanderRemoteDirListing {
    pub path: String,
    pub parent: Option<String>,
    pub home_dir: Option<String>,
    pub truncated: bool,
    pub entries: Vec<CommanderEntry>,
}

pub fn validate_remote_commander_path(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || !trimmed.starts_with('/')
        || trimmed.chars().any(|c| c.is_control() || c == '\0')
    {
        return Err(AppError::bad_request("invalidPath", "Enter a safe absolute Unix path starting with '/'."));
    }
    for seg in trimmed.split('/') {
        if seg == ".." {
            return Err(AppError::bad_request("invalidPath", "Path traversal ('..') is not allowed."));
        }
    }
    let normalized = if trimmed == "/" {
        "/".to_string()
    } else {
        let mut s = trimmed.trim_end_matches('/').to_string();
        while s.contains("//") {
            s = s.replace("//", "/");
        }
        if s.is_empty() { "/".into() } else { s }
    };
    Ok(normalized)
}

pub fn validate_remote_segment(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control() || c == '\0')
    {
        return Err(AppError::bad_request("invalidName", "Enter a valid single file or directory name."));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn is_protected_remote_path(path: &str) -> bool {
    PROTECTED_REMOTE_ROOTS.contains(&path)
}

pub fn ensure_safe_remote_delete_path(path: &str, home_dir: Option<&str>) -> AppResult<()> {
    let clean = validate_remote_commander_path(path)?;
    if is_protected_remote_path(&clean) {
        return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete a protected root or system directory."));
    }
    if let Some(home) = home_dir {
        if let Ok(clean_home) = validate_remote_commander_path(home) {
            if clean == clean_home {
                return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete the remote $HOME directory."));
            }
        }
    }
    Ok(())
}

fn is_same_or_subpath_unix(candidate: &str, root: &str) -> bool {
    if candidate == root {
        return true;
    }
    let prefix = if root == "/" { "/".to_string() } else { format!("{root}/") };
    candidate.starts_with(&prefix)
}

pub fn validate_remote_copy_move_paths(
    src: &str,
    dest_dir: &str,
    home_dir: Option<&str>,
) -> AppResult<(String, String, String)> {
    let s = validate_remote_commander_path(src)?;
    let d = validate_remote_commander_path(dest_dir)?;
    let base = s.rsplit('/').next().unwrap_or("");
    let safe_base = validate_remote_segment(base)?;
    let dst = if d == "/" { format!("/{safe_base}") } else { format!("{d}/{safe_base}") };
    if is_same_or_subpath_unix(&dst, &s) || is_same_or_subpath_unix(&d, &s) {
        return Err(AppError::bad_request(
            "invalidPath",
            "Cannot copy or move an item onto itself or into its own subdirectory.",
        ));
    }
    ensure_safe_remote_delete_path(&dst, home_dir)?;
    Ok((s, d, dst))
}

pub fn parse_chmod_octal(raw: &str) -> AppResult<u32> {
    let trimmed = raw.trim().trim_start_matches("0o").trim_start_matches("0O");
    if trimmed.len() < 3 || trimmed.len() > 4 || !trimmed.chars().all(|c| ('0'..='7').contains(&c)) {
        return Err(AppError::bad_request("invalidMode", "Enter a 3- or 4-digit octal mode (e.g. 0644 or 755)."));
    }
    let val = u32::from_str_radix(trimmed, 8)
        .map_err(|_| AppError::bad_request("invalidMode", "Invalid octal permission mode."))?;
    if val > 0o7777 {
        return Err(AppError::bad_request("invalidMode", "Permission mode out of range."));
    }
    Ok(val)
}

#[allow(clippy::too_many_arguments)]
async fn exec_remote_op(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    require_shell: bool,
    payload: Value,
    timeout_secs: u64,
    max_bytes: usize,
) -> AppResult<Value> {
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Remote Commander file operations")?;
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required to browse remote files."));
    }
    if require_shell && !profile.access.interactive_shell {
        return Err(AppError::forbidden(
            "shellDenied",
            "Interactive shell access is required for remote file modifications.",
        ));
    }
    let (fresh, target) = verified_fresh_binding(observations, server_id).await?;
    let lease = acquire_pinned_known_hosts(data_dir, &fresh, &target.host_key)?;
    let stdin = serde_json::to_vec(&payload).map_err(|e| AppError::internal(e.to_string()))?;
    let out = run_ssh(
        &fresh,
        Some(&lease.path),
        &wrap_python_timeout(REMOTE_COMMANDER_PY, timeout_secs),
        Some(&stdin),
        Duration::from_secs(timeout_secs.saturating_add(5)),
        max_bytes,
    )
    .await?;
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    let root: Value = serde_json::from_str(out.stdout.trim())
        .map_err(|_| AppError::unavailable("remoteFileOpFailed", "Remote file operation failed or returned invalid output."))?;
    if root.get("ok").and_then(Value::as_bool) != Some(true) {
        let code = root.get("code").and_then(Value::as_str).unwrap_or("remoteFileOpFailed");
        let msg = root.get("message").and_then(Value::as_str).unwrap_or("Remote file operation failed.");
        return Err(match code {
            "protectedPath" | "permissionDenied" => AppError::forbidden(code, msg),
            "fileExists" => AppError::conflict(code, msg),
            "notFound" => AppError::not_found(code, msg),
            "invalidPath" | "invalidName" | "invalidMode" | "notAFile" => AppError::bad_request(code, msg),
            _ => AppError::unavailable(code, msg),
        });
    }
    Ok(root)
}

fn use_sftp_for_server(store: &Store, server_id: &str) -> bool {
    crate::ssh_auth::get_server_transfer_protocol(store.db_path(), server_id).unwrap_or_default()
        != crate::ssh_auth::TransferProtocolPref::LegacyScp
}

pub async fn list_remote(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, raw_path: &str,
) -> AppResult<CommanderRemoteDirListing> {
    if use_sftp_for_server(store, server_id) {
        return crate::sftp_commander::sftp_list_remote(data_dir, store, observations, server_id, raw_path).await;
    }
    let trimmed = raw_path.trim();
    let path = if trimmed == "~" || trimmed.starts_with("~/") {
        if trimmed.len() > 1024
            || trimmed.contains('\\')
            || trimmed.chars().any(|c| c.is_control() || c == '\0')
            || trimmed.split('/').any(|seg| seg == "." || seg == "..")
        {
            return Err(AppError::bad_request("invalidPath", "Enter a safe remote path without traversal."));
        }
        trimmed.to_string()
    } else {
        validate_remote_commander_path(raw_path)?
    };
    let root = exec_remote_op(data_dir, store, observations, server_id, false, json!({ "op": "list", "path": path }), 15, 512 * 1024).await?;
    let mut entries = Vec::new();
    if let Some(arr) = root.get("entries").and_then(Value::as_array) {
        for item in arr {
            let (Some(name), Some(epath), Some(kind)) = (
                item.get("name").and_then(Value::as_str),
                item.get("path").and_then(Value::as_str),
                item.get("kind").and_then(Value::as_str),
            ) else { continue };
            let modified_at = item.get("mtime").and_then(Value::as_i64)
                .and_then(|ts| Utc.timestamp_opt(ts, 0).single()).map(|d| d.to_rfc3339());
            entries.push(CommanderEntry {
                name: name.into(),
                path: epath.into(),
                kind: kind.into(),
                size: item.get("size").and_then(Value::as_u64).unwrap_or(0),
                mode: item.get("mode").and_then(Value::as_str).unwrap_or("").into(),
                mode_octal: item.get("modeOctal").and_then(Value::as_str).map(String::from),
                owner: item.get("owner").and_then(Value::as_str).map(String::from),
                group: item.get("group").and_then(Value::as_str).map(String::from),
                modified_at,
                symlink_target: item.get("symlinkTarget").and_then(Value::as_str).map(String::from),
            });
        }
    }
    Ok(CommanderRemoteDirListing {
        path: root.get("path").and_then(Value::as_str).unwrap_or(&path).into(),
        parent: root.get("parent").and_then(Value::as_str).map(String::from),
        home_dir: root.get("homeDir").and_then(Value::as_str).map(String::from),
        truncated: root.get("truncated").and_then(Value::as_bool).unwrap_or(false),
        entries,
    })
}

pub async fn preview_remote(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, raw_path: &str,
) -> AppResult<CommanderFilePreview> {
    if use_sftp_for_server(store, server_id) {
        return crate::sftp_commander::sftp_preview_remote(data_dir, store, observations, server_id, raw_path).await;
    }
    let path = validate_remote_commander_path(raw_path)?;
    let root = exec_remote_op(data_dir, store, observations, server_id, false, json!({ "op": "preview", "path": path }), 15, 384 * 1024).await?;
    let b64 = root.get("b64").and_then(Value::as_str).unwrap_or("");
    let raw = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()).unwrap_or_default();
    let binary = raw.contains(&0);
    let content = if binary { String::new() } else { String::from_utf8_lossy(&raw).into_owned() };
    Ok(CommanderFilePreview {
        path: root.get("path").and_then(Value::as_str).unwrap_or(&path).into(),
        size: root.get("size").and_then(Value::as_u64).unwrap_or(raw.len() as u64),
        truncated: root.get("truncated").and_then(Value::as_bool).unwrap_or(false),
        binary,
        content,
        hex_preview: format_hex_dump(&raw),
    })
}

pub async fn stat_remote(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, raw_path: &str, include_sha256: bool,
) -> AppResult<CommanderFileStat> {
    if use_sftp_for_server(store, server_id) {
        return crate::sftp_commander::sftp_stat_remote(data_dir, store, observations, server_id, raw_path, include_sha256).await;
    }
    let path = validate_remote_commander_path(raw_path)?;
    let root = exec_remote_op(data_dir, store, observations, server_id, false, json!({ "op": "stat", "path": path, "sha256": include_sha256 }), 25, 128 * 1024).await?;
    let modified_at = root.get("mtime").and_then(Value::as_i64)
        .and_then(|ts| Utc.timestamp_opt(ts, 0).single()).map(|d| d.to_rfc3339());
    Ok(CommanderFileStat {
        path: root.get("path").and_then(Value::as_str).unwrap_or(&path).into(),
        name: root.get("name").and_then(Value::as_str).unwrap_or("").into(),
        kind: root.get("kind").and_then(Value::as_str).unwrap_or("file").into(),
        size: root.get("size").and_then(Value::as_u64).unwrap_or(0),
        mode: root.get("mode").and_then(Value::as_str).unwrap_or("").into(),
        mode_octal: root.get("modeOctal").and_then(Value::as_str).map(String::from),
        owner: root.get("owner").and_then(Value::as_str).map(String::from),
        group: root.get("group").and_then(Value::as_str).map(String::from),
        modified_at,
        symlink_target: root.get("symlinkTarget").and_then(Value::as_str).map(String::from),
        sha256: root.get("sha256").and_then(Value::as_str).map(String::from),
    })
}

pub async fn remote_mkdir(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, parent: &str, name: &str,
) -> AppResult<String> {
    if use_sftp_for_server(store, server_id) {
        return crate::sftp_commander::sftp_mkdir(data_dir, store, observations, server_id, parent, name).await;
    }
    let p = validate_remote_commander_path(parent)?;
    let n = validate_remote_segment(name)?;
    let root = exec_remote_op(data_dir, store, observations, server_id, true, json!({ "op": "mkdir", "parent": p, "name": n }), 12, 64 * 1024).await?;
    Ok(root.get("path").and_then(Value::as_str).unwrap_or("").into())
}

pub async fn remote_rename(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, path: &str, new_name: &str,
) -> AppResult<String> {
    if use_sftp_for_server(store, server_id) {
        return crate::sftp_commander::sftp_rename(data_dir, store, observations, server_id, path, new_name).await;
    }
    let p = validate_remote_commander_path(path)?;
    ensure_safe_remote_delete_path(&p, None)?;
    let n = validate_remote_segment(new_name)?;
    let root = exec_remote_op(data_dir, store, observations, server_id, true, json!({ "op": "rename", "path": p, "newName": n }), 12, 64 * 1024).await?;
    Ok(root.get("path").and_then(Value::as_str).unwrap_or("").into())
}

pub async fn remote_copy(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, src: &str, dest_dir: &str, overwrite: bool,
) -> AppResult<String> {
    if use_sftp_for_server(store, server_id) {
        return crate::sftp_commander::sftp_copy(data_dir, store, observations, server_id, src, dest_dir, overwrite).await;
    }
    let (s, d, _) = validate_remote_copy_move_paths(src, dest_dir, None)?;
    let root = exec_remote_op(data_dir, store, observations, server_id, true, json!({ "op": "copy", "src": s, "destDir": d, "overwrite": overwrite }), 45, 64 * 1024).await?;
    Ok(root.get("path").and_then(Value::as_str).unwrap_or("").into())
}

pub async fn remote_move(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, src: &str, dest_dir: &str, overwrite: bool,
) -> AppResult<String> {
    if use_sftp_for_server(store, server_id) {
        return crate::sftp_commander::sftp_move(data_dir, store, observations, server_id, src, dest_dir, overwrite).await;
    }
    let (s, d, _) = validate_remote_copy_move_paths(src, dest_dir, None)?;
    ensure_safe_remote_delete_path(&s, None)?;
    let root = exec_remote_op(data_dir, store, observations, server_id, true, json!({ "op": "move", "src": s, "destDir": d, "overwrite": overwrite }), 45, 64 * 1024).await?;
    Ok(root.get("path").and_then(Value::as_str).unwrap_or("").into())
}

pub async fn remote_delete(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, path: &str,
) -> AppResult<()> {
    if use_sftp_for_server(store, server_id) {
        return crate::sftp_commander::sftp_delete(data_dir, store, observations, server_id, path).await;
    }
    let p = validate_remote_commander_path(path)?;
    ensure_safe_remote_delete_path(&p, None)?;
    let _ = exec_remote_op(data_dir, store, observations, server_id, true, json!({ "op": "delete", "path": p }), 20, 64 * 1024).await?;
    Ok(())
}

pub async fn remote_chmod(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, path: &str, mode_octal: &str,
) -> AppResult<Value> {
    if use_sftp_for_server(store, server_id) {
        return crate::sftp_commander::sftp_chmod(data_dir, store, observations, server_id, path, mode_octal).await;
    }
    let p = validate_remote_commander_path(path)?;
    ensure_safe_remote_delete_path(&p, None)?;
    let mode = parse_chmod_octal(mode_octal)?;
    exec_remote_op(data_dir, store, observations, server_id, true, json!({ "op": "chmod", "path": p, "mode": mode }), 12, 64 * 1024).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_path_and_delete_guards_block_traversal_and_roots() {
        assert!(validate_remote_commander_path("/etc/nginx").is_ok());
        assert!(validate_remote_commander_path("relative/path").is_err());
        assert!(validate_remote_commander_path("/etc/../shadow").is_err());
        assert!(validate_remote_commander_path("/etc/a\nb").is_err());
        assert!(ensure_safe_remote_delete_path("/", Some("/home/ops")).is_err());
        assert!(ensure_safe_remote_delete_path("/home/ops", Some("/home/ops")).is_err());
        assert!(ensure_safe_remote_delete_path("/etc", Some("/home/ops")).is_err());
        assert!(ensure_safe_remote_delete_path("/home/ops/tmp.log", Some("/home/ops")).is_ok());
        assert_eq!(parse_chmod_octal("0644").unwrap(), 0o644);
        assert_eq!(parse_chmod_octal("755").unwrap(), 0o755);
        assert!(parse_chmod_octal("0999").is_err());
        assert!(parse_chmod_octal("; rm -rf /").is_err());
    }

    #[test]
    fn copy_move_guards_block_self_subdir_and_protected_destinations() {
        assert_eq!(
            validate_remote_copy_move_paths("/srv/app", "/srv", Some("/home/ops")).unwrap_err().code,
            "invalidPath"
        );
        assert_eq!(
            validate_remote_copy_move_paths("/srv/app", "/srv/app/sub", Some("/home/ops")).unwrap_err().code,
            "invalidPath"
        );
        assert_eq!(
            validate_remote_copy_move_paths("/tmp/ops", "/home", Some("/home/ops")).unwrap_err().code,
            "protectedPath"
        );
        assert_eq!(
            validate_remote_copy_move_paths("/tmp/etc", "/", Some("/home/ops")).unwrap_err().code,
            "protectedPath"
        );
        assert!(validate_remote_copy_move_paths("/srv/app/file.txt", "/tmp", Some("/home/ops")).is_ok());
        assert!(REMOTE_COMMANDER_PY.contains("is_same_or_subpath"));
        assert!(REMOTE_COMMANDER_PY.contains("Cannot overwrite an existing directory."));
        let wrapped = wrap_python_timeout("print(1)", 45);
        assert!(wrapped.contains("45s /usr/bin/python3 -I -c"));
        let wrapped_stream = wrap_python_timeout("print(1)", 3600);
        assert!(wrapped_stream.contains("3600s /usr/bin/python3 -I -c"));
    }
}
