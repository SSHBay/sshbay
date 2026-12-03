//! Read-only remote file browser & bounded text file preview over pinned OpenSSH.
//! Never writes or executes remote files; caps directory entries (256) and previews (128 KiB).

use crate::collector_scripts::wrap_python;
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, run_ssh};
use crate::storage::Store;
use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteFileEntry {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub mode: String,
    pub modified_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDirListing {
    pub path: String,
    pub parent: Option<String>,
    pub truncated: bool,
    pub entries: Vec<RemoteFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteFilePreview {
    pub path: String,
    pub size: u64,
    pub truncated: bool,
    pub binary: bool,
    pub content: String,
}

pub(crate) fn validate_remote_path(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || !trimmed.starts_with('/')
        || trimmed.chars().any(|c| c.is_control() || c == '\'' || c == '\0')
    {
        return Err(AppError::bad_request("invalidPath", "Enter a safe absolute Unix path starting with '/'."));
    }
    Ok(trimmed.to_string())
}

pub async fn list_remote_dir(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    raw_path: &str,
) -> AppResult<RemoteDirListing> {
    let path = validate_remote_path(raw_path)?;
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Remote file browser")?;
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required to browse files."));
    }
    let (binding, target) = crate::commander_types::verified_fresh_binding(observations, server_id).await?;
    let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key)?;

    let path_json = serde_json::to_string(&path).map_err(|e| AppError::internal(e.to_string()))?;
    let py = r#"import json, os, stat, sys
target = os.path.realpath(json.loads(sys.stdin.read()))
entries = []
truncated = False
with os.scandir(target) as it:
    for entry in it:
        if len(entries) >= 256:
            truncated = True
            break
        try:
            st = entry.stat(follow_symlinks=False)
            is_dir = stat.S_ISDIR(st.st_mode) or (stat.S_ISLNK(st.st_mode) and entry.is_dir(follow_symlinks=True))
            kind = 'dir' if is_dir else ('link' if stat.S_ISLNK(st.st_mode) else 'file')
            entries.append({'name': entry.name, 'path': os.path.join(target, entry.name), 'kind': kind, 'size': int(st.st_size), 'mode': stat.filemode(st.st_mode), 'mtime': int(st.st_mtime)})
        except OSError:
            pass
entries.sort(key=lambda e: (0 if e['kind']=='dir' else 1, e['name'].lower()))
parent = os.path.dirname(target) if target != '/' else None
print(json.dumps({'path': target, 'parent': parent, 'truncated': truncated, 'entries': entries}, separators=(',',':')))
"#;
    let out = run_ssh(&binding, Some(&lease.path), &wrap_python(py), Some(path_json.as_bytes()), Duration::from_secs(12), 256 * 1024).await?;
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    if out.exit_code != 0 {
        return Err(AppError::unavailable("dirReadFailed", "Could not list remote directory (check path and permissions)."));
    }
    let root: Value = serde_json::from_str(out.stdout.trim())
        .map_err(|_| AppError::unavailable("invalidObservation", "Invalid directory listing response."))?;
    let mut entries = Vec::new();
    if let Some(arr) = root.get("entries").and_then(Value::as_array) {
        for item in arr {
            let (Some(name), Some(epath), Some(kind)) = (
                item.get("name").and_then(Value::as_str),
                item.get("path").and_then(Value::as_str),
                item.get("kind").and_then(Value::as_str),
            ) else { continue };
            let mtime = item
                .get("mtime")
                .and_then(Value::as_i64)
                .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
                .map(|d| d.to_rfc3339());
            entries.push(RemoteFileEntry {
                name: name.into(),
                path: epath.into(),
                kind: kind.into(),
                size: item.get("size").and_then(Value::as_u64).unwrap_or(0),
                mode: item.get("mode").and_then(Value::as_str).unwrap_or("").into(),
                modified_at: mtime,
            });
        }
    }
    Ok(RemoteDirListing {
        path: root.get("path").and_then(Value::as_str).unwrap_or(&path).into(),
        parent: root.get("parent").and_then(Value::as_str).map(String::from),
        truncated: root.get("truncated").and_then(Value::as_bool).unwrap_or(false),
        entries,
    })
}

pub async fn preview_remote_file(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    raw_path: &str,
) -> AppResult<RemoteFilePreview> {
    let path = validate_remote_path(raw_path)?;
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Remote file browser")?;
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required to read files."));
    }
    let (binding, target) = crate::commander_types::verified_fresh_binding(observations, server_id).await?;
    let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key)?;

    let path_json = serde_json::to_string(&path).map_err(|e| AppError::internal(e.to_string()))?;
    let py = r#"import json, os, stat, sys
target = os.path.realpath(json.loads(sys.stdin.read()))
st = os.stat(target)
if not stat.S_ISREG(st.st_mode):
    raise ValueError('not a regular file')
cap = 131072
with open(target, 'rb') as f:
    raw = f.read(cap + 1)
truncated = len(raw) > cap
data = raw[:cap]
binary = b'\x00' in data
text = '' if binary else data.decode('utf-8', errors='replace')
print(json.dumps({'path': target, 'size': int(st.st_size), 'truncated': truncated, 'binary': binary, 'content': text}, separators=(',',':')))
"#;
    let out = run_ssh(&binding, Some(&lease.path), &wrap_python(py), Some(path_json.as_bytes()), Duration::from_secs(12), 256 * 1024).await?;
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    if out.exit_code != 0 {
        return Err(AppError::unavailable("fileReadFailed", "Could not read remote file (check path and permissions)."));
    }
    let root: Value = serde_json::from_str(out.stdout.trim())
        .map_err(|_| AppError::unavailable("invalidObservation", "Invalid file preview response."))?;
    Ok(RemoteFilePreview {
        path: root.get("path").and_then(Value::as_str).unwrap_or(&path).into(),
        size: root.get("size").and_then(Value::as_u64).unwrap_or(0),
        truncated: root.get("truncated").and_then(Value::as_bool).unwrap_or(false),
        binary: root.get("binary").and_then(Value::as_bool).unwrap_or(false),
        content: root.get("content").and_then(Value::as_str).unwrap_or("").into(),
    })
}
