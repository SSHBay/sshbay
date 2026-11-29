//! Safe remote file operations for SSHBay Commander over native OpenSSH.
//! All arguments travel as JSON on stdin to a static Python runner (zero shell interpolation).
//! Enforces View vs Interactive-shell permissions, pinned host keys, traversal checks, and root/$HOME delete guards.

use crate::collector_scripts::wrap_python;
use crate::commander_local::{format_hex_dump, CommanderEntry, CommanderFilePreview, CommanderFileStat};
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

pub fn ensure_safe_remote_delete_path(path: &str, home_dir: Option<&str>) -> AppResult<()> {
    let clean = validate_remote_commander_path(path)?;
    if PROTECTED_REMOTE_ROOTS.contains(&clean.as_str()) {
        return Err(AppError::forbidden("protectedPath", "Refusing to delete a protected root or system directory."));
    }
    if let Some(home) = home_dir {
        if let Ok(clean_home) = validate_remote_commander_path(home) {
            if clean == clean_home {
                return Err(AppError::forbidden("protectedPath", "Refusing to delete the remote $HOME directory."));
            }
        }
    }
    Ok(())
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

const REMOTE_COMMANDER_PY: &str = r#"import base64, grp, hashlib, json, os, pwd, shutil, stat, sys
req = json.loads(sys.stdin.read())
op = req['op']
home = os.path.realpath(os.path.expanduser('~'))
protected = {'/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib64', '/opt', '/proc', '/root', '/run', '/sbin', '/srv', '/sys', '/tmp', '/usr', '/var', home}

def fail(code, msg):
    print(json.dumps({'ok': False, 'code': code, 'message': msg}, separators=(',', ':')))
    sys.exit(0)

def owner_name(uid):
    try: return pwd.getpwuid(uid).pw_name
    except Exception: return str(uid)

def group_name(gid):
    try: return grp.getgrgid(gid).gr_name
    except Exception: return str(gid)

def check_clean(p):
    if not isinstance(p, str) or not p.startswith('/') or '\x00' in p or '..' in p.split('/'):
        fail('invalidPath', 'Invalid remote path.')
    return os.path.normpath(p)

try:
    if op == 'list':
        target = os.path.realpath(check_clean(req['path']))
        entries, truncated = [], False
        with os.scandir(target) as it:
            for e in it:
                if len(entries) >= 512:
                    truncated = True
                    break
                try:
                    st = e.stat(follow_symlinks=False)
                    is_link = stat.S_ISLNK(st.st_mode)
                    is_dir = stat.S_ISDIR(st.st_mode) or (is_link and e.is_dir(follow_symlinks=True))
                    kind = 'dir' if is_dir else ('link' if is_link else 'file')
                    link_to = os.readlink(e.path) if is_link else None
                    entries.append({
                        'name': e.name, 'path': os.path.join(target, e.name), 'kind': kind,
                        'size': 0 if is_dir else int(st.st_size), 'mode': stat.filemode(st.st_mode),
                        'modeOctal': f'{stat.S_IMODE(st.st_mode):04o}',
                        'owner': owner_name(st.st_uid), 'group': group_name(st.st_gid),
                        'mtime': int(st.st_mtime), 'symlinkTarget': link_to
                    })
                except OSError:
                    pass
        entries.sort(key=lambda x: (0 if x['kind'] == 'dir' else 1, x['name'].lower()))
        parent = os.path.dirname(target) if target != '/' else None
        print(json.dumps({'ok': True, 'path': target, 'parent': parent, 'homeDir': home, 'truncated': truncated, 'entries': entries}, separators=(',', ':')))
    elif op == 'preview':
        target = os.path.realpath(check_clean(req['path']))
        st = os.stat(target)
        if not stat.S_ISREG(st.st_mode): fail('notAFile', 'Target is not a regular file.')
        cap = 131072
        with open(target, 'rb') as f: raw = f.read(cap + 1)
        data = raw[:cap]
        print(json.dumps({'ok': True, 'path': target, 'size': int(st.st_size), 'truncated': len(raw) > cap, 'b64': base64.b64encode(data).decode('ascii')}, separators=(',', ':')))
    elif op == 'stat':
        raw_p = check_clean(req['path'])
        st = os.lstat(raw_p)
        is_link = stat.S_ISLNK(st.st_mode)
        is_dir = stat.S_ISDIR(st.st_mode) or (is_link and os.path.isdir(raw_p))
        kind = 'dir' if is_dir else ('link' if is_link else 'file')
        link_to = os.readlink(raw_p) if is_link else None
        digest = None
        if req.get('sha256') and not is_dir:
            real_f = os.path.realpath(raw_p)
            fst = os.stat(real_f)
            if stat.S_ISREG(fst.st_mode) and fst.st_size <= 268435456:
                h = hashlib.sha256()
                with open(real_f, 'rb') as f:
                    while True:
                        b = f.read(65536)
                        if not b: break
                        h.update(b)
                digest = h.hexdigest()
        print(json.dumps({'ok': True, 'path': raw_p, 'name': os.path.basename(raw_p) or '/', 'kind': kind, 'size': int(st.st_size), 'mode': stat.filemode(st.st_mode), 'modeOctal': f'{stat.S_IMODE(st.st_mode):04o}', 'owner': owner_name(st.st_uid), 'group': group_name(st.st_gid), 'mtime': int(st.st_mtime), 'symlinkTarget': link_to, 'sha256': digest}, separators=(',', ':')))
    elif op == 'mkdir':
        parent = os.path.realpath(check_clean(req['parent']))
        name = req['name']
        if '/' in name or name in ('', '.', '..'): fail('invalidName', 'Invalid folder name.')
        dst = os.path.join(parent, name)
        os.mkdir(dst)
        print(json.dumps({'ok': True, 'path': dst}, separators=(',', ':')))
    elif op == 'rename':
        src = check_clean(req['path'])
        if os.path.realpath(src) in protected: fail('protectedPath', 'Cannot rename a protected directory.')
        name = req['newName']
        if '/' in name or name in ('', '.', '..'): fail('invalidName', 'Invalid target name.')
        dst = os.path.join(os.path.dirname(src), name)
        if os.path.lexists(dst): fail('fileExists', 'Target already exists.')
        os.rename(src, dst)
        print(json.dumps({'ok': True, 'path': dst}, separators=(',', ':')))
    elif op == 'copy':
        src = check_clean(req['src'])
        dst_dir = os.path.realpath(check_clean(req['destDir']))
        dst = os.path.join(dst_dir, os.path.basename(src))
        if os.path.lexists(dst) and not req.get('overwrite'): fail('fileExists', 'Destination already exists.')
        if os.path.isdir(src) and not os.path.islink(src):
            shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=bool(req.get('overwrite')))
        else:
            shutil.copy2(src, dst, follow_symlinks=False)
        print(json.dumps({'ok': True, 'path': dst}, separators=(',', ':')))
    elif op == 'move':
        src = check_clean(req['src'])
        if os.path.realpath(src) in protected: fail('protectedPath', 'Cannot move a protected directory.')
        dst_dir = os.path.realpath(check_clean(req['destDir']))
        dst = os.path.join(dst_dir, os.path.basename(src))
        if os.path.lexists(dst) and not req.get('overwrite'): fail('fileExists', 'Destination already exists.')
        if os.path.lexists(dst) and req.get('overwrite'):
            if os.path.isdir(dst) and not os.path.islink(dst): shutil.rmtree(dst)
            else: os.unlink(dst)
        shutil.move(src, dst)
        print(json.dumps({'ok': True, 'path': dst}, separators=(',', ':')))
    elif op == 'delete':
        target = check_clean(req['path'])
        real = os.path.realpath(target)
        if target in protected or real in protected:
            fail('protectedPath', 'Refusing to delete / or $HOME or a core system directory.')
        st = os.lstat(target)
        if stat.S_ISDIR(st.st_mode): shutil.rmtree(target)
        else: os.unlink(target)
        print(json.dumps({'ok': True, 'deleted': target}, separators=(',', ':')))
    elif op == 'chmod':
        target = check_clean(req['path'])
        if os.path.realpath(target) in protected: fail('protectedPath', 'Cannot chmod protected root directory.')
        mode = int(req['mode'])
        if mode < 0 or mode > 0o7777: fail('invalidMode', 'Mode out of bounds.')
        os.chmod(target, mode)
        st = os.lstat(target)
        print(json.dumps({'ok': True, 'path': target, 'mode': stat.filemode(st.st_mode), 'modeOctal': f'{stat.S_IMODE(st.st_mode):04o}'}, separators=(',', ':')))
    else:
        fail('invalidOp', 'Unsupported commander op.')
except PermissionError as e:
    fail('permissionDenied', str(e))
except FileNotFoundError as e:
    fail('notFound', str(e))
except FileExistsError as e:
    fail('fileExists', str(e))
except Exception as e:
    fail('remoteFileOpFailed', str(e))
"#;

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
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required to browse remote files."));
    }
    if require_shell && !profile.access.interactive_shell {
        return Err(AppError::forbidden(
            "shellDenied",
            "Interactive shell access is required for remote file modifications.",
        ));
    }
    let (binding, target, _) = observations.verified_binding(server_id)?;
    let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key)?;
    let stdin = serde_json::to_vec(&payload).map_err(|e| AppError::internal(e.to_string()))?;
    let out = run_ssh(
        &binding,
        Some(&lease.path),
        &wrap_python(REMOTE_COMMANDER_PY),
        Some(&stdin),
        Duration::from_secs(timeout_secs),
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

pub async fn list_remote(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, raw_path: &str,
) -> AppResult<CommanderRemoteDirListing> {
    let path = validate_remote_commander_path(raw_path)?;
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
    let p = validate_remote_commander_path(parent)?;
    let n = validate_remote_segment(name)?;
    let root = exec_remote_op(data_dir, store, observations, server_id, true, json!({ "op": "mkdir", "parent": p, "name": n }), 12, 64 * 1024).await?;
    Ok(root.get("path").and_then(Value::as_str).unwrap_or("").into())
}

pub async fn remote_rename(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, path: &str, new_name: &str,
) -> AppResult<String> {
    let p = validate_remote_commander_path(path)?;
    ensure_safe_remote_delete_path(&p, None)?;
    let n = validate_remote_segment(new_name)?;
    let root = exec_remote_op(data_dir, store, observations, server_id, true, json!({ "op": "rename", "path": p, "newName": n }), 12, 64 * 1024).await?;
    Ok(root.get("path").and_then(Value::as_str).unwrap_or("").into())
}

pub async fn remote_copy(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, src: &str, dest_dir: &str, overwrite: bool,
) -> AppResult<String> {
    let s = validate_remote_commander_path(src)?;
    let d = validate_remote_commander_path(dest_dir)?;
    let root = exec_remote_op(data_dir, store, observations, server_id, true, json!({ "op": "copy", "src": s, "destDir": d, "overwrite": overwrite }), 45, 64 * 1024).await?;
    Ok(root.get("path").and_then(Value::as_str).unwrap_or("").into())
}

pub async fn remote_move(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, src: &str, dest_dir: &str, overwrite: bool,
) -> AppResult<String> {
    let s = validate_remote_commander_path(src)?;
    ensure_safe_remote_delete_path(&s, None)?;
    let d = validate_remote_commander_path(dest_dir)?;
    let root = exec_remote_op(data_dir, store, observations, server_id, true, json!({ "op": "move", "src": s, "destDir": d, "overwrite": overwrite }), 45, 64 * 1024).await?;
    Ok(root.get("path").and_then(Value::as_str).unwrap_or("").into())
}

pub async fn remote_delete(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, path: &str,
) -> AppResult<()> {
    let p = validate_remote_commander_path(path)?;
    ensure_safe_remote_delete_path(&p, None)?;
    let _ = exec_remote_op(data_dir, store, observations, server_id, true, json!({ "op": "delete", "path": p }), 20, 64 * 1024).await?;
    Ok(())
}

pub async fn remote_chmod(
    data_dir: &Path, store: &Store, observations: &ObservationManager, server_id: &str, path: &str, mode_octal: &str,
) -> AppResult<Value> {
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
}
