//! Serialized atomic file I/O, hashed-entry stripping, and SQLite provenance metadata for
//! SSHBay's private `pinned_known_hosts` store and optional `~/.ssh/known_hosts` export (`ADR-009`).

use crate::acl::{check_regular_file, ensure_private_dir, write_atomic, write_atomic_preserving_parent_acl};
use crate::error::{AppError, AppResult};
use crate::ssh_hostkey::host_pattern_matches_list;
use crate::ssh_proxyjump::ssh_keygen_executable;
use crate::storage_v3::open_hardened_connection;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const META_HOST_KEY_TRUST: &str = "host_key_trust_meta_v1";

static TRUST_STORE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

pub(crate) fn lock_trust_store() -> std::sync::MutexGuard<'static, ()> {
    TRUST_STORE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn trust_lookup_key(host: &str, port: u16, allow_bare: bool) -> String {
    let clean = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if port == 22 || allow_bare {
        clean
    } else {
        format!("[{clean}]:{port}")
    }
}

/// Reads an existing `known_hosts` file lossily, treating ONLY `NotFound` as empty
/// and propagating all other I/O errors so transient failures or non-UTF-8 comments never wipe keys.
pub(crate) fn read_existing_lines_lossy(path: &Path) -> AppResult<Vec<String>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(crate::ssh_trust_resolve::split_lines_cr_lf(&bytes)
            .into_iter()
            .map(|raw| String::from_utf8_lossy(raw).into_owned())
            .collect()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(AppError::internal(format!("Could not read known_hosts file: {err}"))),
    }
}

pub(crate) fn snapshot_file_bytes(path: &Path) -> AppResult<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(AppError::internal(format!("Could not snapshot known_hosts file: {err}"))),
    }
}

pub(crate) fn restore_private_snapshot(path: &Path, prev: Option<&[u8]>) {
    match prev {
        Some(bytes) => {
            let _ = write_atomic(path, bytes);
        }
        None => {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Runs `ssh-keygen -F` with scrubbed environment, job-object attachment, and bounded timeout
/// to discover hashed `|1|...` lines matching `targets` so we can strip them cleanly in memory
/// without leaving `.old` sidecar files behind.
fn collect_matching_hashed_lines(path: &Path, host: &str, port: u16, allow_bare: bool) -> HashSet<String> {
    let mut found = HashSet::new();
    if !path.is_file() {
        return found;
    }
    let Ok(keygen) = ssh_keygen_executable() else {
        return found;
    };
    let clean = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let bracket = format!("[{clean}]:{port}");
    let targets: Vec<&str> = if allow_bare || port == 22 {
        vec![clean.as_str(), bracket.as_str()]
    } else {
        vec![bracket.as_str()]
    };
    for target in targets {
        let mut cmd = std::process::Command::new(&keygen);
        cmd.arg("-F")
            .arg(target)
            .arg("-f")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_remove("SSH_ASKPASS")
            .env_remove("SSH_SK_PROVIDER")
            .env_remove("OPENSSH_STDIO_MODE")
            .env("SSH_ASKPASS_REQUIRE", "never");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let Ok(mut child) = cmd.spawn() else { continue };
        crate::job_object::assign_child_to_job(Some(child.id()));
        let deadline = Instant::now() + Duration::from_secs(4);
        let finished = loop {
            match child.try_wait() {
                Ok(Some(_)) => break true,
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(15)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
            }
        };
        if !finished {
            continue;
        }
        if let Ok(out) = child.wait_with_output() {
            if out.status.success() {
                for raw in String::from_utf8_lossy(&out.stdout).lines() {
                    let line = raw.trim();
                    if line.starts_with("|1|") {
                        found.insert(line.to_string());
                    }
                }
            }
        }
    }
    found
}

fn filter_out_endpoint_lines(
    existing: &[String],
    matched_hashes: &HashSet<String>,
    host: &str,
    port: u16,
    allow_bare: bool,
    new_line: &str,
) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for raw in existing {
        let trimmed = raw.trim();
        let first = trimmed.split_whitespace().next().unwrap_or_default();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && !first.starts_with('@') {
            if first.starts_with("|1|") {
                if matched_hashes.contains(trimmed) {
                    continue;
                }
            } else if host_pattern_matches_list(first, host, port, allow_bare) {
                continue;
            }
        }
        kept.push(raw.clone());
    }
    if !kept.iter().any(|l| l.trim() == new_line) {
        kept.push(new_line.to_string());
    }
    kept
}

pub fn append_line_atomic(path: &Path, new_line: &str) -> AppResult<()> {
    let _guard = lock_trust_store();
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let mut lines = read_existing_lines_lossy(path)?;
    if !lines.iter().any(|l| l.trim() == new_line) {
        lines.push(new_line.to_string());
    }
    write_atomic(path, format!("{}\n", lines.join("\n")).as_bytes())
}

pub(crate) fn replace_endpoint_in_store(
    path: &Path,
    host: &str,
    port: u16,
    allow_bare: bool,
    new_line: &str,
) -> AppResult<()> {
    let _guard = lock_trust_store();
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let existing = read_existing_lines_lossy(path)?;
    let has_hashes = existing.iter().any(|l| l.trim_start().starts_with("|1|"));
    let matched_hashes = if has_hashes {
        collect_matching_hashed_lines(path, host, port, allow_bare)
    } else {
        HashSet::new()
    };
    let kept = filter_out_endpoint_lines(&existing, &matched_hashes, host, port, allow_bare, new_line);
    write_atomic(path, format!("{}\n", kept.join("\n")).as_bytes())
}

pub(crate) fn export_line_to_user_known_hosts(new_line: &str) -> AppResult<bool> {
    let _guard = lock_trust_store();
    let Some(home) = dirs::home_dir() else { return Ok(false) };
    let ssh_dir = home.join(".ssh");
    let kh = ssh_dir.join("known_hosts");
    if kh.exists() {
        check_regular_file(&kh)?;
        let bytes = std::fs::read(&kh)
            .map_err(|e| AppError::internal(format!("Could not read ~/.ssh/known_hosts for backup: {e}")))?;
        write_atomic_preserving_parent_acl(&ssh_dir.join("known_hosts.sshbay.bak"), &bytes)?;
    }
    let mut lines = read_existing_lines_lossy(&kh)?;
    if !lines.iter().any(|l| l.trim() == new_line) {
        lines.push(new_line.to_string());
    }
    write_atomic_preserving_parent_acl(&kh, format!("{}\n", lines.join("\n")).as_bytes())?;
    Ok(true)
}

pub(crate) fn replace_endpoint_in_user_known_hosts(
    host: &str,
    port: u16,
    allow_bare: bool,
    new_line: &str,
) -> AppResult<bool> {
    let _guard = lock_trust_store();
    let Some(home) = dirs::home_dir() else { return Ok(false) };
    let ssh_dir = home.join(".ssh");
    let kh = ssh_dir.join("known_hosts");
    if kh.exists() {
        check_regular_file(&kh)?;
        let bytes = std::fs::read(&kh)
            .map_err(|e| AppError::internal(format!("Could not read ~/.ssh/known_hosts for backup: {e}")))?;
        write_atomic_preserving_parent_acl(&ssh_dir.join("known_hosts.sshbay.bak"), &bytes)?;
    }
    let existing = read_existing_lines_lossy(&kh)?;
    let has_hashes = existing.iter().any(|l| l.trim_start().starts_with("|1|"));
    let matched_hashes = if has_hashes {
        collect_matching_hashed_lines(&kh, host, port, allow_bare)
    } else {
        HashSet::new()
    };
    let kept = filter_out_endpoint_lines(&existing, &matched_hashes, host, port, allow_bare, new_line);
    write_atomic_preserving_parent_acl(&kh, format!("{}\n", kept.join("\n")).as_bytes())?;
    Ok(true)
}

pub(crate) fn read_trust_meta_entry(
    db_path: &Path,
    lookup_key: &str,
) -> AppResult<Option<(Option<String>, Option<String>)>> {
    let conn = open_hardened_connection(db_path)?;
    let raw: Option<String> = conn
        .query_row("SELECT value FROM app_meta WHERE key = ?1", params![META_HOST_KEY_TRUST], |r| r.get(0))
        .optional()?;
    let Some(s) = raw else { return Ok(None) };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&s) else { return Ok(None) };
    let Some(Value::Object(entry)) = map.get(lookup_key) else { return Ok(None) };
    Ok(Some((
        entry.get("verificationMethod").and_then(Value::as_str).map(str::to_string),
        entry.get("verifiedAt").and_then(Value::as_str).map(str::to_string),
    )))
}

pub(crate) fn record_trust_meta_on(
    conn: &Connection,
    lookup_key: &str,
    fingerprint: &str,
    key_type: &str,
    verification_method: &str,
    previous_fingerprint: Option<&str>,
    now: &str,
) -> AppResult<()> {
    let raw: Option<String> = conn
        .query_row("SELECT value FROM app_meta WHERE key = ?1", params![META_HOST_KEY_TRUST], |r| r.get(0))
        .optional()?;
    let mut map = match raw.as_deref() {
        None => Map::new(),
        Some(s) => match serde_json::from_str::<Value>(s) {
            Ok(Value::Object(m)) => m,
            _ => return Err(AppError::internal("Stored host_key_trust_meta_v1 is corrupt.")),
        },
    };
    map.insert(
        lookup_key.to_string(),
        json!({
            "fingerprint": fingerprint, "keyType": key_type,
            "verificationMethod": verification_method,
            "previousFingerprint": previous_fingerprint, "verifiedAt": now,
        }),
    );
    let encoded = serde_json::to_string(&Value::Object(map))
        .map_err(|e| AppError::internal(format!("Failed serializing trust metadata: {e}")))?;
    conn.execute(
        "INSERT OR REPLACE INTO app_meta (key, value) VALUES (?1, ?2)",
        params![META_HOST_KEY_TRUST, encoded],
    )?;
    Ok(())
}
