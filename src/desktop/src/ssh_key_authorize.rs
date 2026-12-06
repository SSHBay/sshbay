//! Active-terminal SSH public-key authorization (`ADR-010` / `FT-2A`).
//! Generates local Ed25519 keys via verified `ssh-keygen`, strictly validates `.pub` files
//! (never reading or transmitting private keys), appends duplicate-safely and newline-safely
//! to `~/.ssh/authorized_keys` without touching `sshd_config`, verifies live `BatchMode=yes`
//! public-key login, and attaches the verified key without resetting `access_shell` or killing
//! the active terminal (`H-2`, `H-6`, `H-8`, `M-7`).

use crate::acl::{check_regular_file, ensure_private_dir, ensure_private_file, is_reparse_point_meta};
use crate::asset_model::sync_ssh_transport_after_change_on;
use crate::asset_query::get_server_os_family;
use crate::error::{AppError, AppResult};
use crate::job_object::assign_child_to_job;
use crate::ssh::{resolve_profile_with_identity, ssh_keygen_executable};
use crate::ssh_auth::{get_server_auth_mode, set_server_auth_mode, SshAuthMode};
use crate::ssh_discovery::expand_ssh_path;
use crate::ssh_discovery_include::is_safe_local_ssh_path;
use crate::ssh_hostkey::{collect_revoked_fingerprints, known_host_line_fingerprint};
use crate::ssh_os_probe::probe_ssh_os;
use crate::ssh_trust_store::{acquire_known_endpoint_lease, all_known_hosts_for_binding};
use crate::state::AppState;
use crate::storage_schema::map_server_row;
use crate::storage_v3::{open_hardened_connection, SERVER_SELECT_COLUMNS};
use base64::Engine;
use chrono::Utc;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use serde_json::json;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const MAX_PUB_KEY_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedSshKey {
    pub path: String,
    pub pub_path: String,
    pub key_type: String,
    pub public_key: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedKeyAuthorization {
    pub key_path: String,
    pub pub_path: String,
    pub key_type: String,
    pub public_key: String,
    pub fingerprint: String,
    pub script_preview: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizeKeyResult {
    pub sent: bool,
    pub verified: bool,
    pub fingerprint: String,
    pub detail: String,
}

const ALLOWED_PUB_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

fn validate_key_name(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 48
        || !trimmed.as_bytes()[0].is_ascii_alphanumeric()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || trimmed.contains("..")
    {
        return Err(AppError::bad_request(
            "invalidKeyName",
            "Key name must start with a letter or digit and contain only letters, digits, '.', '_' or '-' (max 48 chars).",
        ));
    }
    Ok(trimmed.to_string())
}

fn sanitize_comment(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '@' | '.' | '_' | '-'))
        .take(64)
        .collect();
    if clean.is_empty() { "sshbay".into() } else { clean }
}

fn validate_key_type_and_b64(key_type: &str, b64: &str) -> AppResult<()> {
    if !ALLOWED_PUB_KEY_TYPES.contains(&key_type) {
        return Err(AppError::bad_request(
            "invalidPublicKey",
            format!("Unsupported OpenSSH public key type: {key_type}."),
        ));
    }
    if b64.is_empty()
        || b64.len() > 3500
        || !b64.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(AppError::bad_request("invalidPublicKey", "Public key base64 payload contains invalid characters."));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| AppError::bad_request("invalidPublicKey", "Public key base64 payload is malformed."))?;
    if decoded.len() < 4 {
        return Err(AppError::bad_request("invalidPublicKey", "Public key payload is truncated."));
    }
    let klen = u32::from_be_bytes([decoded[0], decoded[1], decoded[2], decoded[3]]) as usize;
    if decoded.len() < 4 + klen || &decoded[4..4 + klen] != key_type.as_bytes() {
        return Err(AppError::bad_request(
            "invalidPublicKey",
            "Public key algorithm header does not match its base64 key payload.",
        ));
    }
    Ok(())
}

/// Parses and validates a single OpenSSH public-key line (`.pub`), strictly rejecting private keys,
/// multiline input, wire-type mismatches, and shell metacharacters.
pub fn validate_openssh_public_key_line(raw: &str) -> AppResult<(String, String, String, String)> {
    let upper = raw.to_ascii_uppercase();
    if upper.contains("PRIVATE KEY") {
        return Err(AppError::bad_request(
            "privateKeyRejected",
            "Private key material is strictly forbidden here. Select a .pub public key file.",
        ));
    }
    let lines: Vec<&str> = raw.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if lines.len() != 1 {
        return Err(AppError::bad_request(
            "invalidPublicKey",
            "Public key file must contain exactly one OpenSSH public key line.",
        ));
    }
    let line = lines[0];
    if line.len() > 4096 || line.chars().any(|c| c.is_control()) {
        return Err(AppError::bad_request("invalidPublicKey", "Public key contains invalid characters or exceeds limit."));
    }
    let mut parts = line.split_whitespace();
    let key_type = parts
        .next()
        .ok_or_else(|| AppError::bad_request("invalidPublicKey", "Missing OpenSSH key type."))?;
    let b64 = parts
        .next()
        .ok_or_else(|| AppError::bad_request("invalidPublicKey", "Missing OpenSSH public key payload."))?;
    validate_key_type_and_b64(key_type, b64)?;
    let comment = parts.next().map(sanitize_comment).unwrap_or_else(|| "sshbay".into());
    let fp = known_host_line_fingerprint(&format!("key {key_type} {b64}"))
        .ok_or_else(|| AppError::bad_request("invalidPublicKey", "Could not compute SHA-256 public key fingerprint."))?;
    Ok((key_type.to_string(), b64.to_string(), comment, fp))
}

/// Builds a duplicate-safe, trailing-newline-safe `sh -c '...'` command that works across
/// bash/zsh/dash/fish/csh, matches only active uncommented key lines, preserves existing
/// `~/.ssh/authorized_keys` entries, enforces `0700`/`0600`, and never touches `sshd_config` (`H-8`).
pub fn build_authorize_key_command(key_type: &str, b64: &str, comment: &str) -> AppResult<String> {
    validate_key_type_and_b64(key_type, b64)?;
    let safe_comment = sanitize_comment(comment);
    let full_entry = format!("{key_type} {b64} {safe_comment}");
    Ok(format!(
        "sh -c 'f=\"$HOME/.ssh/authorized_keys\" && mkdir -p \"$HOME/.ssh\" && chmod 700 \"$HOME/.ssh\" && touch \"$f\" && chmod 600 \"$f\" && (awk -v kt=\"{key_type}\" -v kb=\"{b64}\" \"\\$1 == kt && \\$2 == kb {{ found=1 }} END {{ exit !found }}\" \"$f\" || {{ [ ! -s \"$f\" ] || [ \"$(tail -c 1 \"$f\" | wc -l)\" -ge 1 ] || printf \"\\n\" >> \"$f\"; printf \"%s\\n\" \"{full_entry}\" >> \"$f\"; }}) && echo SSHBAY_KEY_AUTHORIZED_OK'"
    ))
}

fn resolve_key_and_pub_paths(raw_key_path: &str) -> AppResult<(PathBuf, PathBuf)> {
    let trimmed = raw_key_path.trim();
    if trimmed.is_empty() || trimmed.len() > 260 || !is_safe_local_ssh_path(trimmed) {
        return Err(AppError::bad_request("invalidKeyPath", "Enter a valid local SSH key path."));
    }
    let expanded = expand_ssh_path(trimmed);
    let expanded_str = expanded.to_string_lossy();
    let (priv_path, pub_path) = if let Some(stem) = expanded_str
        .strip_suffix(".pub")
        .or_else(|| expanded_str.strip_suffix(".PUB"))
    {
        (PathBuf::from(stem), expanded.clone())
    } else {
        (expanded.clone(), PathBuf::from(format!("{expanded_str}.pub")))
    };
    check_regular_file(&pub_path)?;
    check_regular_file(&priv_path)?;
    if !priv_path.is_file() {
        return Err(AppError::not_found(
            "privateKeyNotFound",
            "Matching local private key file was not found next to the selected .pub key.",
        ));
    }
    Ok((priv_path, pub_path))
}

pub async fn generate_local_ssh_key(key_name: &str, comment: Option<&str>) -> AppResult<GeneratedSshKey> {
    let clean_name = validate_key_name(key_name)?;
    let home = dirs::home_dir()
        .ok_or_else(|| AppError::unavailable("homeDirUnavailable", "Could not resolve home directory."))?;
    let ssh_dir = home.join(".ssh");
    match std::fs::symlink_metadata(&ssh_dir) {
        Ok(meta) => {
            if !meta.is_dir() || is_reparse_point_meta(&meta) {
                return Err(AppError::forbidden(
                    "unsafeDataDir",
                    "User ~/.ssh directory must be a regular non-reparse directory.",
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            ensure_private_dir(&ssh_dir)?;
        }
        Err(err) => return Err(err.into()),
    }
    let key_path = ssh_dir.join(&clean_name);
    let pub_path = ssh_dir.join(format!("{clean_name}.pub"));
    for candidate in [&key_path, &pub_path] {
        match std::fs::symlink_metadata(candidate) {
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(AppError::conflict(
                    "keyAlreadyExists",
                    format!("SSH key '{}' already exists in ~/.ssh. Choose a new filename or select the existing key.", clean_name),
                ));
            }
            Err(err) => return Err(err.into()),
        }
    }
    let keygen = ssh_keygen_executable()?;
    let safe_comment = sanitize_comment(comment.unwrap_or("sshbay"));
    let mut cmd = Command::new(&keygen);
    cmd.args(["-t", "ed25519", "-N", "", "-C", &safe_comment, "-f"])
        .arg(&key_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_remove("SSH_ASKPASS")
        .env_remove("SSH_SK_PROVIDER")
        .env_remove("OPENSSH_STDIO_MODE")
        .env("SSH_ASKPASS_REQUIRE", "never");
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }
    let child = cmd
        .spawn()
        .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not start ssh-keygen."))?;
    assign_child_to_job(child.id());
    let out = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .map_err(|_| AppError::unavailable("timeout", "ssh-keygen timed out."))?
        .map_err(|_| AppError::unavailable("nativeReadFailed", "ssh-keygen failed."))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&key_path);
        let _ = std::fs::remove_file(&pub_path);
        return Err(AppError::internal("ssh-keygen failed to create the Ed25519 key pair."));
    }
    if let Err(err) = ensure_private_file(&key_path) {
        let _ = std::fs::remove_file(&key_path);
        let _ = std::fs::remove_file(&pub_path);
        return Err(err);
    }
    // Strictly read ONLY the .pub file; never read private key bytes.
    let pub_raw = match std::fs::read_to_string(&pub_path) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_file(&key_path);
            let _ = std::fs::remove_file(&pub_path);
            return Err(AppError::internal(format!("Generated key created, but could not read .pub file: {e}")));
        }
    };
    let (key_type, b64, comm, fingerprint) = match validate_openssh_public_key_line(&pub_raw) {
        Ok(v) => v,
        Err(err) => {
            let _ = std::fs::remove_file(&key_path);
            let _ = std::fs::remove_file(&pub_path);
            return Err(err);
        }
    };
    Ok(GeneratedSshKey {
        path: key_path.to_string_lossy().into_owned(),
        pub_path: pub_path.to_string_lossy().into_owned(),
        key_type: key_type.clone(),
        public_key: format!("{key_type} {b64} {comm}"),
        fingerprint,
    })
}

pub fn prepare_ssh_key_authorization(raw_key_path: &str) -> AppResult<PreparedKeyAuthorization> {
    let (priv_path, pub_path) = resolve_key_and_pub_paths(raw_key_path)?;
    let meta = std::fs::metadata(&pub_path)
        .map_err(|_| AppError::not_found("publicKeyNotFound", "Could not read the companion .pub public key file."))?;
    if meta.len() > MAX_PUB_KEY_FILE_BYTES {
        return Err(AppError::bad_request("invalidPublicKey", "Selected .pub file exceeds the 64 KiB limit."));
    }
    let pub_raw = std::fs::read_to_string(&pub_path)
        .map_err(|_| AppError::not_found("publicKeyNotFound", "Could not read the companion .pub public key file."))?;
    let (key_type, b64, comm, fingerprint) = validate_openssh_public_key_line(&pub_raw)?;
    let script_preview = build_authorize_key_command(&key_type, &b64, &comm)?;
    Ok(PreparedKeyAuthorization {
        key_path: priv_path.to_string_lossy().into_owned(),
        pub_path: pub_path.to_string_lossy().into_owned(),
        key_type: key_type.clone(),
        public_key: format!("{key_type} {b64} {comm}"),
        fingerprint,
        script_preview,
    })
}

pub async fn authorize_ssh_key_in_terminal(
    state: &AppState,
    server_id: &str,
    generation: i64,
    session_id: &str,
    raw_key_path: &str,
) -> AppResult<AuthorizeKeyResult> {
    let profile = state.store.get_server(server_id)?;
    if profile.generation != generation {
        return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
    }
    if !profile.access.view || !profile.access.interactive_shell {
        return Err(AppError::forbidden("shellDenied", "Interactive shell access is disabled for this server."));
    }
    if get_server_os_family(state.store.db_path(), server_id).ok().as_deref() == Some("windows") {
        return Err(AppError::bad_request(
            "unsupportedPlatform",
            "Active-terminal POSIX authorized_keys setup is only supported on Linux/macOS/POSIX targets.",
        ));
    }
    let owns_session = state
        .terminals
        .list()
        .iter()
        .any(|s| s.session_id == session_id && s.server_id == server_id);
    if !owns_session {
        return Err(AppError::not_found(
            "terminalNotFound",
            "Open and log in to an active SSH terminal for this server first.",
        ));
    }

    let prepared = prepare_ssh_key_authorization(raw_key_path)?;
    let mut binding = resolve_profile_with_identity(&profile, state.store.db_path()).await?;
    let (lease, pinned_fps, ca_trusted) = acquire_known_endpoint_lease(&state.data_dir, &binding)?;
    let revoked_fps = collect_revoked_fingerprints(&all_known_hosts_for_binding(&state.data_dir, &binding));

    // Send the validated .pub append command into the active authenticated terminal.
    state
        .terminals
        .write(session_id, &format!("{}\r", prepared.script_preview))?;

    // Verify live BatchMode=yes public-key authentication using this exact key before reporting verified=true.
    binding.identity_override = Some(prepared.key_path.clone());
    if let Some(ref mut d) = binding.direct {
        d.identity_file = Some(prepared.key_path.clone());
    }

    let mut verified = false;
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        if let Ok(res) = probe_ssh_os(&binding, Some(&lease.path)).await {
            let host_key_ok = res.host_key.as_ref().is_some_and(|hk| {
                !revoked_fps.contains(hk) && (ca_trusted || pinned_fps.iter().any(|p| p == hk))
            });
            if res.authenticated && host_key_ok {
                verified = true;
                break;
            }
        }
    }

    if verified {
        bind_authorized_key_preserving_terminal(state, server_id, generation, &prepared.key_path);
    }

    let detail = if verified {
        "Public key appended to ~/.ssh/authorized_keys and verified with live public-key SSH authentication.".into()
    } else {
        "Command sent to the active terminal, but BatchMode public-key login did not verify yet. Make sure you completed password login at a shell prompt, then retry verification.".into()
    };

    Ok(AuthorizeKeyResult {
        sent: true,
        verified,
        fingerprint: prepared.fingerprint,
        detail,
    })
}

/// Attaches the verified local key path (if direct profile had none) and switches interactive-only
/// auth modes to `Auto` WITHOUT stripping `access_shell`/`access_guided` or closing the active terminal (`H-2`).
fn bind_authorized_key_preserving_terminal(state: &AppState, server_id: &str, expected_gen: i64, key_path: &str) {
    let db_path = state.store.db_path();
    let mut attached_key = false;
    if let Ok(mut conn) = open_hardened_connection(db_path) {
        if let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) {
            let select_sql = format!("SELECT {SERVER_SELECT_COLUMNS} FROM servers WHERE id = ?1");
            if let Ok(Some(cur)) = tx.query_row(&select_sql, params![server_id], map_server_row).optional() {
                if cur.generation == expected_gen
                    && cur.direct.as_ref().is_some_and(|d| d.identity_file.is_none())
                {
                    let now = Utc::now().to_rfc3339();
                    if tx
                        .execute(
                            "UPDATE servers SET direct_identity_file = ?1, generation = generation + 1, updated_at = ?2 WHERE id = ?3 AND generation = ?4",
                            params![key_path, &now, server_id, expected_gen],
                        )
                        .is_ok()
                    {
                        if let Ok(Some(updated)) = tx.query_row(&select_sql, params![server_id], map_server_row).optional() {
                            if sync_ssh_transport_after_change_on(&tx, &updated, false, &now).is_ok()
                                && tx.commit().is_ok()
                            {
                                attached_key = true;
                            }
                        }
                    }
                }
            }
        }
    }
    let switched_mode = match get_server_auth_mode(db_path, server_id).ok() {
        Some(SshAuthMode::Password | SshAuthMode::KeyboardInteractive) => {
            set_server_auth_mode(db_path, server_id, SshAuthMode::Auto).is_ok()
        }
        _ => false,
    };
    if attached_key {
        state.observations.disconnect(server_id);
        state.emit("assets-changed", json!({}));
    }
    if attached_key || switched_mode {
        state.emit("fleet-changed", json!({ "serverId": server_id }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_public_keys_rejects_private_keys_and_builds_safe_command() {
        let mut blob = Vec::new();
        let kt = b"ssh-ed25519";
        blob.extend_from_slice(&(kt.len() as u32).to_be_bytes());
        blob.extend_from_slice(kt);
        blob.extend_from_slice(&(32u32).to_be_bytes());
        blob.extend_from_slice(&[5u8; 32]);
        let b64 = base64::engine::general_purpose::STANDARD.encode(blob);

        let (ktype, kb64, comm, fp) =
            validate_openssh_public_key_line(&format!("ssh-ed25519 {b64} ops@laptop;rm -rf /")).unwrap();
        assert_eq!(ktype, "ssh-ed25519");
        assert_eq!(kb64, b64);
        assert!(!comm.contains(';') && !comm.contains('/'));
        assert!(fp.starts_with("SHA256:"));

        let cmd = build_authorize_key_command(&ktype, &kb64, &comm).unwrap();
        assert!(cmd.starts_with("sh -c '"));
        assert!(cmd.contains("chmod 700"));
        assert!(cmd.contains("chmod 600"));
        assert!(cmd.contains("tail -c 1"));
        assert!(cmd.contains("awk -v kt="));
        assert!(!cmd.contains("sshd_config"));
        assert!(build_authorize_key_command("ssh-ed25519", "bad';id;'", "ok").is_err());

        let fake_priv = concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----\nabc\n");
        assert_eq!(validate_openssh_public_key_line(fake_priv).unwrap_err().code, "privateKeyRejected");
        assert!(validate_openssh_public_key_line("ssh-ed25519 AAAA\nssh-ed25519 BBBB").is_err());
        assert!(validate_key_name("../evil").is_err());
        assert!(validate_key_name("id_ed25519_ovh").is_ok());
    }
}
