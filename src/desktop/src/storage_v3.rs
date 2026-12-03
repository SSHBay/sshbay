//! SQLite schema v3 additive columns, non-secret server notes validation, and app_meta preferences.

use crate::error::{AppError, AppResult};
use crate::storage_schema::ServerProfile;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

pub const MAX_SERVER_NOTES_CHARS: usize = 2000;
pub const MAX_REMOTE_DIR_CHARS: usize = 260;

pub const SERVER_SELECT_COLUMNS: &str = "id, display_name, alias, generation, policy_revision,
        access_view, access_guided, access_shell,
        target_host_key, target_machine_id, target_account, target_endpoint,
        direct_host, direct_user, direct_port, direct_identity_file,
        direct_proxy_jump, notes,
        close_on_exit, keepalive_interval, default_remote_dir, mac_address, identity_profile_id";

fn default_close_on_exit() -> String {
    "always".into()
}

fn default_keepalive_interval() -> u16 {
    15
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerSshOptions {
    #[serde(default = "default_close_on_exit")]
    pub close_on_exit: String,
    #[serde(default = "default_keepalive_interval")]
    pub keepalive_interval: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_remote_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_profile_id: Option<String>,
}

impl Default for ServerSshOptions {
    fn default() -> Self {
        Self {
            close_on_exit: default_close_on_exit(),
            keepalive_interval: default_keepalive_interval(),
            default_remote_dir: None,
            mac_address: None,
            identity_profile_id: None,
        }
    }
}

pub fn ensure_v3_columns(conn: &Connection) -> AppResult<()> {
    add_missing_columns(
        conn,
        "servers",
        &[
            ("direct_proxy_jump", "ALTER TABLE servers ADD COLUMN direct_proxy_jump TEXT"),
            ("notes", "ALTER TABLE servers ADD COLUMN notes TEXT"),
            ("close_on_exit", "ALTER TABLE servers ADD COLUMN close_on_exit TEXT NOT NULL DEFAULT 'always'"),
            ("keepalive_interval", "ALTER TABLE servers ADD COLUMN keepalive_interval INTEGER NOT NULL DEFAULT 15"),
            ("default_remote_dir", "ALTER TABLE servers ADD COLUMN default_remote_dir TEXT"),
            ("mac_address", "ALTER TABLE servers ADD COLUMN mac_address TEXT"),
            ("identity_profile_id", "ALTER TABLE servers ADD COLUMN identity_profile_id TEXT"),
        ],
    )?;
    add_missing_columns(
        conn,
        "tunnel_presets",
        &[("mode", "ALTER TABLE tunnel_presets ADD COLUMN mode TEXT NOT NULL DEFAULT 'local'")],
    )?;
    Ok(())
}

pub fn map_server_ssh_options(r: &rusqlite::Row<'_>) -> ServerSshOptions {
    let close_on_exit = r
        .get::<_, Option<String>>(18)
        .ok()
        .flatten()
        .filter(|v| matches!(v.as_str(), "always" | "cleanOnly" | "keep"))
        .unwrap_or_else(default_close_on_exit);
    let keepalive_interval = r
        .get::<_, Option<i64>>(19)
        .ok()
        .flatten()
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or_else(default_keepalive_interval);
    ServerSshOptions {
        close_on_exit,
        keepalive_interval,
        default_remote_dir: r.get::<_, Option<String>>(20).ok().flatten(),
        mac_address: r.get::<_, Option<String>>(21).ok().flatten(),
        identity_profile_id: r.get::<_, Option<String>>(22).ok().flatten(),
    }
}

pub fn validate_server_ssh_options(opts: &ServerSshOptions) -> AppResult<ServerSshOptions> {
    let close_on_exit = match opts.close_on_exit.trim() {
        "" | "always" => "always".to_string(),
        "cleanOnly" => "cleanOnly".to_string(),
        "keep" => "keep".to_string(),
        _ => {
            return Err(AppError::bad_request(
                "invalidSshOptions",
                "Close on Exit must be always, cleanOnly, or keep.",
            ))
        }
    };
    if opts.keepalive_interval != 0 && !(5..=600).contains(&opts.keepalive_interval) {
        return Err(AppError::bad_request(
            "invalidSshOptions",
            "SSH Keepalive interval must be 0 (disabled) or between 5 and 600 seconds.",
        ));
    }
    let default_remote_dir = match opts.default_remote_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(dir) => {
            if dir.chars().count() > MAX_REMOTE_DIR_CHARS
                || dir.chars().any(|c| c.is_control() || is_disallowed_note_char(c))
            {
                return Err(AppError::bad_request(
                    "invalidSshOptions",
                    "Default remote directory must be a single safe path up to 260 characters.",
                ));
            }
            Some(dir.to_string())
        }
    };
    let mac_address = match opts.mac_address.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => Some(crate::wol::normalize_mac_address(raw)?),
    };
    let identity_profile_id = match opts.identity_profile_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(id) => {
            if id.chars().count() > 80 || id.chars().any(|c| c.is_control() || is_disallowed_note_char(c)) {
                return Err(AppError::bad_request("invalidSshOptions", "Invalid identity profile reference."));
            }
            Some(id.to_string())
        }
    };
    Ok(ServerSshOptions {
        close_on_exit,
        keepalive_interval: opts.keepalive_interval,
        default_remote_dir,
        mac_address,
        identity_profile_id,
    })
}

pub fn set_server_ssh_options(
    db_path: &Path,
    server_id: &str,
    opts: &ServerSshOptions,
) -> AppResult<ServerProfile> {
    Ok(set_server_ssh_options_with_change(db_path, server_id, opts)?.0)
}

/// Updates per-server SSH options atomically. If `identity_profile_id` changes, clears stale
/// `servers.target_*`, bumps `generation`/`policy_revision`/`identity_epoch`, recomputes
/// `bound_target_hash` (including bastion-dependent RDP rows), and returns `(profile, changed, affected_rdp_ids)`.
pub fn set_server_ssh_options_with_change(
    db_path: &Path,
    server_id: &str,
    opts: &ServerSshOptions,
) -> AppResult<(ServerProfile, bool, Vec<String>)> {
    let clean = validate_server_ssh_options(opts)?;
    let mut conn = open_hardened_connection(db_path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if let Some(ref id_ref) = clean.identity_profile_id {
        let valid: Option<String> = tx
            .query_row(
                "SELECT kind FROM identity_profiles WHERE id = ?1",
                params![id_ref],
                |r| r.get(0),
            )
            .optional()?;
        if valid.as_deref() != Some("ssh") {
            return Err(AppError::bad_request(
                "invalidIdentityProfile",
                "Selected identity profile does not exist or is not an SSH identity.",
            ));
        }
    }
    let select_sql = format!("SELECT {SERVER_SELECT_COLUMNS} FROM servers WHERE id = ?1");
    let current = tx
        .query_row(&select_sql, params![server_id], crate::storage_schema::map_server_row)
        .optional()?
        .ok_or_else(|| AppError::not_found("serverNotFound", "Server profile not found."))?;
    let ident_changed = current.ssh_options.identity_profile_id != clean.identity_profile_id;
    let now = chrono::Utc::now().to_rfc3339();
    if ident_changed {
        tx.execute(
            "UPDATE servers
             SET close_on_exit = ?1, keepalive_interval = ?2, default_remote_dir = ?3,
                 mac_address = ?4, identity_profile_id = ?5,
                 generation = generation + 1, policy_revision = policy_revision + 1,
                 access_guided = 0, access_shell = 0,
                 target_host_key = NULL, target_machine_id = NULL, target_account = NULL, target_endpoint = NULL,
                 updated_at = ?6
             WHERE id = ?7",
            params![
                clean.close_on_exit,
                i64::from(clean.keepalive_interval),
                clean.default_remote_dir,
                clean.mac_address,
                clean.identity_profile_id,
                &now,
                server_id
            ],
        )?;
    } else {
        tx.execute(
            "UPDATE servers
             SET close_on_exit = ?1, keepalive_interval = ?2, default_remote_dir = ?3,
                 mac_address = ?4, identity_profile_id = ?5, updated_at = ?6
             WHERE id = ?7",
            params![
                clean.close_on_exit,
                i64::from(clean.keepalive_interval),
                clean.default_remote_dir,
                clean.mac_address,
                clean.identity_profile_id,
                &now,
                server_id
            ],
        )?;
    }
    let updated = tx
        .query_row(&select_sql, params![server_id], crate::storage_schema::map_server_row)
        .optional()?
        .ok_or_else(|| AppError::not_found("serverNotFound", "Server profile not found."))?;
    let affected_rdp =
        crate::asset_model::sync_ssh_transport_after_change_on(&tx, &updated, ident_changed, &now)?;
    tx.commit()?;
    Ok((updated, ident_changed, affected_rdp))
}

fn add_missing_columns(conn: &Connection, table: &str, specs: &[(&str, &str)]) -> AppResult<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols: HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .collect();
    if cols.is_empty() {
        return Ok(());
    }
    for (col, ddl) in specs {
        if !cols.contains(*col) {
            conn.execute_batch(ddl)?;
        }
    }
    Ok(())
}

pub fn validate_server_notes(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.chars().count() > MAX_SERVER_NOTES_CHARS {
        return Err(AppError::bad_request(
            "invalidNotes",
            format!("Server notes cannot exceed {MAX_SERVER_NOTES_CHARS} characters."),
        ));
    }
    if trimmed.chars().any(is_disallowed_note_char) {
        return Err(AppError::bad_request(
            "invalidNotes",
            "Server notes contain unsupported control characters.",
        ));
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.contains("-----BEGIN") && upper.contains("PRIVATE KEY") {
        return Err(AppError::bad_request(
            "secretRejected",
            "Do not store private keys or secrets inside server notes.",
        ));
    }
    Ok(trimmed.to_string())
}

fn is_disallowed_note_char(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\r' && c != '\t')
        || matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

pub fn open_hardened_connection(db_path: &Path) -> AppResult<crate::storage_backup::ManagedConn> {
    crate::storage_v4::open_hardened_connection_v4(db_path)
}

pub fn set_server_notes(db_path: &Path, server_id: &str, notes: &str) -> AppResult<ServerProfile> {
    let clean = validate_server_notes(notes)?;
    let conn = open_hardened_connection(db_path)?;
    let stored: Option<String> = if clean.is_empty() { None } else { Some(clean) };
    let now = chrono::Utc::now().to_rfc3339();
    let updated = conn.execute(
        "UPDATE servers SET notes = ?1, updated_at = ?2 WHERE id = ?3",
        params![stored, now, server_id],
    )?;
    if updated == 0 {
        return Err(AppError::not_found("serverNotFound", "Server profile not found."));
    }
    let sql = format!("SELECT {SERVER_SELECT_COLUMNS} FROM servers WHERE id = ?1");
    conn.query_row(&sql, params![server_id], crate::storage_schema::map_server_row)
        .optional()?
        .ok_or_else(|| AppError::not_found("serverNotFound", "Server profile not found."))
}

pub use crate::asset_query::edit_server_atomic;

pub fn apply_optional_server_extras(
    db_path: &Path,
    server_id: &str,
    notes: Option<&str>,
    ssh_options: Option<&ServerSshOptions>,
) -> AppResult<Option<ServerProfile>> {
    let mut latest = None;
    if let Some(n) = notes {
        latest = Some(set_server_notes(db_path, server_id, n)?);
    }
    if let Some(opts) = ssh_options {
        latest = Some(set_server_ssh_options(db_path, server_id, opts)?);
    }
    Ok(latest)
}

pub fn get_meta_string(db_path: &Path, key: &str) -> AppResult<Option<String>> {
    let conn = open_hardened_connection(db_path)?;
    Ok(conn
        .query_row("SELECT value FROM app_meta WHERE key = ?1", params![key], |r| r.get(0))
        .optional()?)
}

pub fn set_meta_string(db_path: &Path, key: &str, value: &str) -> AppResult<()> {
    let conn = open_hardened_connection(db_path)?;
    conn.execute(
        "INSERT OR REPLACE INTO app_meta (key, value) VALUES (?1, ?2)",
        params![key, value],
    )?;
    Ok(())
}

/// Marks any stale `running` RDP operations left by a crash or unclean exit as cancelled.
pub fn sweep_interrupted_rdp_operations(db_path: &Path) -> AppResult<usize> {
    let conn = open_hardened_connection(db_path)?;
    let mut stmt = conn.prepare(
        "SELECT id, payload FROM operations WHERE id LIKE 'rdp-%' AND status = 'running'",
    )?;
    let rows: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .filter_map(Result::ok)
        .collect();
    let now = chrono::Utc::now().to_rfc3339();
    let mut updated = 0usize;
    for (id, payload) in rows {
        if let Ok(mut op) = serde_json::from_str::<crate::action_types::ChangeOperation>(&payload) {
            op.status = "cancelled".into();
            op.updated_at = now.clone();
            op.events.push(crate::action_types::OperationEvent {
                status: "cancelled".into(),
                occurred_at: now.clone(),
                detail: "Previous SSHBay process ended before RDP session cleanup completed.".into(),
            });
            if let Ok(next_json) = serde_json::to_string(&op) {
                let _ = conn.execute(
                    "UPDATE operations SET status = 'cancelled', payload = ?1, updated_at = ?2 WHERE id = ?3",
                    params![next_json, &now, &id],
                );
                updated += 1;
            }
        }
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Store;

    #[test]
    fn notes_reject_private_keys_and_enforce_limit() {
        assert_eq!(validate_server_notes("  nginx on port 443 \n").unwrap(), "nginx on port 443");
        let pem = concat!("-----BEGIN ", "OPENSSH ", "PRIVATE KEY-----");
        assert!(validate_server_notes(pem).is_err());
        assert!(validate_server_notes(&"x".repeat(2001)).is_err());
    }

    #[test]
    fn migrates_v2_database_to_v3_preserving_servers_and_presets() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v2-upgrade.sqlite3");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE servers (
                    id TEXT PRIMARY KEY, display_name TEXT NOT NULL, alias TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    generation INTEGER NOT NULL DEFAULT 1, policy_revision INTEGER NOT NULL DEFAULT 1,
                    access_view INTEGER NOT NULL DEFAULT 1, access_guided INTEGER NOT NULL DEFAULT 0,
                    access_shell INTEGER NOT NULL DEFAULT 0, target_host_key TEXT, target_machine_id TEXT,
                    target_account TEXT, target_endpoint TEXT, direct_host TEXT, direct_user TEXT,
                    direct_port INTEGER, direct_identity_file TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE tunnel_presets (
                    id TEXT PRIMARY KEY, server_id TEXT NOT NULL, label TEXT NOT NULL,
                    local_port INTEGER NOT NULL, remote_host TEXT NOT NULL, remote_port INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                INSERT INTO servers (id, display_name, alias, direct_host, direct_user, direct_port, created_at, updated_at)
                VALUES ('s1', 'V2 Direct', 'v2-direct', '203.0.113.10', 'ops', 2222, '2026-11-26T00:00:00Z', '2026-11-26T00:00:00Z');
                INSERT INTO tunnel_presets (id, server_id, label, local_port, remote_host, remote_port, created_at)
                VALUES ('tp1', 's1', 'DB', 15432, '127.0.0.1', 5432, '2026-11-26T00:00:00Z');
                PRAGMA user_version = 2;",
            ).unwrap();
        }
        let store = Store::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), crate::storage_schema::CURRENT_SCHEMA_VERSION);
        let srv = store.get_server("s1").unwrap();
        assert_eq!(srv.notes, None);
        assert_eq!(srv.direct.as_ref().unwrap().proxy_jump, None);
        let updated = set_server_notes(&db, "s1", "Primary web ingress").unwrap();
        assert_eq!(updated.notes.as_deref(), Some("Primary web ingress"));
    }
}
