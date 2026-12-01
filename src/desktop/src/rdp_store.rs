//! SQLite store for unlimited native RDP host profiles (OS-13).
//! Stores zero passwords or credentials; enforces strict field validation against .rdp directive injection.

use crate::error::{AppError, AppResult};
use crate::ssh::is_valid_host;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RdpProfile {
    pub id: String,
    pub name: String,
    pub bastion_server_id: Option<String>,
    pub target_host: String,
    pub target_port: u16,
    pub local_port: u16,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub screen_mode: String,
    pub width: u16,
    pub height: u16,
    pub admin_session: bool,
    pub clipboard: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpProfileInput {
    pub name: String,
    pub bastion_server_id: Option<String>,
    pub target_host: String,
    #[serde(default = "default_rdp_port")]
    pub target_port: u16,
    #[serde(default)]
    pub local_port: u16,
    pub username: Option<String>,
    pub domain: Option<String>,
    #[serde(default = "default_screen_mode")]
    pub screen_mode: String,
    #[serde(default = "default_width")]
    pub width: u16,
    #[serde(default = "default_height")]
    pub height: u16,
    #[serde(default)]
    pub admin_session: bool,
    #[serde(default = "default_true")]
    pub clipboard: bool,
}

fn default_rdp_port() -> u16 { 3389 }
fn default_screen_mode() -> String { "windowed".into() }
fn default_width() -> u16 { 1600 }
fn default_height() -> u16 { 900 }
fn default_true() -> bool { true }

pub fn ensure_rdp_schema(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS rdp_profiles (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            bastion_server_id TEXT,
            target_host TEXT NOT NULL,
            target_port INTEGER NOT NULL DEFAULT 3389,
            local_port INTEGER NOT NULL DEFAULT 0,
            username TEXT,
            domain TEXT,
            screen_mode TEXT NOT NULL DEFAULT 'windowed',
            width INTEGER NOT NULL DEFAULT 1600,
            height INTEGER NOT NULL DEFAULT 900,
            admin_session INTEGER NOT NULL DEFAULT 0,
            clipboard INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_rdp_profiles_bastion
            ON rdp_profiles(bastion_server_id, created_at ASC);",
    )?;
    Ok(())
}

fn has_disallowed_rdp_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

fn validate_rdp_text(raw: &str, code: &'static str, label: &str, max_chars: usize) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_chars {
        return Err(AppError::bad_request(
            code,
            format!("{label} must be between 1 and {max_chars} characters."),
        ));
    }
    if trimmed.chars().any(has_disallowed_rdp_char) {
        return Err(AppError::bad_request(
            code,
            format!("{label} contains disallowed control or directional characters."),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_optional_rdp_text(
    raw: Option<&str>,
    label: &str,
    max_chars: usize,
) -> AppResult<Option<String>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) => validate_rdp_text(v, "invalidRdpField", label, max_chars).map(Some),
    }
}

struct ValidatedRdp {
    name: String,
    bastion_server_id: Option<String>,
    target_host: String,
    target_port: u16,
    local_port: u16,
    username: Option<String>,
    domain: Option<String>,
    screen_mode: String,
    width: u16,
    height: u16,
    admin_session: bool,
    clipboard: bool,
}

fn validate_rdp_input(input: RdpProfileInput) -> AppResult<ValidatedRdp> {
    let name = validate_rdp_text(&input.name, "invalidRdpName", "Profile name", 80)?;
    let bastion_server_id = input
        .bastion_server_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let target_host = input.target_host.trim().to_string();
    if target_host.is_empty() || target_host.chars().any(has_disallowed_rdp_char) || !is_valid_host(&target_host) {
        return Err(AppError::bad_request(
            "invalidHost",
            "Enter a valid target RDP hostname or IP address.",
        ));
    }
    if input.target_port == 0 {
        return Err(AppError::bad_request(
            "invalidPort",
            "Target RDP port must be between 1 and 65535.",
        ));
    }
    let local_port = if bastion_server_id.is_none() {
        0
    } else if input.local_port != 0 && input.local_port < 1024 {
        return Err(AppError::bad_request(
            "invalidPort",
            "Local SSH tunnel port must be 0 (auto) or between 1024 and 65535.",
        ));
    } else {
        input.local_port
    };
    let username = validate_optional_rdp_text(input.username.as_deref(), "Username", 104)?;
    let domain = validate_optional_rdp_text(input.domain.as_deref(), "Domain", 128)?;
    let screen_mode = match input.screen_mode.trim().to_ascii_lowercase().as_str() {
        "" | "windowed" => "windowed".to_string(),
        "fullscreen" => "fullscreen".to_string(),
        _ => {
            return Err(AppError::bad_request(
                "invalidRdpDisplay",
                "Screen mode must be windowed or fullscreen.",
            ))
        }
    };
    if !(640..=7680).contains(&input.width) || !(480..=4320).contains(&input.height) {
        return Err(AppError::bad_request(
            "invalidRdpDisplay",
            "Display resolution must be between 640x480 and 7680x4320.",
        ));
    }
    Ok(ValidatedRdp {
        name,
        bastion_server_id,
        target_host,
        target_port: input.target_port,
        local_port,
        username,
        domain,
        screen_mode,
        width: input.width,
        height: input.height,
        admin_session: input.admin_session,
        clipboard: input.clipboard,
    })
}

fn map_rdp_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RdpProfile> {
    Ok(RdpProfile {
        id: r.get(0)?,
        name: r.get(1)?,
        bastion_server_id: r.get(2)?,
        target_host: r.get(3)?,
        target_port: u16::try_from(r.get::<_, i64>(4)?).unwrap_or(3389),
        local_port: u16::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
        username: r.get(6)?,
        domain: r.get(7)?,
        screen_mode: r.get(8)?,
        width: u16::try_from(r.get::<_, i64>(9)?).unwrap_or(1600),
        height: u16::try_from(r.get::<_, i64>(10)?).unwrap_or(900),
        admin_session: r.get::<_, i32>(11)? != 0,
        clipboard: r.get::<_, i32>(12)? != 0,
        created_at: r.get(13)?,
        updated_at: r.get(14)?,
    })
}

pub struct RdpStore {
    db_path: PathBuf,
}

impl RdpStore {
    pub fn open(db_path: impl AsRef<Path>) -> AppResult<Self> {
        let store = Self { db_path: db_path.as_ref().to_path_buf() };
        let conn = store.conn()?;
        ensure_rdp_schema(&conn)?;
        Ok(store)
    }

    fn conn(&self) -> AppResult<Connection> {
        crate::storage_v3::open_hardened_connection(&self.db_path)
    }

    pub fn list_profiles(&self, bastion_server_id: Option<&str>) -> AppResult<Vec<RdpProfile>> {
        let conn = self.conn()?;
        let mut out = Vec::new();
        if let Some(bid) = bastion_server_id {
            let mut stmt = conn.prepare(
                "SELECT id, name, bastion_server_id, target_host, target_port, local_port,
                        username, domain, screen_mode, width, height, admin_session, clipboard,
                        created_at, updated_at
                 FROM rdp_profiles WHERE bastion_server_id = ?1
                 ORDER BY name COLLATE NOCASE ASC, created_at ASC",
            )?;
            for row in stmt.query_map(params![bid], map_rdp_row)? {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, name, bastion_server_id, target_host, target_port, local_port,
                        username, domain, screen_mode, width, height, admin_session, clipboard,
                        created_at, updated_at
                 FROM rdp_profiles
                 ORDER BY name COLLATE NOCASE ASC, created_at ASC",
            )?;
            for row in stmt.query_map([], map_rdp_row)? {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn get_profile(&self, id: &str) -> AppResult<RdpProfile> {
        let conn = self.conn()?;
        conn.query_row(
            "SELECT id, name, bastion_server_id, target_host, target_port, local_port,
                    username, domain, screen_mode, width, height, admin_session, clipboard,
                    created_at, updated_at
             FROM rdp_profiles WHERE id = ?1",
            params![id],
            map_rdp_row,
        )
        .optional()?
        .ok_or_else(|| AppError::not_found("rdpProfileNotFound", "RDP profile not found."))
    }

    pub fn save_profile(&self, id: Option<&str>, input: RdpProfileInput) -> AppResult<RdpProfile> {
        let v = validate_rdp_input(input)?;
        let conn = self.conn()?;
        if let Some(ref sid) = v.bastion_server_id {
            let exists: Option<i32> = conn
                .query_row("SELECT 1 FROM servers WHERE id = ?1", params![sid], |r| r.get(0))
                .optional()?;
            if exists.is_none() {
                return Err(AppError::not_found("serverNotFound", "Selected SSH bastion server not found."));
            }
        }
        let now = Utc::now().to_rfc3339();
        let target_id = if let Some(existing_id) = id.map(str::trim).filter(|s| !s.is_empty()) {
            let updated = conn.execute(
                "UPDATE rdp_profiles
                 SET name=?1, bastion_server_id=?2, target_host=?3, target_port=?4, local_port=?5,
                     username=?6, domain=?7, screen_mode=?8, width=?9, height=?10,
                     admin_session=?11, clipboard=?12, updated_at=?13
                 WHERE id=?14",
                params![
                    v.name, v.bastion_server_id, v.target_host, i64::from(v.target_port),
                    i64::from(v.local_port), v.username, v.domain, v.screen_mode,
                    i64::from(v.width), i64::from(v.height), i32::from(v.admin_session),
                    i32::from(v.clipboard), now, existing_id
                ],
            )?;
            if updated == 0 {
                return Err(AppError::not_found("rdpProfileNotFound", "RDP profile not found."));
            }
            existing_id.to_string()
        } else {
            let new_id = Uuid::new_v4().to_string();
            conn.execute(
                "INSERT INTO rdp_profiles
                 (id, name, bastion_server_id, target_host, target_port, local_port,
                  username, domain, screen_mode, width, height, admin_session, clipboard,
                  created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    new_id, v.name, v.bastion_server_id, v.target_host, i64::from(v.target_port),
                    i64::from(v.local_port), v.username, v.domain, v.screen_mode,
                    i64::from(v.width), i64::from(v.height), i32::from(v.admin_session),
                    i32::from(v.clipboard), now, now
                ],
            )?;
            new_id
        };
        self.get_profile(&target_id)
    }

    pub fn delete_profile(&self, id: &str) -> AppResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM rdp_profiles WHERE id = ?1", params![id])?;
        Ok(deleted > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Store;

    fn sample_input(name: &str, bastion: Option<String>, host: &str) -> RdpProfileInput {
        RdpProfileInput {
            name: name.into(),
            bastion_server_id: bastion,
            target_host: host.into(),
            target_port: 3389,
            local_port: 0,
            username: Some("Administrator".into()),
            domain: Some("CORP".into()),
            screen_mode: "windowed".into(),
            width: 1600,
            height: 900,
            admin_session: false,
            clipboard: true,
        }
    }

    #[test]
    fn rdp_store_supports_unlimited_profiles_update_filter_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let rdp = RdpStore::open(&db).unwrap();
        let bastion = store.add_server("EU Bastion", "bastion-eu").unwrap();

        for i in 0..42 {
            let b = if i % 2 == 0 { Some(bastion.id.clone()) } else { None };
            rdp.save_profile(None, sample_input(&format!("Win-{i:02}"), b, "10.0.1.25")).unwrap();
        }
        assert_eq!(rdp.list_profiles(None).unwrap().len(), 42);
        let scoped = rdp.list_profiles(Some(&bastion.id)).unwrap();
        assert_eq!(scoped.len(), 21);

        let first = &scoped[0];
        let mut edit = sample_input("Win-Primary", Some(bastion.id.clone()), "127.0.0.1");
        edit.local_port = 13389;
        edit.screen_mode = "fullscreen".into();
        let updated = rdp.save_profile(Some(&first.id), edit).unwrap();
        assert_eq!(updated.name, "Win-Primary");
        assert_eq!(updated.local_port, 13389);
        assert_eq!(updated.screen_mode, "fullscreen");

        assert!(rdp.delete_profile(&first.id).unwrap());
        assert_eq!(rdp.list_profiles(None).unwrap().len(), 41);
    }

    #[test]
    fn rdp_store_blocks_directive_injection_invalid_host_ports_and_unknown_bastion() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let rdp = RdpStore::open(&db).unwrap();
        let bastion = store.add_server("Bastion", "bst-1").unwrap();

        let mut bad_user = sample_input("Inject", None, "10.0.1.25");
        bad_user.username = Some("ops\r\nredirectdrives:i:1".into());
        assert_eq!(rdp.save_profile(None, bad_user).unwrap_err().code, "invalidRdpField");

        let mut bad_domain = sample_input("InjectDom", None, "10.0.1.25");
        bad_domain.domain = Some("CORP\nShell".into());
        assert_eq!(rdp.save_profile(None, bad_domain).unwrap_err().code, "invalidRdpField");

        assert_eq!(rdp.save_profile(None, sample_input("BadHost", None, "10.0.0.1;rm")).unwrap_err().code, "invalidHost");

        let mut low_port = sample_input("LowPort", Some(bastion.id.clone()), "10.0.1.25");
        low_port.local_port = 80;
        assert_eq!(rdp.save_profile(None, low_port).unwrap_err().code, "invalidPort");

        let unknown_bastion = sample_input("Ghost", Some("missing-server-id".into()), "10.0.1.25");
        assert_eq!(rdp.save_profile(None, unknown_bastion).unwrap_err().code, "serverNotFound");
    }
}
