//! Reusable local Zero-Secret Identity Profiles (`ssh` and `rdp`) in SQLite.
//! Never stores passwords, passphrases, or private key contents.

use crate::error::{AppError, AppResult};
use crate::ssh_discovery_include::is_safe_local_ssh_path;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub const MAX_IDENTITY_PROFILES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityProfile {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub identity_file: Option<String>,
    pub key_fingerprint: Option<String>,
    pub auth_mode: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityProfileInput {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub identity_file: Option<String>,
    #[serde(default)]
    pub key_fingerprint: Option<String>,
    #[serde(default)]
    pub auth_mode: Option<String>,
}

pub fn ensure_identity_schema(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS identity_profiles (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            username TEXT,
            domain TEXT,
            identity_file TEXT,
            key_fingerprint TEXT,
            auth_mode TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_identity_profiles_kind_name
            ON identity_profiles(kind, name COLLATE NOCASE);",
    )?;
    Ok(())
}

fn has_disallowed_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

fn contains_private_key_block(s: &str) -> bool {
    let upper = s.to_ascii_uppercase();
    (upper.contains("-----BEGIN") && upper.contains("PRIVATE KEY"))
        || upper.contains("PUTTY-USER-KEY-FILE-")
}

fn validate_opt_field(raw: Option<&str>, label: &str, max_len: usize) -> AppResult<Option<String>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) => {
            if contains_private_key_block(v) {
                return Err(AppError::bad_request(
                    "secretRejected",
                    "Identity profiles are zero-secret and cannot store private key material.",
                ));
            }
            if v.chars().count() > max_len || v.chars().any(has_disallowed_char) {
                return Err(AppError::bad_request(
                    "invalidIdentityProfile",
                    format!("{label} must be 1 to {max_len} safe single-line characters."),
                ));
            }
            Ok(Some(v.to_string()))
        }
    }
}

struct ValidatedIdentity {
    name: String,
    kind: String,
    username: Option<String>,
    domain: Option<String>,
    identity_file: Option<String>,
    key_fingerprint: Option<String>,
    auth_mode: String,
}

fn validate_input(input: IdentityProfileInput) -> AppResult<ValidatedIdentity> {
    let name = validate_opt_field(Some(&input.name), "Identity profile name", 80)?
        .ok_or_else(|| AppError::bad_request("invalidIdentityProfile", "Enter an identity profile name."))?;
    let kind = match input.kind.trim().to_ascii_lowercase().as_str() {
        "ssh" => "ssh".to_string(),
        "rdp" => "rdp".to_string(),
        _ => {
            return Err(AppError::bad_request(
                "invalidIdentityProfile",
                "Identity profile kind must be ssh or rdp.",
            ))
        }
    };
    let username = validate_opt_field(input.username.as_deref(), "Username", 104)?;
    let domain = if kind == "rdp" {
        validate_opt_field(input.domain.as_deref(), "Domain", 128)?
    } else {
        None
    };
    let identity_file = if kind == "ssh" {
        match validate_opt_field(input.identity_file.as_deref(), "Identity file", 260)? {
            Some(path) => {
                if !is_safe_local_ssh_path(&path) {
                    return Err(AppError::bad_request(
                        "invalidIdentityFile",
                        "Identity file must be a safe local path (UNC/network paths and '..' are blocked).",
                    ));
                }
                Some(path)
            }
            None => None,
        }
    } else {
        None
    };
    let key_fingerprint = if kind == "ssh" {
        validate_opt_field(input.key_fingerprint.as_deref(), "Public key fingerprint", 128)?
    } else {
        None
    };
    let raw_mode = input.auth_mode.as_deref().unwrap_or("").trim();
    let auth_mode = if kind == "ssh" {
        match raw_mode {
            "" | "agent" => "agent".to_string(),
            "keyFile" => "keyFile".to_string(),
            "openSshDefault" => "openSshDefault".to_string(),
            _ => {
                return Err(AppError::bad_request(
                    "invalidIdentityProfile",
                    "SSH auth mode must be agent, keyFile, or openSshDefault.",
                ))
            }
        }
    } else {
        match raw_mode {
            "" | "credssp" => "credssp".to_string(),
            "restrictedAdmin" => "restrictedAdmin".to_string(),
            "smartcard" => "smartcard".to_string(),
            _ => {
                return Err(AppError::bad_request(
                    "invalidIdentityProfile",
                    "RDP auth mode must be credssp, restrictedAdmin, or smartcard.",
                ))
            }
        }
    };
    Ok(ValidatedIdentity {
        name,
        kind,
        username,
        domain,
        identity_file,
        key_fingerprint,
        auth_mode,
    })
}

fn map_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<IdentityProfile> {
    Ok(IdentityProfile {
        id: r.get(0)?,
        name: r.get(1)?,
        kind: r.get(2)?,
        username: r.get(3)?,
        domain: r.get(4)?,
        identity_file: r.get(5)?,
        key_fingerprint: r.get(6)?,
        auth_mode: r.get(7)?,
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
    })
}

pub struct IdentityStore {
    db_path: PathBuf,
}

impl IdentityStore {
    pub fn open(db_path: impl AsRef<Path>) -> AppResult<Self> {
        let store = Self { db_path: db_path.as_ref().to_path_buf() };
        let conn = store.conn()?;
        ensure_identity_schema(&conn)?;
        Ok(store)
    }

    fn conn(&self) -> AppResult<Connection> {
        crate::storage_v3::open_hardened_connection(&self.db_path)
    }

    pub fn list(&self, kind: Option<&str>) -> AppResult<Vec<IdentityProfile>> {
        let conn = self.conn()?;
        let mut out = Vec::new();
        if let Some(k) = kind.map(str::trim).filter(|s| !s.is_empty()) {
            let mut stmt = conn.prepare(
                "SELECT id, name, kind, username, domain, identity_file, key_fingerprint, auth_mode, created_at, updated_at
                 FROM identity_profiles WHERE kind = ?1 ORDER BY name COLLATE NOCASE ASC",
            )?;
            for row in stmt.query_map(params![k], map_row)? {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, name, kind, username, domain, identity_file, key_fingerprint, auth_mode, created_at, updated_at
                 FROM identity_profiles ORDER BY kind ASC, name COLLATE NOCASE ASC",
            )?;
            for row in stmt.query_map([], map_row)? {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn get(&self, id: &str) -> AppResult<IdentityProfile> {
        let conn = self.conn()?;
        conn.query_row(
            "SELECT id, name, kind, username, domain, identity_file, key_fingerprint, auth_mode, created_at, updated_at
             FROM identity_profiles WHERE id = ?1",
            params![id],
            map_row,
        )
        .optional()?
        .ok_or_else(|| AppError::not_found("identityNotFound", "Identity profile not found."))
    }

    pub fn find_by_name(&self, kind: &str, name: &str) -> AppResult<Option<IdentityProfile>> {
        let conn = self.conn()?;
        Ok(conn
            .query_row(
                "SELECT id, name, kind, username, domain, identity_file, key_fingerprint, auth_mode, created_at, updated_at
                 FROM identity_profiles WHERE kind = ?1 AND lower(name) = lower(?2)",
                params![kind, name.trim()],
                map_row,
            )
            .optional()?)
    }

    pub fn save(&self, id: Option<&str>, input: IdentityProfileInput) -> AppResult<IdentityProfile> {
        let v = validate_input(input)?;
        let conn = self.conn()?;
        let now = Utc::now().to_rfc3339();
        let target_id = if let Some(existing_id) = id.map(str::trim).filter(|s| !s.is_empty()) {
            let dup: Option<String> = conn
                .query_row(
                    "SELECT id FROM identity_profiles WHERE kind = ?1 AND lower(name) = lower(?2) AND id != ?3",
                    params![&v.kind, &v.name, existing_id],
                    |r| r.get(0),
                )
                .optional()?;
            if dup.is_some() {
                return Err(AppError::conflict("duplicateIdentity", "An identity profile with this name already exists."));
            }
            let updated = conn.execute(
                "UPDATE identity_profiles
                 SET name=?1, kind=?2, username=?3, domain=?4, identity_file=?5, key_fingerprint=?6, auth_mode=?7, updated_at=?8
                 WHERE id=?9",
                params![v.name, v.kind, v.username, v.domain, v.identity_file, v.key_fingerprint, v.auth_mode, now, existing_id],
            )?;
            if updated == 0 {
                return Err(AppError::not_found("identityNotFound", "Identity profile not found."));
            }
            existing_id.to_string()
        } else {
            let count: i64 = conn.query_row("SELECT COUNT(*) FROM identity_profiles", [], |r| r.get(0))?;
            if count as usize >= MAX_IDENTITY_PROFILES {
                return Err(AppError::conflict("identityLimit", "Maximum number of identity profiles (128) reached."));
            }
            let dup: Option<String> = conn
                .query_row(
                    "SELECT id FROM identity_profiles WHERE kind = ?1 AND lower(name) = lower(?2)",
                    params![&v.kind, &v.name],
                    |r| r.get(0),
                )
                .optional()?;
            if dup.is_some() {
                return Err(AppError::conflict("duplicateIdentity", "An identity profile with this name already exists."));
            }
            let new_id = Uuid::new_v4().to_string();
            conn.execute(
                "INSERT INTO identity_profiles
                 (id, name, kind, username, domain, identity_file, key_fingerprint, auth_mode, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![new_id, v.name, v.kind, v.username, v.domain, v.identity_file, v.key_fingerprint, v.auth_mode, now],
            )?;
            new_id
        };
        self.get(&target_id)
    }

    pub fn delete(&self, id: &str) -> AppResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        let _ = tx.execute("UPDATE servers SET identity_profile_id = NULL WHERE identity_profile_id = ?1", params![id]);
        let _ = tx.execute("UPDATE rdp_profiles SET identity_profile_id = NULL WHERE identity_profile_id = ?1", params![id]);
        let deleted = tx.execute("DELETE FROM identity_profiles WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(deleted > 0)
    }
}

pub fn apply_ssh_identity(
    db_path: &Path,
    profile: &crate::storage_schema::ServerProfile,
) -> (Option<crate::ssh_discovery::DirectSshConfig>, Option<String>, Option<String>) {
    let mut direct_eff = profile.direct.clone();
    let mut id_override = None;
    let mut user_override = None;
    if let Some(ref id_ref) = profile.ssh_options.identity_profile_id {
        if let Ok(store) = IdentityStore::open(db_path) {
            if let Ok(ident) = store.get(id_ref) {
                if ident.kind == "ssh" {
                    if let Some(ref mut d) = direct_eff {
                        if d.identity_file.is_none() {
                            d.identity_file = ident.identity_file.clone();
                        }
                    } else {
                        id_override = ident.identity_file.clone();
                        if let Some(u) = ident.username.filter(|u| crate::ssh::is_valid_account(u)) {
                            user_override = Some(u);
                        }
                    }
                }
            }
        }
    }
    (direct_eff, id_override, user_override)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Store;

    #[test]
    fn identity_profiles_crud_validation_and_secret_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let _store = Store::open(&db).unwrap();
        let ids = IdentityStore::open(&db).unwrap();

        let ssh_id = ids
            .save(
                None,
                IdentityProfileInput {
                    name: "Ops Ed25519".into(),
                    kind: "ssh".into(),
                    username: Some("ops".into()),
                    domain: None,
                    identity_file: Some("~/.ssh/id_ed25519".into()),
                    key_fingerprint: Some("SHA256:abc123".into()),
                    auth_mode: Some("keyFile".into()),
                },
            )
            .unwrap();
        assert_eq!(ssh_id.kind, "ssh");
        assert_eq!(ssh_id.auth_mode, "keyFile");

        let rdp_id = ids
            .save(
                None,
                IdentityProfileInput {
                    name: "CORP Admin".into(),
                    kind: "rdp".into(),
                    username: Some("Administrator".into()),
                    domain: Some("CORP".into()),
                    identity_file: None,
                    key_fingerprint: None,
                    auth_mode: Some("restrictedAdmin".into()),
                },
            )
            .unwrap();
        assert_eq!(rdp_id.domain.as_deref(), Some("CORP"));
        assert_eq!(ids.list(Some("ssh")).unwrap().len(), 1);
        assert_eq!(ids.list(Some("rdp")).unwrap().len(), 1);
        assert_eq!(ids.list(None).unwrap().len(), 2);

        let pem = concat!("-----BEGIN ", "OPENSSH ", "PRIVATE KEY-----");
        let err = ids
            .save(
                None,
                IdentityProfileInput {
                    name: "Leaked".into(),
                    kind: "ssh".into(),
                    username: Some(pem.into()),
                    domain: None,
                    identity_file: None,
                    key_fingerprint: None,
                    auth_mode: None,
                },
            )
            .unwrap_err();
        assert_eq!(err.code, "secretRejected");

        assert!(ids.delete(&ssh_id.id).unwrap());
        assert_eq!(ids.list(Some("ssh")).unwrap().len(), 0);
    }
}
