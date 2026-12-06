//! SQLite store for unlimited native RDP host profiles (OS-13 + v2 display/security/redirection).
//! Stores zero passwords or credentials; enforces strict field validation against .rdp directive injection.

pub use crate::rdp_types::{RdpProfile, RdpProfileInput};
use crate::error::{AppError, AppResult};
use crate::rdp_types::validate_rdp_input;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const RDP_SELECT_COLUMNS: &str = "id, name, bastion_server_id, target_host, target_port, local_port,
    username, domain, screen_mode, width, height,
    resize_mode, color_depth, scale_factor, auth_level, restricted_admin,
    admin_session, clipboard, audio_playback, microphone, printers, smartcards,
    keyboard_hook, drive_redirection, experience_profile, auto_reconnect,
    notes, identity_profile_id, created_at, updated_at";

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
            resize_mode TEXT NOT NULL DEFAULT 'dynamic',
            color_depth INTEGER NOT NULL DEFAULT 32,
            scale_factor INTEGER NOT NULL DEFAULT 0,
            auth_level INTEGER NOT NULL DEFAULT 2,
            restricted_admin INTEGER NOT NULL DEFAULT 0,
            admin_session INTEGER NOT NULL DEFAULT 0,
            clipboard INTEGER NOT NULL DEFAULT 1,
            audio_playback TEXT NOT NULL DEFAULT 'off',
            microphone INTEGER NOT NULL DEFAULT 0,
            printers INTEGER NOT NULL DEFAULT 0,
            smartcards INTEGER NOT NULL DEFAULT 0,
            keyboard_hook TEXT NOT NULL DEFAULT 'fullscreen',
            drive_redirection INTEGER NOT NULL DEFAULT 0,
            experience_profile TEXT NOT NULL DEFAULT 'auto',
            auto_reconnect INTEGER NOT NULL DEFAULT 0,
            notes TEXT,
            identity_profile_id TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_rdp_profiles_bastion
            ON rdp_profiles(bastion_server_id, created_at ASC);",
    )?;
    ensure_rdp_v2_columns(conn)?;
    Ok(())
}

fn ensure_rdp_v2_columns(conn: &Connection) -> AppResult<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(rdp_profiles)")?;
    let cols: HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .collect();
    for (col, ddl) in [
        ("resize_mode", "ALTER TABLE rdp_profiles ADD COLUMN resize_mode TEXT NOT NULL DEFAULT 'dynamic'"),
        ("color_depth", "ALTER TABLE rdp_profiles ADD COLUMN color_depth INTEGER NOT NULL DEFAULT 32"),
        ("scale_factor", "ALTER TABLE rdp_profiles ADD COLUMN scale_factor INTEGER NOT NULL DEFAULT 0"),
        ("auth_level", "ALTER TABLE rdp_profiles ADD COLUMN auth_level INTEGER NOT NULL DEFAULT 2"),
        ("restricted_admin", "ALTER TABLE rdp_profiles ADD COLUMN restricted_admin INTEGER NOT NULL DEFAULT 0"),
        ("audio_playback", "ALTER TABLE rdp_profiles ADD COLUMN audio_playback TEXT NOT NULL DEFAULT 'off'"),
        ("microphone", "ALTER TABLE rdp_profiles ADD COLUMN microphone INTEGER NOT NULL DEFAULT 0"),
        ("printers", "ALTER TABLE rdp_profiles ADD COLUMN printers INTEGER NOT NULL DEFAULT 0"),
        ("smartcards", "ALTER TABLE rdp_profiles ADD COLUMN smartcards INTEGER NOT NULL DEFAULT 0"),
        ("keyboard_hook", "ALTER TABLE rdp_profiles ADD COLUMN keyboard_hook TEXT NOT NULL DEFAULT 'fullscreen'"),
        ("drive_redirection", "ALTER TABLE rdp_profiles ADD COLUMN drive_redirection INTEGER NOT NULL DEFAULT 0"),
        ("experience_profile", "ALTER TABLE rdp_profiles ADD COLUMN experience_profile TEXT NOT NULL DEFAULT 'auto'"),
        ("auto_reconnect", "ALTER TABLE rdp_profiles ADD COLUMN auto_reconnect INTEGER NOT NULL DEFAULT 0"),
        ("notes", "ALTER TABLE rdp_profiles ADD COLUMN notes TEXT"),
        ("identity_profile_id", "ALTER TABLE rdp_profiles ADD COLUMN identity_profile_id TEXT"),
    ] {
        if !cols.contains(col) {
            conn.execute_batch(ddl)?;
        }
    }
    Ok(())
}

fn map_rdp_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RdpProfile> {
    let auth_raw = u8::try_from(r.get::<_, i64>(14).unwrap_or(2)).unwrap_or(2);
    Ok(RdpProfile {
        id: r.get(0)?,
        name: r.get(1)?,
        bastion_server_id: r.get(2)?,
        target_host: r.get(3)?,
        target_port: {
            let p = r.get::<_, i64>(4)?;
            if (1..=65535).contains(&p) { p as u16 } else { 3389 }
        },
        local_port: u16::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
        use_dedicated_loopback: false,
        dedicated_loopback_ip: None,
        username: r.get(6)?,
        domain: r.get(7)?,
        screen_mode: r.get(8)?,
        width: u16::try_from(r.get::<_, i64>(9)?).unwrap_or(1600),
        height: u16::try_from(r.get::<_, i64>(10)?).unwrap_or(900),
        resize_mode: r.get::<_, Option<String>>(11).ok().flatten().unwrap_or_else(|| "dynamic".into()),
        color_depth: u8::try_from(r.get::<_, i64>(12).unwrap_or(32)).unwrap_or(32),
        scale_factor: u16::try_from(r.get::<_, i64>(13).unwrap_or(0)).unwrap_or(0),
        auth_level: if auth_raw == 1 { 1 } else { 2 },
        restricted_admin: r.get::<_, i32>(15).unwrap_or(0) != 0,
        admin_session: r.get::<_, i32>(16)? != 0,
        clipboard: r.get::<_, i32>(17)? != 0,
        audio_playback: r.get::<_, Option<String>>(18).ok().flatten().unwrap_or_else(|| "off".into()),
        microphone: r.get::<_, i32>(19).unwrap_or(0) != 0,
        printers: r.get::<_, i32>(20).unwrap_or(0) != 0,
        smartcards: r.get::<_, i32>(21).unwrap_or(0) != 0,
        keyboard_hook: r.get::<_, Option<String>>(22).ok().flatten().unwrap_or_else(|| "fullscreen".into()),
        drive_redirection: r.get::<_, i32>(23).unwrap_or(0) != 0,
        experience_profile: r.get::<_, Option<String>>(24).ok().flatten().unwrap_or_else(|| "auto".into()),
        auto_reconnect: r.get::<_, i32>(25).unwrap_or(0) != 0,
        notes: r.get::<_, Option<String>>(26).ok().flatten(),
        identity_profile_id: r.get::<_, Option<String>>(27).ok().flatten(),
        created_at: r.get(28)?,
        updated_at: r.get(29)?,
    })
}

pub struct RdpStore {
    db_path: PathBuf,
}

impl RdpStore {
    pub fn open(db_path: impl AsRef<Path>) -> AppResult<Self> {
        let path = db_path.as_ref().to_path_buf();
        crate::storage_v4::ensure_v4_initialized(&path)?;
        let store = Self { db_path: path };
        let conn = store.conn()?;
        ensure_rdp_schema(&conn)?;
        Ok(store)
    }

    fn conn(&self) -> AppResult<crate::storage_backup::ManagedConn> {
        crate::storage_v3::open_hardened_connection(&self.db_path)
    }

    pub fn list_profiles(&self, bastion_server_id: Option<&str>) -> AppResult<Vec<RdpProfile>> {
        let conn = self.conn()?;
        let mut out = Vec::new();
        if let Some(bid) = bastion_server_id {
            let sql = format!("SELECT {RDP_SELECT_COLUMNS} FROM rdp_profiles WHERE bastion_server_id = ?1 ORDER BY name COLLATE NOCASE ASC, created_at ASC");
            let mut stmt = conn.prepare(&sql)?;
            for row in stmt.query_map(params![bid], map_rdp_row)? {
                out.push(row?);
            }
        } else {
            let sql = format!("SELECT {RDP_SELECT_COLUMNS} FROM rdp_profiles ORDER BY name COLLATE NOCASE ASC, created_at ASC");
            let mut stmt = conn.prepare(&sql)?;
            for row in stmt.query_map([], map_rdp_row)? {
                out.push(row?);
            }
        }
        let loopbacks = crate::rdp_credman::load_rdp_loopback_map_on(&conn, false).unwrap_or_default();
        for p in &mut out {
            if p.bastion_server_id.is_some() {
                if let Some(ip) = loopbacks.get(&p.id) {
                    p.use_dedicated_loopback = true;
                    p.dedicated_loopback_ip = Some(ip.clone());
                }
            }
        }
        Ok(out)
    }

    pub fn get_profile(&self, id: &str) -> AppResult<RdpProfile> {
        let conn = self.conn()?;
        let sql = format!("SELECT {RDP_SELECT_COLUMNS} FROM rdp_profiles WHERE id = ?1");
        let mut prof = conn
            .query_row(&sql, params![id], map_rdp_row)
            .optional()?
            .ok_or_else(|| AppError::not_found("rdpProfileNotFound", "RDP profile not found."))?;
        if prof.bastion_server_id.is_some() {
            if let Ok(map) = crate::rdp_credman::load_rdp_loopback_map_on(&conn, false) {
                if let Some(ip) = map.get(&prof.id) {
                    prof.use_dedicated_loopback = true;
                    prof.dedicated_loopback_ip = Some(ip.clone());
                }
            }
        }
        Ok(prof)
    }

    pub fn save_profile(&self, id: Option<&str>, input: RdpProfileInput) -> AppResult<RdpProfile> {
        Ok(self.save_profile_with_change(id, input)?.0)
    }

    /// Creates or updates an RDP profile atomically alongside its `asset_transports` binding.
    /// Returns `(profile, routing_or_identity_changed)` so callers can tear down active RDP sessions.
    pub fn save_profile_with_change(
        &self,
        id: Option<&str>,
        input: RdpProfileInput,
    ) -> AppResult<(RdpProfile, bool)> {
        let v = validate_rdp_input(input)?;
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some(ref sid) = v.bastion_server_id {
            let exists: Option<i32> = tx
                .query_row("SELECT 1 FROM servers WHERE id = ?1", params![sid], |r| r.get(0))
                .optional()?;
            if exists.is_none() {
                return Err(AppError::not_found("serverNotFound", "Selected SSH bastion server not found."));
            }
        }
        if let Some(ref ident_id) = v.identity_profile_id {
            let kind: Option<String> = tx
                .query_row("SELECT kind FROM identity_profiles WHERE id = ?1", params![ident_id], |r| r.get(0))
                .optional()?;
            if kind.as_deref() != Some("rdp") {
                return Err(AppError::bad_request("invalidIdentityProfile", "Selected identity profile does not exist or is not an RDP identity."));
            }
        }
        let now = Utc::now().to_rfc3339();
        let (target_id, cred_or_meta_changed) = if let Some(existing_id) = id.map(str::trim).filter(|s| !s.is_empty()) {
            let prev_sql = format!("SELECT {RDP_SELECT_COLUMNS} FROM rdp_profiles WHERE id = ?1");
            let prev = tx
                .query_row(&prev_sql, params![existing_id], map_rdp_row)
                .optional()?
                .ok_or_else(|| AppError::not_found("rdpProfileNotFound", "RDP profile not found."))?;
            tx.execute(
                "UPDATE rdp_profiles SET
                    name=?1, bastion_server_id=?2, target_host=?3, target_port=?4, local_port=?5,
                    username=?6, domain=?7, screen_mode=?8, width=?9, height=?10,
                    resize_mode=?11, color_depth=?12, scale_factor=?13, auth_level=?14, restricted_admin=?15,
                    admin_session=?16, clipboard=?17, audio_playback=?18, microphone=?19, printers=?20,
                    smartcards=?21, keyboard_hook=?22, drive_redirection=?23, experience_profile=?24,
                    auto_reconnect=?25, notes=?26, identity_profile_id=?27, updated_at=?28
                 WHERE id=?29",
                params![
                    v.name, v.bastion_server_id, v.target_host, i64::from(v.target_port), i64::from(v.local_port),
                    v.username, v.domain, v.screen_mode, i64::from(v.width), i64::from(v.height),
                    v.resize_mode, i64::from(v.color_depth), i64::from(v.scale_factor), i64::from(v.auth_level),
                    i32::from(v.restricted_admin), i32::from(v.admin_session), i32::from(v.clipboard),
                    v.audio_playback, i32::from(v.microphone), i32::from(v.printers), i32::from(v.smartcards),
                    v.keyboard_hook, i32::from(v.drive_redirection), v.experience_profile,
                    i32::from(v.auto_reconnect), v.notes, v.identity_profile_id, &now, existing_id
                ],
            )?;
            let extra_changed = prev.identity_profile_id != v.identity_profile_id
                || prev.username != v.username
                || prev.domain != v.domain;
            (existing_id.to_string(), extra_changed)
        } else {
            let new_id = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO rdp_profiles (
                    id, name, bastion_server_id, target_host, target_port, local_port,
                    username, domain, screen_mode, width, height,
                    resize_mode, color_depth, scale_factor, auth_level, restricted_admin,
                    admin_session, clipboard, audio_playback, microphone, printers, smartcards,
                    keyboard_hook, drive_redirection, experience_profile, auto_reconnect,
                    notes, identity_profile_id, created_at, updated_at
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30
                 )",
                params![
                    new_id, v.name, v.bastion_server_id, v.target_host, i64::from(v.target_port), i64::from(v.local_port),
                    v.username, v.domain, v.screen_mode, i64::from(v.width), i64::from(v.height),
                    v.resize_mode, i64::from(v.color_depth), i64::from(v.scale_factor), i64::from(v.auth_level),
                    i32::from(v.restricted_admin), i32::from(v.admin_session), i32::from(v.clipboard),
                    v.audio_playback, i32::from(v.microphone), i32::from(v.printers), i32::from(v.smartcards),
                    v.keyboard_hook, i32::from(v.drive_redirection), v.experience_profile,
                    i32::from(v.auto_reconnect), v.notes, v.identity_profile_id, &now, &now
                ],
            )?;
            (new_id, false)
        };
        let hash_changed = crate::asset_sync::sync_rdp_transport_on(
            &tx,
            &target_id,
            &v.name,
            &v.target_host,
            v.target_port,
            v.bastion_server_id.as_deref(),
            v.notes.as_deref(),
            &now,
        )?;
        let prev_ip = crate::rdp_credman::load_rdp_loopback_map_on(&tx, false)
            .ok()
            .and_then(|m| m.get(&target_id).cloned());
        let next_ip = crate::rdp_credman::set_rdp_loopback_preference_on(
            &tx,
            &target_id,
            v.bastion_server_id.is_some() && v.use_dedicated_loopback,
            v.preferred_loopback_ip.as_deref(),
        )?;
        let loopback_changed = prev_ip != next_ip;
        let sql = format!("SELECT {RDP_SELECT_COLUMNS} FROM rdp_profiles WHERE id = ?1");
        let mut saved = tx.query_row(&sql, params![&target_id], map_rdp_row)?;
        tx.commit()?;
        saved.use_dedicated_loopback = next_ip.is_some();
        saved.dedicated_loopback_ip = next_ip;
        Ok((saved, hash_changed || cred_or_meta_changed || loopback_changed))
    }

    pub fn delete_profile(&self, id: &str) -> AppResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let prior: Option<(String, i32)> = tx
            .query_row(
                "SELECT asset_id, is_primary FROM asset_transports WHERE rdp_profile_id = ?1 AND transport_kind = 'rdp'",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let deleted = tx.execute("DELETE FROM rdp_profiles WHERE id = ?1", params![id])?;
        if deleted > 0 {
            crate::rdp_credman::clear_rdp_loopback_on(&tx, id)?;
            if let Some((aid, was_primary)) = prior {
                if was_primary != 0 {
                    let now = Utc::now().to_rfc3339();
                    let _ = crate::asset_sync::ensure_primary_transport_on(&tx, &aid, "rdp", &now)?;
                }
            }
        }
        tx.commit()?;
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
            username: Some("Administrator".into()),
            domain: Some("CORP".into()),
            ..Default::default()
        }
    }

    #[test]
    fn rdp_store_supports_unlimited_profiles_v2_fields_and_delete() {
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
        edit.screen_mode = "multimon".into();
        edit.resize_mode = "smartSizing".into();
        edit.color_depth = 24;
        edit.scale_factor = 125;
        edit.auth_level = 1;
        edit.restricted_admin = true;
        edit.audio_playback = "local".into();
        edit.drive_redirection = true;
        edit.experience_profile = "lowBandwidth".into();
        edit.auto_reconnect = true;
        edit.notes = Some("xrdp dev box".into());
        let updated = rdp.save_profile(Some(&first.id), edit).unwrap();
        assert_eq!(updated.screen_mode, "multimon");
        assert_eq!(updated.auth_level, 1);
        assert!(updated.restricted_admin && updated.drive_redirection && updated.auto_reconnect);
        assert_eq!(updated.notes.as_deref(), Some("xrdp dev box"));

        assert!(rdp.delete_profile(&first.id).unwrap());
        assert_eq!(rdp.list_profiles(None).unwrap().len(), 41);
    }

    #[test]
    fn rdp_store_forbids_level_0_injection_invalid_host_ports_and_unknown_bastion() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let rdp = RdpStore::open(&db).unwrap();
        let bastion = store.add_server("Bastion", "bst-1").unwrap();

        let mut lvl0 = sample_input("Insecure", None, "10.0.1.25");
        lvl0.auth_level = 0;
        assert_eq!(rdp.save_profile(None, lvl0).unwrap_err().code, "invalidRdpSecurity");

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
