//! SQLite schema definitions, data models, input validation, and legacy profile migration.

use crate::error::{AppError, AppResult};
use crate::ssh_discovery::{validate_direct_config, DirectSshConfig};
use chrono::Utc;
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub const MAX_SERVERS: usize = 128;
pub const CURRENT_SCHEMA_VERSION: i32 = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerAccess {
    pub view: bool,
    pub guided_actions: bool,
    pub interactive_shell: bool,
}

impl Default for ServerAccess {
    fn default() -> Self {
        Self {
            view: true,
            guided_actions: false,
            interactive_shell: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedTarget {
    pub host_key: String,
    pub machine_id: String,
    pub account: String,
    pub endpoint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerProfile {
    pub id: String,
    pub display_name: String,
    pub alias: String,
    pub generation: i64,
    pub policy_revision: i64,
    pub access: ServerAccess,
    pub target: Option<VerifiedTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<DirectSshConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default)]
    pub ssh_options: crate::storage_v3::ServerSshOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionStatus {
    pub raw_metric_hours: i64,
    pub minute_aggregate_days: i64,
    pub operation_days: i64,
    pub cleanup_interval_minutes: i64,
    pub state: String,
    pub last_cleanup_at: Option<String>,
    pub raw_samples: i64,
    pub minute_buckets: i64,
    pub dropped_samples: i64,
    pub session_dropped_samples: i64,
    pub wal_reclaimed: bool,
    pub permanent_replay_markers: bool,
    pub remote_cleanup: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricMinute {
    pub boot_id: String,
    pub at: String,
    pub samples: i64,
    pub cpu: Option<f64>,
    pub cpu_samples: i64,
    pub memory: Option<f64>,
    pub memory_samples: i64,
    pub disk: Option<f64>,
    pub disk_samples: i64,
    pub uptime: Option<f64>,
    pub uptime_samples: i64,
}

pub fn schema_version(conn: &Connection) -> AppResult<i32> {
    Ok(conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?)
}

pub fn ensure_core_v1_to_v3_tables(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS servers (
            id TEXT PRIMARY KEY, display_name TEXT NOT NULL, alias TEXT NOT NULL COLLATE NOCASE UNIQUE,
            generation INTEGER NOT NULL DEFAULT 1, policy_revision INTEGER NOT NULL DEFAULT 1,
            access_view INTEGER NOT NULL DEFAULT 1, access_guided INTEGER NOT NULL DEFAULT 0,
            access_shell INTEGER NOT NULL DEFAULT 0, target_host_key TEXT, target_machine_id TEXT,
            target_account TEXT, target_endpoint TEXT, direct_host TEXT, direct_user TEXT,
            direct_port INTEGER, direct_identity_file TEXT, direct_proxy_jump TEXT, notes TEXT,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS operations (
            id TEXT PRIMARY KEY, plan_id TEXT NOT NULL UNIQUE, server_id TEXT NOT NULL,
            payload TEXT NOT NULL, status TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_operations_server ON operations(server_id, updated_at DESC);
        CREATE TABLE IF NOT EXISTS retired_changes (
            plan_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL UNIQUE,
            manifest_hash TEXT NOT NULL, binding_hash TEXT NOT NULL, retired_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS metric_rollups (
            server_id TEXT NOT NULL, generation INTEGER NOT NULL, boot_id TEXT NOT NULL,
            bucket_at TEXT NOT NULL, samples INTEGER NOT NULL, cpu REAL, cpu_samples INTEGER NOT NULL,
            memory REAL, memory_samples INTEGER NOT NULL, disk REAL, disk_samples INTEGER NOT NULL,
            uptime REAL, uptime_samples INTEGER NOT NULL,
            PRIMARY KEY (server_id, generation, boot_id, bucket_at)
        );
        CREATE INDEX IF NOT EXISTS idx_metric_rollups_bucket ON metric_rollups(bucket_at);
        CREATE TABLE IF NOT EXISTS server_tags (server_id TEXT PRIMARY KEY, tag TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS checks_config (server_id TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS tunnel_presets (
            id TEXT PRIMARY KEY, server_id TEXT NOT NULL, label TEXT NOT NULL,
            local_port INTEGER NOT NULL, remote_host TEXT NOT NULL, remote_port INTEGER NOT NULL,
            mode TEXT NOT NULL DEFAULT 'local', created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_tunnel_presets_server ON tunnel_presets(server_id, created_at ASC);
        CREATE TABLE IF NOT EXISTS app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )?;
    ensure_direct_columns(conn)?;
    crate::storage_v3::ensure_v3_columns(conn)?;
    crate::snippets::ensure_snippets_schema(conn)?;
    crate::identity_store::ensure_identity_schema(conn)?;
    crate::rdp_store::ensure_rdp_schema(conn)?;
    Ok(())
}

#[cfg(test)]
pub fn init_schema(conn: &Connection) -> AppResult<()> {
    let version = schema_version(conn)?;
    if version > CURRENT_SCHEMA_VERSION {
        return Err(AppError::conflict(
            "unsupportedSchemaVersion",
            format!(
                "Database schema version {version} is newer than this SSHBay build supports (v{CURRENT_SCHEMA_VERSION}). Upgrade SSHBay before opening this database."
            ),
        ));
    }
    ensure_core_v1_to_v3_tables(conn)?;
    crate::storage_v4::create_v4_asset_tables(conn)?;
    if version < CURRENT_SCHEMA_VERSION {
        conn.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)?;
        conn.execute(
            "INSERT OR REPLACE INTO app_meta (key, value) VALUES ('schema_migrated_at', ?1)",
            params![Utc::now().to_rfc3339()],
        )?;
    }
    Ok(())
}

fn ensure_direct_columns(conn: &Connection) -> AppResult<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(servers)")?;
    let cols: HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .collect();
    for (col, ddl) in [
        ("direct_host", "ALTER TABLE servers ADD COLUMN direct_host TEXT"),
        ("direct_user", "ALTER TABLE servers ADD COLUMN direct_user TEXT"),
        ("direct_port", "ALTER TABLE servers ADD COLUMN direct_port INTEGER"),
        ("direct_identity_file", "ALTER TABLE servers ADD COLUMN direct_identity_file TEXT"),
    ] {
        if !cols.contains(col) {
            conn.execute_batch(ddl)?;
        }
    }
    Ok(())
}

/// Imports profiles from the legacy .NET `events` table (`area = 'registry'`) once.
pub fn import_legacy_profiles_if_empty(conn: &Connection) -> AppResult<()> {
    let imported: Option<String> = conn
        .query_row("SELECT value FROM app_meta WHERE key = 'legacy_profiles_imported'", [], |r| r.get(0))
        .optional()?;
    if imported.is_some() {
        return Ok(());
    }
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM servers", [], |r| r.get(0))?;
    if count > 0 {
        conn.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('legacy_profiles_imported', '1')", [])?;
        return Ok(());
    }
    let has_events: bool = conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'", [], |_| Ok(true))
        .optional()?
        .unwrap_or(false);
    if !has_events {
        return Ok(());
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct LegacyAccess { view: bool, guided_actions: bool, interactive_shell: bool }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct LegacyTarget { host_key: String, machine_id: String, account: String, endpoint: String }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct LegacyProfile {
        id: String,
        display_name: String,
        alias: String,
        generation: i64,
        policy_revision: i64,
        access: LegacyAccess,
        target: Option<LegacyTarget>,
    }
    let mut stmt = conn.prepare("SELECT data FROM events WHERE area = 'registry' ORDER BY sequence ASC")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut latest: HashMap<String, LegacyProfile> = HashMap::new();
    for row in rows {
        let raw = row?;
        if let Ok(profile) = serde_json::from_str::<LegacyProfile>(&raw) {
            let clean_id = profile.id.trim().to_lowercase();
            let clean_alias = profile.alias.trim();
            if clean_id.is_empty()
                || clean_id.chars().any(is_unsafe_char)
                || !is_valid_legacy_alias(clean_alias)
            {
                continue;
            }
            latest.insert(clean_id, profile);
        }
    }
    let now = Utc::now().to_rfc3339();
    for (clean_id, p) in latest {
        let clean_alias = p.alias.trim();
        let clean_name = crate::asset_model::sanitize_legacy_display_name(&p.display_name, clean_alias);
        conn.execute(
            "INSERT OR IGNORE INTO servers
             (id, display_name, alias, generation, policy_revision, access_view, access_guided, access_shell,
              target_host_key, target_machine_id, target_account, target_endpoint, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)",
            params![
                clean_id,
                clean_name,
                clean_alias,
                p.generation.max(1),
                p.policy_revision.max(1),
                i32::from(p.access.view),
                i32::from(p.access.guided_actions),
                i32::from(p.access.interactive_shell),
                p.target.as_ref().map(|t| t.host_key.as_str()),
                p.target.as_ref().map(|t| t.machine_id.as_str()),
                p.target.as_ref().map(|t| t.account.as_str()),
                p.target.as_ref().map(|t| t.endpoint.as_str()),
                now,
            ],
        )?;
    }
    conn.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('legacy_profiles_imported', '1')", [])?;
    Ok(())
}

fn is_valid_legacy_alias(alias: &str) -> bool {
    static ALIAS_RE: OnceLock<Regex> = OnceLock::new();
    let re = ALIAS_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$").unwrap());
    re.is_match(alias)
}

pub fn map_server_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ServerProfile> {
    let target = match (
        r.get::<_, Option<String>>(8)?,
        r.get::<_, Option<String>>(9)?,
        r.get::<_, Option<String>>(10)?,
        r.get::<_, Option<String>>(11)?,
    ) {
        (Some(host_key), Some(machine_id), Some(account), Some(endpoint)) => Some(VerifiedTarget {
            host_key,
            machine_id,
            account,
            endpoint,
        }),
        _ => None,
    };
    let direct = match (
        r.get::<_, Option<String>>(12)?,
        r.get::<_, Option<String>>(13)?,
        r.get::<_, Option<i64>>(14)?,
    ) {
        (Some(host), Some(user), Some(port)) => u16::try_from(port).ok().filter(|p| *p > 0).map(|port| DirectSshConfig {
            host,
            user,
            port,
            identity_file: r.get::<_, Option<String>>(15).ok().flatten(),
            proxy_jump: r.get::<_, Option<String>>(16).ok().flatten(),
        }),
        _ => None,
    };
    Ok(ServerProfile {
        id: r.get(0)?,
        display_name: r.get(1)?,
        alias: r.get(2)?,
        generation: r.get(3)?,
        policy_revision: r.get(4)?,
        access: ServerAccess {
            view: r.get::<_, i32>(5)? != 0,
            guided_actions: r.get::<_, i32>(6)? != 0,
            interactive_shell: r.get::<_, i32>(7)? != 0,
        },
        target,
        direct,
        notes: r.get::<_, Option<String>>(17).ok().flatten(),
        ssh_options: crate::storage_v3::map_server_ssh_options(r),
    })
}

pub fn validate_direct_opt(direct: Option<DirectSshConfig>) -> AppResult<Option<DirectSshConfig>> {
    direct.map(|d| validate_direct_config(&d)).transpose()
}

pub fn validate_profile_input(display_name: &str, alias: &str) -> AppResult<(String, String)> {
    let name = display_name.trim();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(is_unsafe_char) {
        return Err(AppError::bad_request("invalidProfile", "Enter a server name between 1 and 80 safe characters."));
    }
    static ALIAS_RE: OnceLock<Regex> = OnceLock::new();
    let re = ALIAS_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$").unwrap());
    let alias = alias.trim();
    if !re.is_match(alias) {
        return Err(AppError::bad_request("invalidAlias", "Enter a single literal OpenSSH alias."));
    }
    Ok((name.to_string(), alias.to_string()))
}

fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Store;

    #[test]
    fn init_schema_sets_user_version_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        drop(store);
        let reopened = Store::open(&db).unwrap();
        assert_eq!(reopened.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn init_schema_upgrades_pre_v1_database_without_data_loss() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("legacy-v0.sqlite3");
        {
            let conn = Connection::open(&db).unwrap();
            init_schema(&conn).unwrap();
            conn.pragma_update(None, "user_version", 0).unwrap();
            conn.execute(
                "INSERT INTO servers (id, display_name, alias, generation, policy_revision, access_view, access_guided, access_shell, created_at, updated_at)
                 VALUES ('srv-pre', 'Legacy Node', 'legacy-01', 1, 1, 1, 0, 0, '2026-11-20T00:00:00Z', '2026-11-20T00:00:00Z')",
                [],
            ).unwrap();
            conn.execute("INSERT INTO server_tags (server_id, tag) VALUES ('srv-pre', 'Production')", []).unwrap();
            conn.execute("INSERT INTO checks_config (server_id, payload, updated_at) VALUES ('srv-pre', '{\"revision\":1,\"endpoints\":[],\"recovery\":[]}', '2026-11-20T00:00:00Z')", []).unwrap();
            conn.execute("INSERT INTO tunnel_presets (id, server_id, label, local_port, remote_host, remote_port, created_at) VALUES ('tp-1', 'srv-pre', 'DB', 15432, '127.0.0.1', 5432, '2026-11-20T00:00:00Z')", []).unwrap();
            conn.execute("INSERT INTO operations (id, plan_id, server_id, payload, status, updated_at) VALUES ('op-1', 'pl-1', 'srv-pre', '{}', 'succeeded', '2026-11-26T00:00:00Z')", []).unwrap();
            conn.execute("INSERT INTO metric_rollups (server_id, generation, boot_id, bucket_at, samples, cpu, cpu_samples, memory, memory_samples, disk, disk_samples, uptime, uptime_samples) VALUES ('srv-pre', 1, 'boot-0', '2026-11-26T08:00:00Z', 1, 14.0, 1, 40.0, 1, 35.0, 1, 600.0, 1)", []).unwrap();
        }
        let store = Store::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(store.list_servers().unwrap().len(), 1);
        assert_eq!(store.list_operations("srv-pre").unwrap().len(), 1);
        assert!(store.read_checks_json("srv-pre").unwrap().is_some());
        assert_eq!(store.read_metric_history("srv-pre", 1).unwrap().len(), 1);
    }

    #[test]
    fn init_schema_rejects_future_schema_version() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("future.sqlite3");
        {
            let conn = Connection::open(&db).unwrap();
            conn.pragma_update(None, "user_version", 99).unwrap();
        }
        let err = match Store::open(&db) {
            Err(e) => e,
            Ok(_) => panic!("expected unsupportedSchemaVersion error"),
        };
        assert_eq!(err.code, "unsupportedSchemaVersion");
    }

    #[test]
    fn additive_pro_tables_survive_open_source_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("roundtrip.sqlite3");
        let srv_id = {
            let store = Store::open(&db).unwrap();
            let srv = store.add_server("Fleet Node", "node-01").unwrap();
            store.record_metric_minute(&srv.id, 1, "boot-1", "2026-11-27T04:00:00Z", Some(22.0), Some(55.0), Some(41.0), Some(300.0)).unwrap();
            srv.id
        };
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE pro_alert_channels (id TEXT PRIMARY KEY, kind TEXT NOT NULL);
                 INSERT INTO pro_alert_channels VALUES ('ch-1', 'webhook');
                 CREATE TABLE pro_posture_audits (id TEXT PRIMARY KEY, server_id TEXT NOT NULL, score INTEGER NOT NULL);",
            ).unwrap();
            conn.execute("INSERT INTO pro_posture_audits VALUES ('aud-1', ?1, 96)", params![&srv_id]).unwrap();
        }
        let os_again = Store::open(&db).unwrap();
        os_again.run_retention_cleanup().unwrap();
        assert_eq!(os_again.list_servers().unwrap().len(), 1);
        let conn = Connection::open(&db).unwrap();
        let ch: String = conn.query_row("SELECT kind FROM pro_alert_channels WHERE id = 'ch-1'", [], |r| r.get(0)).unwrap();
        let score: i64 = conn.query_row("SELECT score FROM pro_posture_audits WHERE id = 'aud-1'", [], |r| r.get(0)).unwrap();
        assert_eq!((ch.as_str(), score), ("webhook", 96));
    }

    #[test]
    fn direct_ssh_profile_roundtrip_and_v1_upgrade_work() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v1-upgrade.sqlite3");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE servers (
                    id TEXT PRIMARY KEY, display_name TEXT NOT NULL, alias TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    generation INTEGER NOT NULL DEFAULT 1, policy_revision INTEGER NOT NULL DEFAULT 1,
                    access_view INTEGER NOT NULL DEFAULT 1, access_guided INTEGER NOT NULL DEFAULT 0,
                    access_shell INTEGER NOT NULL DEFAULT 0, target_host_key TEXT, target_machine_id TEXT,
                    target_account TEXT, target_endpoint TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                INSERT INTO servers (id, display_name, alias, created_at, updated_at)
                VALUES ('s1', 'Legacy Alias', 'prod-web-01', '2026-11-26T00:00:00Z', '2026-11-26T00:00:00Z');
                PRAGMA user_version = 1;",
            ).unwrap();
        }
        let store = Store::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let direct = store.add_server_with_direct(
            "Quick Node",
            "quick-203-0-113-10",
            Some(DirectSshConfig { host: "203.0.113.10".into(), user: "ops".into(), port: 2222, identity_file: Some("~/.ssh/id_ed25519".into()), proxy_jump: None }),
        ).unwrap();
        let loaded = store.get_server(&direct.id).unwrap();
        assert_eq!(loaded.direct.as_ref().unwrap().port, 2222);
        assert_eq!(store.list_servers().unwrap().len(), 2);
    }
}
