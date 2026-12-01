//! Durable SQLite storage operations (servers, operations, metric rollups, checks, retention).

pub use crate::ssh_discovery::DirectSshConfig;
pub use crate::storage_schema::{
    MetricMinute, RetentionStatus, ServerAccess, ServerProfile, VerifiedTarget,
};
use crate::acl::ensure_private_file;
use crate::error::{AppError, AppResult};
use crate::metrics_history::{build_retention, map_minute};
use crate::storage_schema::{
    import_legacy_profiles_if_empty, init_schema, map_server_row,
    validate_direct_opt, validate_profile_input, MAX_SERVERS,
};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> AppResult<Self> {
        let path = path.as_ref().to_path_buf();
        ensure_private_file(&path)?;
        let raw = path.to_string_lossy();
        for suffix in ["-wal", "-shm"] {
            ensure_private_file(Path::new(&format!("{raw}{suffix}")))?;
        }
        let store = Self { path };
        let conn = store.conn()?;
        init_schema(&conn)?;
        import_legacy_profiles_if_empty(&conn)?;
        Ok(store)
    }

    fn conn(&self) -> AppResult<Connection> {
        crate::storage_v3::open_hardened_connection(&self.path)
    }

    fn fetch_server_on(conn: &Connection, id: &str) -> AppResult<ServerProfile> {
        conn.query_row(
            "SELECT id, display_name, alias, generation, policy_revision,
                    access_view, access_guided, access_shell,
                    target_host_key, target_machine_id, target_account, target_endpoint,
                    direct_host, direct_user, direct_port, direct_identity_file,
                    direct_proxy_jump, notes
             FROM servers WHERE id = ?1",
            params![id],
            map_server_row,
        )
        .optional()?
        .ok_or_else(|| AppError::not_found("serverNotFound", "Server profile not found."))
    }

    pub fn list_servers(&self) -> AppResult<Vec<ServerProfile>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, display_name, alias, generation, policy_revision,
                    access_view, access_guided, access_shell,
                    target_host_key, target_machine_id, target_account, target_endpoint,
                    direct_host, direct_user, direct_port, direct_identity_file,
                    direct_proxy_jump, notes
             FROM servers ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], map_server_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_server(&self, id: &str) -> AppResult<ServerProfile> {
        let conn = self.conn()?;
        Self::fetch_server_on(&conn, id)
    }

    pub fn add_server(&self, display_name: &str, alias: &str) -> AppResult<ServerProfile> {
        self.add_server_with_direct(display_name, alias, None)
    }

    pub fn add_server_with_direct(
        &self,
        display_name: &str,
        alias: &str,
        direct: Option<DirectSshConfig>,
    ) -> AppResult<ServerProfile> {
        let (name, alias) = validate_profile_input(display_name, alias)?;
        let direct = validate_direct_opt(direct)?;
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM servers", [], |r| r.get(0))?;
        if count as usize >= MAX_SERVERS {
            return Err(AppError::conflict("profileLimit", "The maximum number of registered servers (128) has been reached."));
        }
        let dup: Option<String> = tx
            .query_row("SELECT id FROM servers WHERE lower(alias) = lower(?1)", params![&alias], |r| r.get(0))
            .optional()?;
        if dup.is_some() {
            return Err(AppError::conflict("duplicateAlias", "This OpenSSH alias is already registered."));
        }
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO servers (id, display_name, alias, generation, policy_revision,
              access_view, access_guided, access_shell,
              direct_host, direct_user, direct_port, direct_identity_file, direct_proxy_jump, created_at, updated_at)
             VALUES (?1, ?2, ?3, 1, 1, 1, 0, 0, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
            params![&id, &name, &alias, direct.as_ref().map(|d| d.host.as_str()), direct.as_ref().map(|d| d.user.as_str()), direct.as_ref().map(|d| i64::from(d.port)), direct.as_ref().and_then(|d| d.identity_file.as_deref()), direct.as_ref().and_then(|d| d.proxy_jump.as_deref()), &now],
        )?;
        tx.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('seeded_default', '1')", [])?;
        let created = Self::fetch_server_on(&tx, &id)?;
        tx.commit()?;
        Ok(created)
    }

    pub fn edit_server(&self, id: &str, generation: i64, display_name: &str, alias: &str) -> AppResult<(ServerProfile, bool)> {
        let current = self.get_server(id)?;
        self.edit_server_with_direct(id, generation, display_name, alias, current.direct)
    }

    pub fn edit_server_with_direct(
        &self,
        id: &str,
        generation: i64,
        display_name: &str,
        alias: &str,
        direct: Option<DirectSshConfig>,
    ) -> AppResult<(ServerProfile, bool)> {
        let (name, alias) = validate_profile_input(display_name, alias)?;
        let direct = validate_direct_opt(direct)?;
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current = Self::fetch_server_on(&tx, id)?;
        if current.generation != generation {
            return Err(AppError::conflict("staleGeneration", "The server profile has changed. Reload the server list."));
        }
        let dup: Option<String> = tx
            .query_row("SELECT id FROM servers WHERE lower(alias) = lower(?1) AND id != ?2", params![&alias, id], |r| r.get(0))
            .optional()?;
        if dup.is_some() {
            return Err(AppError::conflict("duplicateAlias", "This OpenSSH alias is already registered."));
        }
        let target_changed = current.alias != alias || current.direct != direct;
        let now = Utc::now().to_rfc3339();
        let rows = if target_changed {
            tx.execute(
                "UPDATE servers SET display_name=?1, alias=?2, generation=generation+1, policy_revision=policy_revision+1,
                 access_guided=0, access_shell=0,
                 target_host_key=NULL, target_machine_id=NULL, target_account=NULL, target_endpoint=NULL,
                 direct_host=?3, direct_user=?4, direct_port=?5, direct_identity_file=?6, direct_proxy_jump=?7, updated_at=?8
                 WHERE id=?9 AND generation=?10",
                params![&name, &alias, direct.as_ref().map(|d| d.host.as_str()), direct.as_ref().map(|d| d.user.as_str()), direct.as_ref().map(|d| i64::from(d.port)), direct.as_ref().and_then(|d| d.identity_file.as_deref()), direct.as_ref().and_then(|d| d.proxy_jump.as_deref()), &now, id, generation],
            )?
        } else {
            tx.execute("UPDATE servers SET display_name=?1, updated_at=?2 WHERE id=?3 AND generation=?4", params![&name, &now, id, generation])?
        };
        if rows != 1 {
            return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
        }
        let updated = Self::fetch_server_on(&tx, id)?;
        tx.commit()?;
        Ok((updated, target_changed))
    }

    pub fn set_access(&self, id: &str, generation: i64, policy_revision: i64, access: ServerAccess) -> AppResult<ServerProfile> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current = Self::fetch_server_on(&tx, id)?;
        if current.generation != generation {
            return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
        }
        if current.policy_revision != policy_revision {
            return Err(AppError::conflict("stalePolicy", "The access policy has changed. Reload the server profile."));
        }
        if current.access == access {
            return Ok(current);
        }
        let now = Utc::now().to_rfc3339();
        let rows = tx.execute(
            "UPDATE servers SET policy_revision=policy_revision+1, access_view=?1, access_guided=?2, access_shell=?3, updated_at=?4
             WHERE id=?5 AND generation=?6 AND policy_revision=?7",
            params![i32::from(access.view), i32::from(access.guided_actions), i32::from(access.interactive_shell), &now, id, generation, policy_revision],
        )?;
        if rows != 1 {
            return Err(AppError::conflict("stalePolicy", "The access policy has changed. Reload the server profile."));
        }
        let updated = Self::fetch_server_on(&tx, id)?;
        tx.commit()?;
        Ok(updated)
    }

    pub fn bind_or_check_target(&self, id: &str, target: &VerifiedTarget) -> AppResult<(ServerProfile, bool)> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current = Self::fetch_server_on(&tx, id)?;
        let now = Utc::now().to_rfc3339();
        if let Some(existing) = &current.target {
            if existing != target {
                tx.execute(
                    "UPDATE servers SET generation=generation+1, policy_revision=policy_revision+1,
                     access_guided=0, access_shell=0,
                     target_host_key=?1, target_machine_id=?2, target_account=?3, target_endpoint=?4,
                     updated_at=?5 WHERE id=?6 AND generation=?7",
                    params![&target.host_key, &target.machine_id, &target.account, &target.endpoint, &now, id, current.generation],
                )?;
                let updated = Self::fetch_server_on(&tx, id)?;
                tx.commit()?;
                return Ok((updated, true));
            }
            return Ok((current, false));
        }
        tx.execute(
            "UPDATE servers SET target_host_key=?1, target_machine_id=?2, target_account=?3, target_endpoint=?4,
             updated_at=?5 WHERE id=?6 AND target_host_key IS NULL",
            params![&target.host_key, &target.machine_id, &target.account, &target.endpoint, &now, id],
        )?;
        let updated = Self::fetch_server_on(&tx, id)?;
        tx.commit()?;
        Ok((updated, false))
    }

    pub fn delete_server(&self, id: &str, generation: i64) -> AppResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current = Self::fetch_server_on(&tx, id)?;
        if current.generation != generation {
            return Err(AppError::conflict("staleGeneration", "The server profile has changed. Reload the server list."));
        }
        tx.execute("DELETE FROM metric_rollups WHERE server_id = ?1", params![id])?;
        tx.execute("DELETE FROM checks_config WHERE server_id = ?1", params![id])?;
        tx.execute("DELETE FROM operations WHERE server_id = ?1", params![id])?;
        tx.execute("DELETE FROM server_tags WHERE server_id = ?1", params![id])?;
        tx.execute("DELETE FROM tunnel_presets WHERE server_id = ?1", params![id])?;
        tx.execute("DELETE FROM rdp_profiles WHERE bastion_server_id = ?1", params![id])?;
        let deleted = tx.execute("DELETE FROM servers WHERE id = ?1 AND generation = ?2", params![id, generation])?;
        if deleted != 1 {
            return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
        }
        tx.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('seeded_default', '1')", [])?;
        tx.commit()?;
        Ok(())
    }

    pub fn retire_change(&self, plan_id: &str, operation_id: &str, manifest_hash: &str, binding_hash: &str) -> AppResult<()> {
        let conn = self.conn()?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT OR IGNORE INTO retired_changes (plan_id, operation_id, manifest_hash, binding_hash, retired_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![plan_id, operation_id, manifest_hash, binding_hash, now],
        )?;
        Ok(())
    }

    pub fn save_operation(&self, id: &str, plan_id: &str, server_id: &str, status: &str, payload: &str) -> AppResult<()> {
        let conn = self.conn()?;
        let retired: Option<i32> = conn
            .query_row("SELECT 1 FROM retired_changes WHERE plan_id = ?1", params![plan_id], |r| r.get(0))
            .optional()?;
        if retired.is_some() {
            return Err(AppError::conflict("retiredChange", "Retired change identity cannot be reused."));
        }
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO operations (id, plan_id, server_id, payload, status, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET payload=excluded.payload, status=excluded.status, updated_at=excluded.updated_at",
            params![id, plan_id, server_id, payload, status, now],
        )?;
        Ok(())
    }

    pub fn list_operations(&self, server_id: &str) -> AppResult<Vec<String>> {
        self.list_all_operations(Some(server_id), 64)
    }

    pub fn list_all_operations(&self, server_id: Option<&str>, limit: usize) -> AppResult<Vec<String>> {
        let conn = self.conn()?;
        let cap = (limit.clamp(1, 2000)) as i64;
        let mut out = Vec::new();
        if let Some(sid) = server_id {
            let mut stmt = conn.prepare("SELECT payload FROM operations WHERE server_id = ?1 ORDER BY updated_at DESC LIMIT ?2")?;
            for r in stmt.query_map(params![sid, cap], |r| r.get::<_, String>(0))? { out.push(r?); }
        } else {
            let mut stmt = conn.prepare("SELECT payload FROM operations ORDER BY updated_at DESC LIMIT ?1")?;
            for r in stmt.query_map(params![cap], |r| r.get::<_, String>(0))? { out.push(r?); }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_metric_minute(
        &self,
        server_id: &str,
        generation: i64,
        boot_id: &str,
        bucket_at: &str,
        cpu: Option<f64>,
        memory: Option<f64>,
        disk: Option<f64>,
        uptime: Option<f64>,
    ) -> AppResult<()> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO metric_rollups
             (server_id, generation, boot_id, bucket_at, samples, cpu, cpu_samples, memory, memory_samples, disk, disk_samples, uptime, uptime_samples)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, CASE WHEN ?5 IS NULL THEN 0 ELSE 1 END,
                     ?6, CASE WHEN ?6 IS NULL THEN 0 ELSE 1 END,
                     ?7, CASE WHEN ?7 IS NULL THEN 0 ELSE 1 END,
                     ?8, CASE WHEN ?8 IS NULL THEN 0 ELSE 1 END)
             ON CONFLICT(server_id, generation, boot_id, bucket_at) DO UPDATE SET
                samples = samples + 1,
                cpu = CASE WHEN excluded.cpu IS NULL THEN cpu WHEN cpu IS NULL THEN excluded.cpu ELSE ((cpu * cpu_samples) + excluded.cpu) / (cpu_samples + 1) END,
                cpu_samples = cpu_samples + CASE WHEN excluded.cpu IS NULL THEN 0 ELSE 1 END,
                memory = CASE WHEN excluded.memory IS NULL THEN memory WHEN memory IS NULL THEN excluded.memory ELSE ((memory * memory_samples) + excluded.memory) / (memory_samples + 1) END,
                memory_samples = memory_samples + CASE WHEN excluded.memory IS NULL THEN 0 ELSE 1 END,
                disk = CASE WHEN excluded.disk IS NULL THEN disk WHEN disk IS NULL THEN excluded.disk ELSE ((disk * disk_samples) + excluded.disk) / (disk_samples + 1) END,
                disk_samples = disk_samples + CASE WHEN excluded.disk IS NULL THEN 0 ELSE 1 END,
                uptime = COALESCE(excluded.uptime, uptime),
                uptime_samples = uptime_samples + CASE WHEN excluded.uptime IS NULL THEN 0 ELSE 1 END",
            params![server_id, generation, boot_id, bucket_at, cpu, memory, disk, uptime],
        )?;
        Ok(())
    }

    pub fn read_metric_history(&self, server_id: &str, generation: i64) -> AppResult<Vec<MetricMinute>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT boot_id, bucket_at, samples, cpu, cpu_samples, memory, memory_samples,
                    disk, disk_samples, uptime, uptime_samples
             FROM metric_rollups WHERE server_id = ?1 AND generation = ?2 ORDER BY bucket_at DESC LIMIT 120",
        )?;
        let rows = stmt.query_map(params![server_id, generation], map_minute)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out.reverse();
        Ok(out)
    }

    pub fn read_metric_rollups_since(&self, server_id: &str, generation: i64, since_prefix: &str) -> AppResult<Vec<MetricMinute>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT boot_id, bucket_at, samples, cpu, cpu_samples, memory, memory_samples,
                    disk, disk_samples, uptime, uptime_samples
             FROM metric_rollups WHERE server_id = ?1 AND generation = ?2 AND bucket_at >= ?3
             ORDER BY bucket_at ASC LIMIT 150000",
        )?;
        let rows = stmt.query_map(params![server_id, generation, since_prefix], map_minute)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn read_checks_json(&self, server_id: &str) -> AppResult<Option<String>> {
        let conn = self.conn()?;
        Ok(conn
            .query_row("SELECT payload FROM checks_config WHERE server_id = ?1", params![server_id], |r| r.get(0))
            .optional()?)
    }

    pub fn save_checks_json(&self, server_id: &str, payload: &str) -> AppResult<()> {
        let conn = self.conn()?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO checks_config (server_id, payload, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(server_id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at",
            params![server_id, payload, now],
        )?;
        Ok(())
    }

    pub fn run_retention_cleanup(&self) -> AppResult<RetentionStatus> {
        self.run_retention_cleanup_days(7)
    }

    pub fn run_retention_cleanup_days(&self, metric_days: i64) -> AppResult<RetentionStatus> {
        let days = metric_days.clamp(7, 3650);
        let conn = self.conn()?;
        let cutoff_metrics = (Utc::now() - chrono::Duration::days(days)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let cutoff_ops = (Utc::now() - chrono::Duration::days(90)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        conn.execute("DELETE FROM metric_rollups WHERE bucket_at < ?1", params![cutoff_metrics])?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        conn.execute(
            "INSERT OR IGNORE INTO retired_changes (plan_id, operation_id, manifest_hash, binding_hash, retired_at)
             SELECT plan_id, id, '', '', ?2 FROM operations
             WHERE updated_at < ?1 AND status IN ('succeeded','failed','cancelled','invalidated')",
            params![cutoff_ops, &now],
        )?;
        conn.execute(
            "DELETE FROM operations WHERE updated_at < ?1 AND status IN ('succeeded','failed','cancelled','invalidated')",
            params![cutoff_ops],
        )?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        let buckets: i64 = conn.query_row("SELECT COUNT(*) FROM metric_rollups", [], |r| r.get(0))?;
        conn.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('last_cleanup_at', ?1)", params![&now])?;
        Ok(build_retention(days, buckets, Some(now)))
    }

    pub fn retention_status(&self) -> AppResult<RetentionStatus> {
        self.retention_status_days(7)
    }

    pub fn retention_status_days(&self, metric_days: i64) -> AppResult<RetentionStatus> {
        let days = metric_days.clamp(7, 3650);
        let conn = self.conn()?;
        let buckets: i64 = conn.query_row("SELECT COUNT(*) FROM metric_rollups", [], |r| r.get(0))?;
        let last: Option<String> = conn
            .query_row("SELECT value FROM app_meta WHERE key = 'last_cleanup_at'", [], |r| r.get(0))
            .optional()?;
        Ok(build_retention(days, buckets, last))
    }

    pub fn schema_version(&self) -> AppResult<i32> {
        let conn = self.conn()?;
        crate::storage_schema::schema_version(&conn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crud_access_delete_and_legacy_import_work() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE events (sequence INTEGER PRIMARY KEY, area TEXT, stream_id TEXT, kind TEXT, data TEXT, occurred_at TEXT);
                 CREATE TABLE metric_minutes(target TEXT NOT NULL,boot TEXT NOT NULL,at INTEGER NOT NULL,samples INTEGER NOT NULL,
                   cpu REAL NOT NULL,cpu_count INTEGER NOT NULL,memory REAL NOT NULL,memory_count INTEGER NOT NULL,
                   disk REAL NOT NULL,disk_count INTEGER NOT NULL,uptime REAL NOT NULL,uptime_count INTEGER NOT NULL,PRIMARY KEY(target,boot,at));",
            )
            .unwrap();
            let legacy = r#"{"Id":"10000000-0000-4000-8000-000000000001","DisplayName":"Primary VPS","Alias":"prod-web-01","Generation":2,"PolicyRevision":3,"Access":{"View":true,"GuidedActions":true,"InteractiveShell":true},"Target":null}"#;
            conn.execute("INSERT INTO events (area, stream_id, kind, data, occurred_at) VALUES ('registry','10000000-0000-4000-8000-000000000001','accessChanged',?1,'2026-11-25T10:00:00Z')", params![legacy]).unwrap();
        }
        let store = Store::open(&db).unwrap();
        let servers = store.list_servers().unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].alias, "prod-web-01");
        assert!(servers[0].access.guided_actions);
        assert_eq!(servers[0].generation, 2);

        // Verify metric_rollups works cleanly alongside legacy .NET metric_minutes table.
        store
            .record_metric_minute(&servers[0].id, 2, "boot-1", "2026-11-26T08:00:00Z", Some(12.5), Some(41.0), Some(38.0), Some(1200.0))
            .unwrap();
        let hist = store.read_metric_history(&servers[0].id, 2).unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].boot_id, "boot-1");
        assert!(store.run_retention_cleanup().unwrap().minute_buckets >= 0);

        let added = store.add_server("Staging VPS", "vps-staging").unwrap();
        assert!(store.add_server("Dup", "VPS-STAGING").is_err());
        let (renamed, changed) = store.edit_server(&added.id, 1, "Staging EU", "vps-staging").unwrap();
        assert!(!changed && renamed.display_name == "Staging EU");
        let (realiased, changed) = store.edit_server(&added.id, 1, "Staging EU", "vps-eu").unwrap();
        assert!(changed && realiased.generation == 2);
        store.delete_server(&added.id, 2).unwrap();
        assert_eq!(store.list_servers().unwrap().len(), 1);
    }

    #[test]
    fn fresh_database_starts_empty_without_seeded_server() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("fresh.sqlite3");
        let store = Store::open(&db).unwrap();
        assert!(store.list_servers().unwrap().is_empty());
    }
}
