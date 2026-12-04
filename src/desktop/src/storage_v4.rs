//! Controlled SQLite Schema v4 initialization, every-open schema gate, 1:1 non-merging migration,
//! unlinked-profile reconciliation, and composite `CollectorFence` verification (ADR-008).

use crate::acl::{check_regular_file, ensure_private_file};
use crate::asset_model::{
    compute_rdp_target_hash_on, compute_ssh_target_hash_on, sanitize_legacy_display_name,
};
use crate::asset_sync::ensure_primary_transport_on;
pub use crate::collector_fence::{
    capture_ssh_collector_fence, capture_ssh_collector_fence_on, record_metric_minute_fenced,
    save_checks_json_fenced, update_transport_capabilities_fenced, verify_collector_fence,
    verify_collector_fence_on, CollectorFence,
};
use crate::error::{AppError, AppResult};
use crate::storage_backup::{
    acquire_db_read_permit, create_verified_vacuum_backup, is_fail_mid_migration_step3,
    prepare_db_parent_dir, sidecar_path, verify_backup_free_space, ManagedConn,
};
pub use crate::storage_barrier::{disable_ckpt_on_close, peek_sqlite_user_version_non_mutating};
use crate::storage_schema::{
    ensure_core_v1_to_v3_tables, import_legacy_profiles_if_empty, map_server_row, schema_version,
    CURRENT_SCHEMA_VERSION,
};
use crate::storage_v3::SERVER_SELECT_COLUMNS;
use chrono::Utc;
use rusqlite::{config::DbConfig, params, Connection, OpenFlags, TransactionBehavior};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

fn unsupported_version_err(version: i32) -> AppError {
    AppError::conflict(
        "unsupportedSchemaVersion",
        format!(
            "Database schema version {version} is newer than this SSHBay build supports (v{CURRENT_SCHEMA_VERSION}). Upgrade SSHBay before opening this database."
        ),
    )
}

pub fn apply_non_mutating_pragmas(conn: &Connection) -> AppResult<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA synchronous = FULL;
         PRAGMA secure_delete = ON;
         PRAGMA foreign_keys = ON;",
    )?;
    Ok(())
}

pub fn ensure_wal_mode(conn: &Connection) -> AppResult<()> {
    let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))?;
    Ok(())
}

pub fn check_supported_version_non_mutating(conn: &Connection) -> AppResult<i32> {
    let version = schema_version(conn)?;
    if version > CURRENT_SCHEMA_VERSION {
        return Err(unsupported_version_err(version));
    }
    Ok(version)
}

/// Every non-`Store::open` hardened SQLite opener: acquires a maintenance-barrier read permit,
/// omits `SQLITE_OPEN_CREATE` (never creating 0-byte files), inspects `PRAGMA user_version`
/// prior to `PRAGMA journal_mode = WAL`, and fails closed on `< 4` or `> 4`.
pub fn open_hardened_connection_v4(db_path: &Path) -> AppResult<ManagedConn> {
    let permit = acquire_db_read_permit(db_path)?;
    check_regular_file(db_path)?;
    if let Some(version) = peek_sqlite_user_version_non_mutating(db_path)? {
        if version > CURRENT_SCHEMA_VERSION {
            return Err(unsupported_version_err(version));
        }
        if version < CURRENT_SCHEMA_VERSION {
            return Err(AppError::conflict(
                "unmigratedSchemaVersion",
                format!(
                    "Database schema version {version} has not been migrated to v{CURRENT_SCHEMA_VERSION}. Open via Store::open first."
                ),
            ));
        }
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    disable_ckpt_on_close(&conn);
    apply_non_mutating_pragmas(&conn)?;
    let version = check_supported_version_non_mutating(&conn)?;
    if version < CURRENT_SCHEMA_VERSION {
        drop(conn);
        return Err(AppError::conflict(
            "unmigratedSchemaVersion",
            format!(
                "Database schema version {version} has not been migrated to v{CURRENT_SCHEMA_VERSION}. Open via Store::open first."
            ),
        ));
    }
    let _ = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false);
    ensure_wal_mode(&conn)?;
    ensure_private_sidecars(db_path)?;
    Ok(ManagedConn::new(conn, permit))
}

/// Shared every-open entry gate for `RdpStore::open`, `WorkspacePrefs::open`, `IdentityStore::open`,
/// and companion extension stores: acquires the maintenance barrier first, inspects `user_version`
/// without mutating page 1, WAL sidecars, or ACLs, fails closed on `> 4`, and delegates `< 4` or
/// missing-file creation to `Store::open`.
pub fn ensure_v4_initialized(db_path: &Path) -> AppResult<()> {
    let needs_store_open = {
        let _permit = acquire_db_read_permit(db_path)?;
        check_regular_file(db_path)?;
        if std::fs::symlink_metadata(db_path).is_err() {
            true
        } else if let Some(ver) = peek_sqlite_user_version_non_mutating(db_path)? {
            if ver > CURRENT_SCHEMA_VERSION {
                return Err(unsupported_version_err(ver));
            }
            let _ = prepare_db_parent_dir(db_path)?;
            ver < CURRENT_SCHEMA_VERSION
        } else {
            let pre = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            disable_ckpt_on_close(&pre);
            apply_non_mutating_pragmas(&pre)?;
            let ver = check_supported_version_non_mutating(&pre)?;
            drop(pre);
            let _ = prepare_db_parent_dir(db_path)?;
            ver < CURRENT_SCHEMA_VERSION
        }
    };
    if needs_store_open {
        let _ = crate::storage::Store::open(db_path)?;
    }
    Ok(())
}

fn ensure_private_sidecars(db_path: &Path) -> AppResult<()> {
    for suffix in ["-wal", "-shm"] {
        let side = sidecar_path(db_path, suffix);
        if std::fs::symlink_metadata(&side).is_ok() {
            check_regular_file(&side)?;
            ensure_private_file(&side)?;
        }
    }
    Ok(())
}

fn cleanup_fresh_zero_byte_db(db_path: &Path) {
    if std::fs::symlink_metadata(db_path).is_ok_and(|m| m.is_file() && m.len() == 0) {
        let _ = std::fs::remove_file(db_path);
        for suffix in ["-wal", "-shm", "-journal"] {
            let side = sidecar_path(db_path, suffix);
            if std::fs::symlink_metadata(&side).is_ok_and(|m| m.is_file() && m.len() == 0) {
                let _ = std::fs::remove_file(&side);
            }
        }
    }
}

/// Opens or atomically migrates `db_path` to Schema v4 per ADR-008 Steps 1-3.
pub fn open_store_v4(db_path: &Path) -> AppResult<()> {
    let permit = acquire_db_read_permit(db_path)?;
    check_regular_file(db_path)?;
    let existed_before = std::fs::symlink_metadata(db_path).is_ok();
    let (raw_conn, parent_dir) = if existed_before {
        if let Some(ver) = peek_sqlite_user_version_non_mutating(db_path)? {
            if ver > CURRENT_SCHEMA_VERSION {
                return Err(unsupported_version_err(ver));
            }
        }
        let c = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        disable_ckpt_on_close(&c);
        apply_non_mutating_pragmas(&c)?;
        let _ = check_supported_version_non_mutating(&c)?;
        let _ = c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false);
        let p = prepare_db_parent_dir(db_path)?;
        ensure_private_file(db_path)?;
        ensure_private_sidecars(db_path)?;
        (c, p)
    } else {
        let p = prepare_db_parent_dir(db_path)?;
        let c = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        if let Err(err) = ensure_private_file(db_path).and_then(|()| apply_non_mutating_pragmas(&c)) {
            drop(c);
            cleanup_fresh_zero_byte_db(db_path);
            return Err(err);
        }
        (c, p)
    };
    let mut conn_mig = ManagedConn::new(raw_conn, permit);

    let mut created_bak: Option<PathBuf> = None;
    let mig_res = (|| -> AppResult<bool> {
        let tx = conn_mig.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version = check_supported_version_non_mutating(&tx)?;
        let table_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;

        if version == CURRENT_SCHEMA_VERSION {
            let changed = reconcile_unlinked_profiles_on(&tx)?;
            if changed > 0 {
                tx.commit()?;
            } else {
                drop(tx);
            }
            return Ok(false);
        }

        // Step 2: Pre-migration VACUUM INTO ?1 while BEGIN IMMEDIATE holds zero uncommitted writes.
        let is_fresh_empty = version == 0 && table_count == 0;
        if !is_fresh_empty {
            verify_backup_free_space(db_path, &parent_dir)?;
            created_bak = Some(create_verified_vacuum_backup(db_path, &parent_dir, "pre-v4", version)?);
        }

        // Step 3: Converge v1-v3 core tables, import legacy profiles, create STRICT asset schema, migrate 1:1.
        ensure_core_v1_to_v3_tables(&tx)?;
        import_legacy_profiles_if_empty(&tx)?;
        create_v4_asset_tables(&tx)?;
        migrate_profiles_to_assets_1to1_on(&tx)?;
        if is_fail_mid_migration_step3() {
            return Err(AppError::internal("Simulated mid-migration Step 3 interruption."));
        }
        assert_zero_fk_violations(&tx)?;
        tx.execute(
            "INSERT OR REPLACE INTO app_meta (key, value) VALUES ('schema_migrated_at', ?1)",
            params![Utc::now().to_rfc3339()],
        )?;
        tx.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)?;
        tx.commit()?;
        Ok(true)
    })();
    let did_migrate = match mig_res {
        Ok(flag) => flag,
        Err(err) => {
            drop(conn_mig);
            if let Some(ref bak) = created_bak {
                let _ = std::fs::remove_file(bak);
            }
            if !existed_before {
                cleanup_fresh_zero_byte_db(db_path);
            }
            return Err(err);
        }
    };

    ensure_wal_mode(&conn_mig)?;
    let verified_ver = schema_version(&conn_mig)?;
    if verified_ver != CURRENT_SCHEMA_VERSION {
        return Err(AppError::internal(format!(
            "Post-commit schema verification failed: expected v{CURRENT_SCHEMA_VERSION}, got v{verified_ver}."
        )));
    }
    assert_zero_fk_violations(&conn_mig)?;
    if did_migrate {
        let quick: String = conn_mig.query_row("PRAGMA quick_check;", [], |r| r.get(0))?;
        if quick != "ok" {
            return Err(AppError::internal("Post-commit SQLite quick_check failed."));
        }
    }
    ensure_private_file(db_path)?;
    ensure_private_sidecars(db_path)?;
    Ok(())
}

pub fn create_v4_asset_tables(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS managed_assets (
            id TEXT NOT NULL PRIMARY KEY
                CHECK (typeof(id) = 'text' AND instr(id, char(0)) = 0 AND length(id) > 0),
            display_name TEXT NOT NULL
                CHECK (typeof(display_name) = 'text' AND instr(display_name, char(0)) = 0
                       AND length(trim(display_name, ' ' || char(9) || char(10) || char(13))) BETWEEN 1 AND 80
                       AND display_name NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'),
            os_family TEXT NOT NULL DEFAULT 'unknown'
                CHECK (os_family IN ('linux', 'windows', 'macos', 'other', 'unknown')),
            os_distro TEXT,
            os_version TEXT,
            os_build TEXT,
            arch TEXT
                CHECK (arch IS NULL OR arch IN ('x86_64', 'arm64', 'riscv64', 'other', 'unknown')),
            os_source TEXT NOT NULL DEFAULT 'unverified'
                CHECK (os_source IN ('unverified', 'user_declared', 'probe_verified', 'manual_import', 'conflicting')),
            os_verified_at TEXT,
            identity_epoch INTEGER NOT NULL DEFAULT 1
                CHECK (identity_epoch >= 1),
            notes TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            CHECK (os_source != 'probe_verified' OR (os_family != 'unknown' AND os_verified_at IS NOT NULL))
        ) STRICT;

        CREATE TABLE IF NOT EXISTS asset_transports (
            id TEXT NOT NULL PRIMARY KEY
                CHECK (typeof(id) = 'text' AND instr(id, char(0)) = 0 AND length(id) > 0),
            asset_id TEXT NOT NULL REFERENCES managed_assets(id) ON DELETE CASCADE,
            transport_kind TEXT NOT NULL
                CHECK (transport_kind IN ('ssh', 'rdp')),
            ssh_server_id TEXT UNIQUE REFERENCES servers(id) ON DELETE CASCADE,
            rdp_profile_id TEXT UNIQUE REFERENCES rdp_profiles(id) ON DELETE CASCADE,
            is_primary INTEGER NOT NULL DEFAULT 0
                CHECK (is_primary IN (0, 1)),
            bound_generation INTEGER,
            bound_target_hash TEXT NOT NULL
                CHECK (typeof(bound_target_hash) = 'text' AND instr(bound_target_hash, char(0)) = 0
                       AND length(bound_target_hash) = 64 AND bound_target_hash NOT GLOB '*[^0-9a-f]*'),
            capabilities_json TEXT NOT NULL DEFAULT '{}'
                CHECK (typeof(capabilities_json) = 'text' AND json_valid(capabilities_json) AND json_type(capabilities_json) = 'object'),
            capabilities_checked_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            CHECK ((transport_kind = 'ssh' AND ssh_server_id IS NOT NULL AND rdp_profile_id IS NULL)
                OR (transport_kind = 'rdp' AND rdp_profile_id IS NOT NULL AND ssh_server_id IS NULL)),
            CHECK ((transport_kind = 'ssh' AND bound_generation IS NOT NULL AND bound_generation >= 1)
                OR (transport_kind = 'rdp' AND bound_generation IS NULL))
        ) STRICT;

        CREATE INDEX IF NOT EXISTS idx_asset_transports_asset
            ON asset_transports(asset_id, transport_kind);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_asset_transports_primary
            ON asset_transports(asset_id, transport_kind) WHERE is_primary = 1;",
    )?;
    Ok(())
}

fn assert_zero_fk_violations(conn: &Connection) -> AppResult<()> {
    let mut stmt = conn.prepare("PRAGMA foreign_key_check;")?;
    let mut rows = stmt.query([])?;
    if rows.next()?.is_some() {
        return Err(AppError::internal("SQLite foreign_key_check detected integrity violations."));
    }
    Ok(())
}

/// Migrates unlinked `servers` (1:1) and `rdp_profiles` (1:1) without merging by IP or hostname,
/// and promotes missing primary siblings per `(asset_id, transport_kind)`.
pub fn migrate_profiles_to_assets_1to1_on(conn: &Connection) -> AppResult<usize> {
    reconcile_unlinked_profiles_on(conn)
}

fn sanitize_migrated_notes(raw: Option<&str>) -> Option<String> {
    let text = raw?;
    match crate::storage_v3::validate_server_notes(text) {
        Ok(clean) if !clean.is_empty() => Some(clean),
        Ok(_) => None,
        Err(e) if e.code == "secretRejected" => None,
        Err(_) => {
            let filtered: String = text
                .chars()
                .filter(|&c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
                .take(crate::storage_v3::MAX_SERVER_NOTES_CHARS)
                .collect();
            crate::storage_v3::validate_server_notes(&filtered).ok().filter(|s| !s.is_empty())
        }
    }
}

pub fn reconcile_unlinked_profiles_on(conn: &Connection) -> AppResult<usize> {
    let mut changes = 0usize;
    let now = Utc::now().to_rfc3339();

    let srv_sql = format!(
        "SELECT {SERVER_SELECT_COLUMNS}, created_at, updated_at FROM servers
         WHERE id NOT IN (SELECT ssh_server_id FROM asset_transports WHERE ssh_server_id IS NOT NULL)
         ORDER BY created_at ASC, id ASC"
    );
    let mut stmt = conn.prepare(&srv_sql)?;
    let unlinked_servers: Vec<(crate::storage_schema::ServerProfile, String, String)> = stmt
        .query_map([], |r| {
            Ok((map_server_row(r)?, r.get::<_, String>(23)?, r.get::<_, String>(24)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    for (srv, created_at, updated_at) in unlinked_servers {
        let asset_id = Uuid::new_v4().to_string();
        let transport_id = Uuid::new_v4().to_string();
        let name = sanitize_legacy_display_name(&srv.display_name, &srv.alias);
        let safe_notes = sanitize_migrated_notes(srv.notes.as_deref());
        let norm_gen = if srv.generation < 1 {
            conn.execute("UPDATE servers SET generation = 1 WHERE id = ?1 AND generation < 1", params![&srv.id])?;
            1
        } else {
            srv.generation
        };
        let verified = srv.target.as_ref().is_some_and(|t| {
            !t.host_key.is_empty()
                && !t.machine_id.is_empty()
                && !t.machine_id.starts_with("non-linux:")
        });
        let (os_family, os_source, os_verified_at) = if verified {
            ("linux", "probe_verified", Some(updated_at.as_str()))
        } else {
            ("unknown", "unverified", None)
        };
        let target_hash = compute_ssh_target_hash_on(conn, &srv)?;
        conn.execute(
            "INSERT INTO managed_assets
             (id, display_name, os_family, os_source, os_verified_at, identity_epoch, notes, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8)",
            params![&asset_id, &name, os_family, os_source, os_verified_at, &safe_notes, &created_at, &updated_at],
        )?;
        conn.execute(
            "INSERT INTO asset_transports
             (id, asset_id, transport_kind, ssh_server_id, rdp_profile_id, is_primary,
              bound_generation, bound_target_hash, capabilities_json, created_at, updated_at)
             VALUES (?1, ?2, 'ssh', ?3, NULL, 1, ?4, ?5, '{}', ?6, ?7)",
            params![&transport_id, &asset_id, &srv.id, norm_gen, &target_hash, &created_at, &updated_at],
        )?;
        changes += 1;
    }

    let mut rdp_stmt = conn.prepare(
        "SELECT id, name, bastion_server_id, target_host, target_port, notes, created_at, updated_at
         FROM rdp_profiles
         WHERE id NOT IN (SELECT rdp_profile_id FROM asset_transports WHERE rdp_profile_id IS NOT NULL)
         ORDER BY created_at ASC, id ASC",
    )?;
    type UnlinkedRdpRow = (String, String, Option<String>, String, i64, Option<String>, String, String);
    let unlinked_rdp: Vec<UnlinkedRdpRow> = rdp_stmt
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(rdp_stmt);

    for (id, raw_name, bastion_id, host, port, notes, created_at, updated_at) in unlinked_rdp {
        let asset_id = Uuid::new_v4().to_string();
        let transport_id = Uuid::new_v4().to_string();
        let name = sanitize_legacy_display_name(&raw_name, &host);
        let safe_notes = sanitize_migrated_notes(notes.as_deref());
        let p = if (1..=65535).contains(&port) {
            port as u16
        } else {
            conn.execute("UPDATE rdp_profiles SET target_port = 3389 WHERE id = ?1", params![&id])?;
            3389
        };
        let target_hash = compute_rdp_target_hash_on(conn, &host, p, bastion_id.as_deref())?;
        conn.execute(
            "INSERT INTO managed_assets
             (id, display_name, os_family, os_source, os_verified_at, identity_epoch, notes, created_at, updated_at)
             VALUES (?1, ?2, 'unknown', 'unverified', NULL, 1, ?3, ?4, ?5)",
            params![&asset_id, &name, &safe_notes, &created_at, &updated_at],
        )?;
        conn.execute(
            "INSERT INTO asset_transports
             (id, asset_id, transport_kind, ssh_server_id, rdp_profile_id, is_primary,
              bound_generation, bound_target_hash, capabilities_json, created_at, updated_at)
             VALUES (?1, ?2, 'rdp', NULL, ?3, 1, NULL, ?4, '{}', ?5, ?6)",
            params![&transport_id, &asset_id, &id, &target_hash, &created_at, &updated_at],
        )?;
        changes += 1;
    }

    let mut orphan_prim = conn.prepare(
        "SELECT DISTINCT asset_id, transport_kind FROM asset_transports t
         WHERE NOT EXISTS (
            SELECT 1 FROM asset_transports p
            WHERE p.asset_id = t.asset_id AND p.transport_kind = t.transport_kind AND p.is_primary = 1
         )",
    )?;
    let missing_primaries: Vec<(String, String)> = orphan_prim
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(orphan_prim);
    for (aid, kind) in missing_primaries {
        if ensure_primary_transport_on(conn, &aid, &kind, &now)? {
            changes += 1;
        }
    }
    changes += crate::asset_sync::refresh_stale_target_hashes_on(conn, &now)?;

    Ok(changes)
}
