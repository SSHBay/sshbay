//! Desktop-only staged pre-v4 schema downgrade recovery and external process lock checks (ADR-008).

use crate::acl::{check_regular_file, ensure_private_dir, ensure_private_file};
use crate::error::{AppError, AppResult};
use crate::storage_backup::{
    acquire_exclusive_maintenance, create_verified_vacuum_backup, sidecar_path,
    validate_desktop_backup_filename, verify_backup_free_space_with_extra, verify_snapshot_readonly,
};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaRestoreResult {
    pub restored_from: String,
    pub safety_backup: String,
    pub restored_schema_version: i32,
    pub warning: String,
    pub exit_required: bool,
}

#[cfg(windows)]
pub(crate) fn check_no_external_process_lock(db_path: &Path) -> AppResult<()> {
    use std::os::windows::fs::OpenOptionsExt;
    for target in [db_path.to_path_buf(), sidecar_path(db_path, "-wal"), sidecar_path(db_path, "-shm")] {
        if fs::symlink_metadata(&target).is_err() {
            continue;
        }
        check_regular_file(&target)?;
        fs::OpenOptions::new().read(true).write(true).share_mode(0).open(&target).map_err(|_| {
            AppError::conflict(
                "databaseExternallyLocked",
                "Another process has the local database open. Close any other SSHBay processes or CLI tools and retry.",
            )
        })?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn check_no_external_process_lock(_db_path: &Path) -> AppResult<()> {
    // Windows-only desktop build; POSIX external-lock check deferred to cross-platform milestone.
    Ok(())
}

/// Validates backup filename, regular-file status, snapshot integrity, and free disk space
/// strictly BEFORE `shutdown_for_recovery()` tears down sessions or background loops.
pub fn preflight_restore_pre_v4_backup(data_dir: &Path, filename: &str) -> AppResult<String> {
    let clean = validate_desktop_backup_filename(filename, true)?;
    let db_path = data_dir.join("control.sqlite3");
    let source_path = data_dir.join(&clean);
    check_regular_file(&db_path)?;
    check_regular_file(&source_path)?;
    if !db_path.is_file() {
        return Err(AppError::not_found("databaseNotFound", "Local SSHBay database was not found."));
    }
    if !source_path.is_file() {
        return Err(AppError::not_found("backupNotFound", "Selected pre-v4 schema backup was not found."));
    }
    let source_len = fs::metadata(&source_path)?.len();
    verify_backup_free_space_with_extra(&db_path, data_dir, source_len)?;
    let _ = verify_snapshot_readonly(&source_path, 0, 3)?;
    Ok(clean)
}

pub fn restore_pre_v4_backup_exclusive(
    data_dir: &Path,
    filename: &str,
    seal_after_restore: bool,
) -> AppResult<SchemaRestoreResult> {
    let clean = preflight_restore_pre_v4_backup(data_dir, filename)?;
    ensure_private_dir(data_dir)?;
    let db_path = data_dir.join("control.sqlite3");
    let source_path = data_dir.join(&clean);
    let source_len = fs::metadata(&source_path)?.len();

    let mut guard = acquire_exclusive_maintenance(&db_path, Duration::from_secs(10))?;
    check_no_external_process_lock(&db_path)?;
    verify_backup_free_space_with_extra(&db_path, data_dir, source_len)?;
    let safety_path = create_verified_vacuum_backup(&db_path, data_dir, "pre-downgrade-v4", 4)?;
    let safety_name = safety_path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
    let expected_ver = verify_snapshot_readonly(&source_path, 0, 3)?;

    let tmp_path = data_dir.join("control.sqlite3.restore-tmp");
    let stage_res = (|| -> AppResult<()> {
        check_regular_file(&tmp_path)?;
        if fs::symlink_metadata(&tmp_path).is_ok() {
            fs::remove_file(&tmp_path)?;
        }
        fs::copy(&source_path, &tmp_path)?;
        fs::OpenOptions::new().write(true).open(&tmp_path)?.sync_all()?;
        ensure_private_file(&tmp_path)?;
        verify_snapshot_readonly(&tmp_path, expected_ver, expected_ver)?;
        Ok(())
    })();
    if let Err(err) = stage_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let checkpoint_res = (|| -> AppResult<()> {
        let mconn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        crate::storage_v4::apply_non_mutating_pragmas(&mconn)?;
        let (busy, log, checkpointed): (i64, i64, i64) =
            mconn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        if busy != 0 || (log >= 0 && checkpointed != log) {
            drop(mconn);
            return Err(AppError::unavailable("databaseBusy", "Could not checkpoint the active WAL file cleanly."));
        }
        let jmode: String = mconn.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0))?;
        drop(mconn);
        if !jmode.eq_ignore_ascii_case("delete") {
            return Err(AppError::internal(format!("Failed to exit WAL mode before restore (journal_mode='{jmode}').")));
        }
        Ok(())
    })();
    if let Err(err) = checkpoint_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let mut rename_err = None;
    for attempt in 0..6 {
        match fs::rename(&tmp_path, &db_path) {
            Ok(()) => { rename_err = None; break; }
            Err(err) => {
                rename_err = Some(err);
                if attempt < 5 { std::thread::sleep(Duration::from_millis(25)); }
            }
        }
    }
    if let Some(err) = rename_err {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    if seal_after_restore {
        guard.seal_for_downgrade_exit();
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let side = sidecar_path(&db_path, suffix);
        if fs::symlink_metadata(&side).is_ok() {
            fs::remove_file(&side)?;
        }
        if fs::symlink_metadata(&side).is_ok() {
            return Err(AppError::internal(format!("Residual SQLite sidecar remained after restore: {suffix}")));
        }
    }
    ensure_private_file(&db_path)?;
    let final_ver = verify_snapshot_readonly(&db_path, expected_ver, expected_ver)?;
    Ok(SchemaRestoreResult {
        restored_from: clean,
        safety_backup: safety_name.clone(),
        restored_schema_version: final_ver,
        warning: format!(
            "Database restored to schema v{final_ver}. Edits made after upgrading to v4 remain preserved in {safety_name} and were not carried back. SSHBay will now exit so you can launch v0.1.x."
        ),
        exit_required: true,
    })
}
