//! Desktop-only staged pre-v4 schema downgrade recovery and external process lock checks (ADR-008).

use crate::acl::{check_regular_file, ensure_private_dir, ensure_private_file};
use crate::error::{AppError, AppResult};
use crate::storage_backup::{
    acquire_exclusive_maintenance, create_verified_vacuum_backup, find_exact_filename_in_dir,
    is_fail_post_restore_verify, sidecar_path, validate_desktop_backup_filename,
    verify_backup_free_space_with_extra, verify_snapshot_readonly, write_downgrade_seal_marker,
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
    #[serde(default)]
    pub post_restore_warnings: Vec<String>,
}

#[cfg(windows)]
pub(crate) fn check_no_external_process_lock(db_path: &Path) -> AppResult<()> {
    use std::os::windows::fs::OpenOptionsExt;
    for target in [db_path.to_path_buf(), sidecar_path(db_path, "-wal"), sidecar_path(db_path, "-shm")] {
        match fs::symlink_metadata(&target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        check_regular_file(&target)?;
        fs::OpenOptions::new().read(true).write(true).share_mode(0).open(&target).map_err(|_| {
            AppError::conflict(
                "databaseExternallyLocked",
                "Another process has the local database open. Close any other SSHBay processes or database tools and retry.",
            )
        })?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn check_no_external_process_lock(_db_path: &Path) -> AppResult<()> {
    // Windows-only desktop build for v0.1.x; POSIX external-lock check deferred to Milestone 7 (FUT-02).
    Ok(())
}

/// Validates backup filename, exact case-sensitive presence, regular-file status, snapshot
/// integrity, disk space, and absence of external process locks strictly BEFORE
/// `shutdown_for_recovery()` tears down sessions or background loops.
pub(crate) fn preflight_restore_pre_v4_backup(data_dir: &Path, filename: &str) -> AppResult<String> {
    let clean = validate_desktop_backup_filename(filename, true)?;
    let db_path = data_dir.join("control.sqlite3");
    let Some(source_path) = find_exact_filename_in_dir(data_dir, &clean)? else {
        return Err(AppError::not_found("backupNotFound", "Selected pre-v4 schema backup was not found."));
    };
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
    let _guard = acquire_exclusive_maintenance(&db_path, Duration::from_secs(5))?;
    check_no_external_process_lock(&db_path)?;
    Ok(clean)
}

fn rename_with_retry_using<F>(
    tmp_path: &Path,
    db_path: &Path,
    attempts: usize,
    delay: Duration,
    mut rename_fn: F,
) -> std::io::Result<()>
where
    F: FnMut(usize, &Path, &Path) -> std::io::Result<()>,
{
    let mut last_err = None;
    for attempt in 0..attempts {
        match rename_fn(attempt, tmp_path, db_path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < attempts {
                    std::thread::sleep(delay);
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
}

fn rename_restored_db_with_retry(tmp_path: &Path, db_path: &Path) -> std::io::Result<()> {
    rename_with_retry_using(tmp_path, db_path, 6, Duration::from_millis(25), |attempt, src, dst| {
        #[cfg(any(test, debug_assertions, feature = "test-hooks"))]
        {
            match crate::storage_backup::current_fault_mode() {
                crate::storage_backup::BackupFaultMode::TransientRenameSharingViolation if attempt < 2 => {
                    return Err(std::io::Error::from_raw_os_error(32));
                }
                crate::storage_backup::BackupFaultMode::ExhaustRenameSharingViolation => {
                    return Err(std::io::Error::from_raw_os_error(32));
                }
                _ => {}
            }
        }
        let _ = attempt;
        fs::rename(src, dst)
    })
}

pub(crate) fn restore_pre_v4_backup_exclusive(
    data_dir: &Path,
    filename: &str,
    seal_after_restore: bool,
) -> AppResult<SchemaRestoreResult> {
    let clean = validate_desktop_backup_filename(filename, true)?;
    let db_path = data_dir.join("control.sqlite3");
    let Some(source_path) = find_exact_filename_in_dir(data_dir, &clean)? else {
        return Err(AppError::not_found("backupNotFound", "Selected pre-v4 schema backup was not found."));
    };
    check_regular_file(&db_path)?;
    check_regular_file(&source_path)?;
    if !db_path.is_file() {
        return Err(AppError::not_found("databaseNotFound", "Local SSHBay database was not found."));
    }
    if !source_path.is_file() {
        return Err(AppError::not_found("backupNotFound", "Selected pre-v4 schema backup was not found."));
    }
    ensure_private_dir(data_dir)?;
    let source_len = fs::metadata(&source_path)?.len();

    let mut guard = acquire_exclusive_maintenance(&db_path, Duration::from_secs(10))?;
    check_no_external_process_lock(&db_path)?;
    verify_backup_free_space_with_extra(&db_path, data_dir, source_len)?;
    // Verify source snapshot BEFORE creating the pre-downgrade-v4 safety backup.
    let expected_ver = verify_snapshot_readonly(&source_path, 0, 3)?;
    let safety_path = create_verified_vacuum_backup(&db_path, data_dir, "pre-downgrade-v4", 4)?;
    let safety_name = safety_path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();

    let tmp_path = data_dir.join("control.sqlite3.restore-tmp");
    let pre_rename = (|| -> AppResult<()> {
        check_regular_file(&tmp_path)?;
        if fs::symlink_metadata(&tmp_path).is_ok() {
            fs::remove_file(&tmp_path)?;
        }
        fs::copy(&source_path, &tmp_path)?;
        fs::OpenOptions::new().write(true).open(&tmp_path)?.sync_all()?;
        ensure_private_file(&tmp_path)?;
        verify_snapshot_readonly(&tmp_path, expected_ver, expected_ver)?;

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
        // Recheck external lock immediately before atomic rename.
        check_no_external_process_lock(&db_path)?;
        Ok(())
    })();
    if let Err(err) = pre_rename {
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_file(&safety_path);
        return Err(err);
    }

    if let Err(err) = rename_restored_db_with_retry(&tmp_path, &db_path) {
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_file(&safety_path);
        return Err(err.into());
    }

    // Point of no return: DB on disk is now the pre-v4 snapshot. Always seal and return Ok(exit_required: true).
    let mut post_restore_warnings: Vec<String> = Vec::new();
    if let Err(err) = write_downgrade_seal_marker(&db_path) {
        post_restore_warnings.push(format!("Could not write downgrade seal marker: {}", err.message));
    }
    if seal_after_restore {
        guard.seal_for_downgrade_exit();
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let side = sidecar_path(&db_path, suffix);
        if fs::symlink_metadata(&side).is_ok() {
            if let Err(err) = fs::remove_file(&side) {
                post_restore_warnings.push(format!("Could not remove residual {suffix} sidecar: {err}"));
            } else if fs::symlink_metadata(&side).is_ok() {
                post_restore_warnings.push(format!("Residual SQLite sidecar remained after restore: {suffix}"));
            }
        }
    }
    if let Err(err) = ensure_private_file(&db_path) {
        post_restore_warnings.push(format!("Could not reapply private ACL on restored database: {}", err.message));
    }
    let final_ver = if is_fail_post_restore_verify() {
        post_restore_warnings.push("Post-restore verification check reported a warning.".into());
        expected_ver
    } else {
        match verify_snapshot_readonly(&db_path, expected_ver, expected_ver) {
            Ok(v) => v,
            Err(err) => {
                post_restore_warnings.push(format!("Post-restore verification warning: {}", err.message));
                expected_ver
            }
        }
    };
    Ok(SchemaRestoreResult {
        restored_from: clean,
        safety_backup: safety_name.clone(),
        restored_schema_version: final_ver,
        warning: format!(
            "Database restored to schema v{final_ver}. Edits made after upgrading to v4 remain preserved in {safety_name} and were not carried back. Exit SSHBay now before launching an older build."
        ),
        exit_required: true,
        post_restore_warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Store;
    use crate::storage_backup::{
        delete_schema_backup, list_schema_backups, set_backup_fault_for_test, BackupFaultMode,
    };
    use crate::storage_v4::{ensure_v4_initialized, open_hardened_connection_v4};

    #[test]
    fn validate_filename_rejects_spaces_unicode_digits_and_ntfs_case_mismatch() {
        assert!(validate_desktop_backup_filename(" control.sqlite3.pre-v4-20260101T000000Z.bak ", false).is_err());
        assert!(validate_desktop_backup_filename("control.sqlite3.pre-v4-\u{0662}\u{0660}\u{0662}\u{0666}\u{0660}\u{0661}\u{0660}\u{0661}T000000Z.bak", false).is_err());
        let dir = tempfile::tempdir().unwrap();
        let upper = dir.path().join("CONTROL.SQLITE3.PRE-V4-20260101T000000Z.BAK");
        fs::write(&upper, b"dummy").unwrap();
        let err = delete_schema_backup(dir.path(), "control.sqlite3.pre-v4-20260101T000000Z.bak").unwrap_err();
        assert_eq!(err.code, "backupNotFound");
    }

    #[cfg(windows)]
    #[test]
    fn m6_preflight_catches_external_lock_before_shutdown() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        {
            let c = Connection::open(&db).unwrap();
            crate::storage_schema::ensure_core_v1_to_v3_tables(&c).unwrap();
            c.pragma_update(None, "user_version", 3).unwrap();
        }
        let _ = Store::open(&db).unwrap();
        let baks = list_schema_backups(dir.path()).unwrap();
        assert_eq!(baks.len(), 1);
        let _lock = fs::OpenOptions::new().read(true).write(true).share_mode(0).open(&db).unwrap();
        let err = preflight_restore_pre_v4_backup(dir.path(), &baks[0].filename).unwrap_err();
        assert_eq!(err.code, "databaseExternallyLocked");
    }

    #[test]
    fn step3_failure_cleans_newly_created_backup_and_wal_v5_is_unmutated() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        {
            let c = Connection::open(&db).unwrap();
            crate::storage_schema::ensure_core_v1_to_v3_tables(&c).unwrap();
            c.pragma_update(None, "user_version", 3).unwrap();
        }
        {
            let _g = set_backup_fault_for_test(BackupFaultMode::FailMidMigrationStep3);
            assert!(Store::open(&db).is_err());
        }
        assert!(list_schema_backups(dir.path()).unwrap().is_empty(), "failed Step 3 must clean its newly created .bak");

        // WAL-mode v5 DB with uncheckpointed -wal frame containing user_version = 5.
        let v5_dir = tempfile::tempdir().unwrap();
        let v5_db = v5_dir.path().join("control.sqlite3");
        {
            let c1 = Connection::open(&v5_db).unwrap();
            let _: String = c1.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0)).unwrap();
            c1.pragma_update(None, "user_version", 4).unwrap();
            c1.execute("CREATE TABLE t(x INT)", []).unwrap();
            let _: (i64, i64, i64) = c1.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
            // Disable checkpoint on close so -wal stays on disk with v5 frame.
            c1.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true).unwrap();
            c1.pragma_update(None, "user_version", 5).unwrap();
            c1.execute("INSERT INTO t VALUES (1)", []).unwrap();
        }
        let wal = sidecar_path(&v5_db, "-wal");
        assert!(fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) > 0, "fixture must have non-empty -wal");
        assert_eq!(open_hardened_connection_v4(&v5_db).err().unwrap().code, "unsupportedSchemaVersion");
        assert!(fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) > 0, "open_hardened_connection_v4 must NOT checkpoint/unlink v5 -wal");
        assert_eq!(ensure_v4_initialized(&v5_db).unwrap_err().code, "unsupportedSchemaVersion");
        assert!(fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) > 0, "ensure_v4_initialized must NOT checkpoint/unlink v5 -wal");

        // Checkpointed WAL-mode v5 DB with NO -wal/-shm on disk must not create sidecars on ensure_v4_initialized.
        let cp_dir = tempfile::tempdir().unwrap();
        let cp_db = cp_dir.path().join("control.sqlite3");
        {
            let c = Connection::open(&cp_db).unwrap();
            let _: String = c.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0)).unwrap();
            c.pragma_update(None, "user_version", 5).unwrap();
            c.execute("CREATE TABLE t(x INT)", []).unwrap();
        }
        assert!(fs::symlink_metadata(sidecar_path(&cp_db, "-wal")).is_err());
        assert_eq!(ensure_v4_initialized(&cp_db).unwrap_err().code, "unsupportedSchemaVersion");
        assert!(fs::symlink_metadata(sidecar_path(&cp_db, "-wal")).is_err(), "must not create -wal on checkpointed WAL v5 DB");
    }

    #[test]
    fn m7_post_rename_verify_fault_still_seals_and_returns_ok_exit_required() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        {
            let c = Connection::open(&db).unwrap();
            crate::storage_schema::ensure_core_v1_to_v3_tables(&c).unwrap();
            c.pragma_update(None, "user_version", 3).unwrap();
        }
        let _ = Store::open(&db).unwrap();
        let baks = list_schema_backups(dir.path()).unwrap();
        let pre_v4 = baks.iter().find(|b| b.kind == "preV4").unwrap().filename.clone();
        let res = {
            let _g = set_backup_fault_for_test(BackupFaultMode::FailPostRestoreVerify);
            restore_pre_v4_backup_exclusive(dir.path(), &pre_v4, true).unwrap()
        };
        assert!(res.exit_required);
        assert!(!res.post_restore_warnings.is_empty());
        assert!(crate::storage_barrier::has_downgrade_seal_marker(&db));
        assert_eq!(open_hardened_connection_v4(&db).err().unwrap().code, "databaseMaintenanceLocked");
        crate::storage_barrier::clear_downgrade_seal_for_test(&db);
    }

    #[test]
    fn scenario_10_rename_retry_handles_transient_and_exhausted_sharing_violations() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        {
            let c = Connection::open(&db).unwrap();
            crate::storage_schema::ensure_core_v1_to_v3_tables(&c).unwrap();
            c.pragma_update(None, "user_version", 3).unwrap();
        }
        let _ = Store::open(&db).unwrap();
        let pre_v4 = list_schema_backups(dir.path())
            .unwrap()
            .into_iter()
            .find(|b| b.kind == "preV4")
            .unwrap()
            .filename;

        // Exhausted ERROR_SHARING_VIOLATION across all 6 attempts cleans staging/safety files and leaves v4 live.
        let err = {
            let _g = set_backup_fault_for_test(BackupFaultMode::ExhaustRenameSharingViolation);
            restore_pre_v4_backup_exclusive(dir.path(), &pre_v4, true).unwrap_err()
        };
        assert!(!dir.path().join("control.sqlite3.restore-tmp").exists(), "staging file must be cleaned on rename exhaustion");
        let after_fail_baks = list_schema_backups(dir.path()).unwrap();
        assert!(
            after_fail_baks.iter().all(|b| b.kind != "preDowngradeV4"),
            "safety backup must be cleaned on rename exhaustion ({err:?})"
        );
        assert!(!crate::storage_barrier::has_downgrade_seal_marker(&db));
        assert_eq!(Store::open(&db).unwrap().schema_version().unwrap(), 4);

        // Transient ERROR_SHARING_VIOLATION on initial attempts recovers on retry and seals the restored v3 DB.
        let res = {
            let _g = set_backup_fault_for_test(BackupFaultMode::TransientRenameSharingViolation);
            restore_pre_v4_backup_exclusive(dir.path(), &pre_v4, true).unwrap()
        };
        assert_eq!(res.restored_schema_version, 3);
        assert!(res.exit_required);
        assert!(crate::storage_barrier::has_downgrade_seal_marker(&db));
        assert_eq!(open_hardened_connection_v4(&db).err().unwrap().code, "databaseMaintenanceLocked");
        crate::storage_barrier::clear_downgrade_seal_for_test(&db);
    }
}
