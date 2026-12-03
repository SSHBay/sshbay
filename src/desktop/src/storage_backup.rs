//! `VACUUM INTO` verified pre-migration snapshots, backup listing/deletion,
//! CWD-ACL-safe parent directory checks, and desktop-only staged pre-v4 recovery (ADR-008).

pub use crate::storage_barrier::{
    acquire_db_read_permit, acquire_exclusive_maintenance, active_reader_count,
    clear_downgrade_seal_for_test, normalize_db_key, ExclusiveMaintenanceGuard, ManagedConn,
    SqliteReadPermit, TaskTracker,
};
use crate::acl::{check_regular_file, ensure_private_dir, ensure_private_file, is_reparse_point_meta};
use crate::error::{AppError, AppResult};
use chrono::Utc;
use regex::Regex;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use uuid::Uuid;

const BACKUP_SAFETY_HEADROOM_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaBackupInfo {
    pub filename: String,
    pub kind: String,
    pub size_bytes: u64,
    pub modified_at: String,
    pub schema_version: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaRestoreResult {
    pub restored_from: String,
    pub safety_backup: String,
    pub restored_schema_version: i32,
    pub warning: String,
    pub exit_required: bool,
}

pub fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Normalizes empty `db_path.parent()` to `"."`, rejects reparse-point directories, and applies
/// `ensure_private_dir` ONLY to app-owned `%LOCALAPPDATA%\SSHBay` or newly created missing dirs.
pub fn prepare_db_parent_dir(db_path: &Path) -> AppResult<PathBuf> {
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    match fs::symlink_metadata(&parent) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => ensure_private_dir(&parent)?,
        Err(err) => return Err(err.into()),
        Ok(meta) => {
            if !meta.is_dir() || is_reparse_point_meta(&meta) {
                return Err(AppError::forbidden(
                    "unsafeDataDir",
                    "Database parent directory must be a regular non-reparse directory.",
                ));
            }
            if is_app_owned_data_dir(&parent) {
                ensure_private_dir(&parent)?;
            }
        }
    }
    Ok(parent)
}

fn is_app_owned_data_dir(dir: &Path) -> bool {
    let Some(app_dir) = dirs::data_local_dir().map(|d| d.join("SSHBay")) else {
        return false;
    };
    normalize_db_key(&dir.join("x")) == normalize_db_key(&app_dir.join("x"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupFaultMode {
    None,
    FailVacuumWithPartial,
    CorruptAfterVacuum,
    FailAclOnBackup,
    FailMidMigrationStep3,
}

static FAULT_MODE: OnceLock<Mutex<BackupFaultMode>> = OnceLock::new();
static FREE_SPACE_OVERRIDE: OnceLock<Mutex<Option<u64>>> = OnceLock::new();

pub struct FaultModeGuard;
impl Drop for FaultModeGuard {
    fn drop(&mut self) {
        *FAULT_MODE.get_or_init(|| Mutex::new(BackupFaultMode::None)).lock().unwrap_or_else(|e| e.into_inner()) = BackupFaultMode::None;
    }
}

pub struct FreeSpaceOverrideGuard;
impl Drop for FreeSpaceOverrideGuard {
    fn drop(&mut self) {
        *FREE_SPACE_OVERRIDE.get_or_init(|| Mutex::new(None)).lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

#[doc(hidden)]
pub fn set_backup_fault_for_test(mode: BackupFaultMode) -> FaultModeGuard {
    *FAULT_MODE.get_or_init(|| Mutex::new(BackupFaultMode::None)).lock().unwrap_or_else(|e| e.into_inner()) = mode;
    FaultModeGuard
}

#[doc(hidden)]
pub fn set_free_space_override_for_test(bytes: Option<u64>) -> FreeSpaceOverrideGuard {
    *FREE_SPACE_OVERRIDE.get_or_init(|| Mutex::new(None)).lock().unwrap_or_else(|e| e.into_inner()) = bytes;
    FreeSpaceOverrideGuard
}

pub(crate) fn current_fault_mode() -> BackupFaultMode {
    *FAULT_MODE.get_or_init(|| Mutex::new(BackupFaultMode::None)).lock().unwrap_or_else(|e| e.into_inner())
}

pub fn verify_backup_free_space(db_path: &Path, parent_dir: &Path) -> AppResult<u64> {
    verify_backup_free_space_with_extra(db_path, parent_dir, 0)
}

pub fn verify_backup_free_space_with_extra(db_path: &Path, parent_dir: &Path, extra_bytes: u64) -> AppResult<u64> {
    let db_len = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let wal_len = fs::metadata(sidecar_path(db_path, "-wal")).map(|m| m.len()).unwrap_or(0);
    let required = db_len
        .saturating_add(wal_len)
        .saturating_mul(2)
        .saturating_add(extra_bytes)
        .saturating_add(BACKUP_SAFETY_HEADROOM_BYTES);
    let available = if let Some(v) = *FREE_SPACE_OVERRIDE.get_or_init(|| Mutex::new(None)).lock().unwrap_or_else(|e| e.into_inner()) {
        v
    } else {
        query_free_disk_bytes(parent_dir)?
    };
    if available < required {
        return Err(AppError::unavailable(
            "insufficientDiskSpace",
            format!("At least {} MiB of free disk space is required before creating a schema backup.", required / (1024 * 1024)),
        ));
    }
    Ok(available)
}

#[cfg(windows)]
fn query_free_disk_bytes(dir: &Path) -> AppResult<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let resolved = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let wide: Vec<u16> = resolved.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut avail: u64 = 0;
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, std::ptr::null_mut(), std::ptr::null_mut()) };
    if ok == 0 {
        return Err(AppError::unavailable("diskSpaceCheckFailed", "Could not query available free disk space."));
    }
    Ok(avail)
}

#[cfg(not(windows))]
fn query_free_disk_bytes(_dir: &Path) -> AppResult<u64> {
    Ok(u64::MAX)
}

fn is_absent_path(path: &Path) -> AppResult<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(false),
    }
}

pub fn allocate_backup_path(db_path: &Path, parent_dir: &Path, tag: &str) -> AppResult<PathBuf> {
    let db_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::bad_request("invalidDbPath", "Database path has no filename."))?;
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let first = parent_dir.join(format!("{db_name}.{tag}-{ts}.bak"));
    if is_absent_path(&first)? {
        return Ok(first);
    }
    for seq in 1u16..=999 {
        let cand = parent_dir.join(format!("{db_name}.{tag}-{ts}-{seq}.bak"));
        if is_absent_path(&cand)? {
            return Ok(cand);
        }
    }
    for _ in 0..8 {
        let hex8 = &Uuid::new_v4().simple().to_string()[..8];
        let cand = parent_dir.join(format!("{db_name}.{tag}-{ts}-{hex8}.bak"));
        if is_absent_path(&cand)? {
            return Ok(cand);
        }
    }
    Err(AppError::conflict("backupPathExhausted", "Could not allocate a unique schema backup filename."))
}

fn cleanup_backup_artifacts(bak_path: &Path) {
    let _ = fs::remove_file(bak_path);
    for suffix in ["-journal", "-wal", "-shm"] {
        let _ = fs::remove_file(sidecar_path(bak_path, suffix));
    }
}

pub fn verify_snapshot_readonly(path: &Path, min_ver: i32, max_ver: i32) -> AppResult<i32> {
    check_regular_file(path)?;
    let vconn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    vconn.execute_batch("PRAGMA trusted_schema = OFF;")?;
    let jmode: String = vconn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
    if !jmode.eq_ignore_ascii_case("delete") {
        drop(vconn);
        return Err(AppError::internal(format!("Backup snapshot journal_mode must be delete, got '{jmode}'.")));
    }
    let integrity: String = vconn.query_row("PRAGMA integrity_check;", [], |r| r.get(0))?;
    if integrity != "ok" {
        drop(vconn);
        return Err(AppError::internal("Backup snapshot failed SQLite integrity_check."));
    }
    let fk_violations: i64 = {
        let mut stmt = vconn.prepare("PRAGMA foreign_key_check;")?;
        let mut rows = stmt.query([])?;
        let mut n = 0i64;
        while rows.next()?.is_some() {
            n += 1;
        }
        n
    };
    if fk_violations > 0 {
        drop(vconn);
        return Err(AppError::internal("Backup snapshot failed SQLite foreign_key_check."));
    }
    let ver: i32 = vconn.query_row("PRAGMA user_version;", [], |r| r.get(0))?;
    drop(vconn);
    if ver < min_ver || ver > max_ver {
        return Err(AppError::internal(format!("Backup snapshot schema version {ver} is outside [{min_ver}, {max_ver}].")));
    }
    Ok(ver)
}

pub fn create_verified_vacuum_backup(
    db_path: &Path,
    parent_dir: &Path,
    tag: &str,
    expected_version: i32,
) -> AppResult<PathBuf> {
    let bak_path = allocate_backup_path(db_path, parent_dir, tag)?;
    let bak_str = bak_path
        .to_str()
        .ok_or_else(|| AppError::internal("Backup path contains non-UTF-8 characters."))?
        .to_string();
    let res = (|| -> AppResult<()> {
        let conn_bak = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn_bak.busy_timeout(Duration::from_secs(5))?;
        let exec_res = (|| -> AppResult<()> {
            conn_bak.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL;")?;
            if current_fault_mode() == BackupFaultMode::FailVacuumWithPartial {
                let _ = fs::write(&bak_path, b"SQLite partial corrupt");
                let _ = fs::write(sidecar_path(&bak_path, "-journal"), b"partial");
                return Err(AppError::internal("Simulated VACUUM INTO interruption."));
            }
            conn_bak.execute("VACUUM INTO ?1", params![&bak_str])?;
            Ok(())
        })();
        drop(conn_bak);
        exec_res?;

        if current_fault_mode() == BackupFaultMode::CorruptAfterVacuum {
            fs::write(&bak_path, b"corrupted-snapshot-bytes")?;
        }
        if current_fault_mode() == BackupFaultMode::FailAclOnBackup {
            return Err(AppError::forbidden("aclError", "Simulated private ACL enforcement failure."));
        }
        ensure_private_file(&bak_path)?;
        verify_snapshot_readonly(&bak_path, expected_version, expected_version)?;
        Ok(())
    })();
    if let Err(err) = res {
        cleanup_backup_artifacts(&bak_path);
        return Err(err);
    }
    Ok(bak_path)
}

pub fn validate_desktop_backup_filename(filename: &str, require_pre_v4: bool) -> AppResult<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^control\.sqlite3\.pre-(?:v4|downgrade-v4)-\d{8}T\d{6}Z(?:-(?:[1-9]\d{0,2}|[0-9a-f]{8}))?\.bak$").unwrap()
    });
    let trimmed = filename.trim();
    if !re.is_match(trimmed) {
        return Err(AppError::bad_request("invalidBackupFilename", "Backup filename is not a valid SSHBay schema snapshot."));
    }
    if require_pre_v4 && !trimmed.starts_with("control.sqlite3.pre-v4-") {
        return Err(AppError::bad_request("invalidBackupFilename", "Only pre-v4 schema snapshots can be restored."));
    }
    Ok(trimmed.to_string())
}

pub fn list_schema_backups(data_dir: &Path) -> AppResult<Vec<SchemaBackupInfo>> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(data_dir) else { return Ok(out) };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if validate_desktop_backup_filename(&name, false).is_err() {
            continue;
        }
        let path = entry.path();
        if check_regular_file(&path).is_err() {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else { continue };
        let modified_at = meta
            .modified()
            .ok()
            .map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339())
            .unwrap_or_default();
        let ver = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .ok()
            .and_then(|c| {
                crate::storage_v4::apply_non_mutating_pragmas(&c).ok()?;
                c.query_row("PRAGMA user_version;", [], |r| r.get::<_, i32>(0)).ok()
            });
        let kind = if name.starts_with("control.sqlite3.pre-downgrade-v4-") { "preDowngradeV4" } else { "preV4" };
        out.push(SchemaBackupInfo { filename: name, kind: kind.into(), size_bytes: meta.len(), modified_at, schema_version: ver });
    }
    out.sort_by(|a, b| b.filename.cmp(&a.filename));
    Ok(out)
}

pub fn delete_schema_backup(data_dir: &Path, filename: &str) -> AppResult<()> {
    let clean = validate_desktop_backup_filename(filename, false)?;
    let path = data_dir.join(&clean);
    check_regular_file(&path)?;
    if !path.is_file() {
        return Err(AppError::not_found("backupNotFound", "Schema backup file not found."));
    }
    fs::remove_file(&path)?;
    Ok(())
}

#[cfg(windows)]
fn check_no_external_process_lock(db_path: &Path) -> AppResult<()> {
    use std::os::windows::fs::OpenOptionsExt;
    for target in [db_path.to_path_buf(), sidecar_path(db_path, "-wal"), sidecar_path(db_path, "-shm")] {
        if fs::symlink_metadata(&target).is_err() {
            continue;
        }
        check_regular_file(&target)?;
        fs::OpenOptions::new().read(true).write(true).share_mode(0).open(&target).map_err(|_| {
            AppError::conflict(
                "databaseExternallyLocked",
                "Another process has the local database open. Stop sshbay-monitor, sshbay-cli, or other SSHBay instances and retry.",
            )
        })?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn check_no_external_process_lock(_db_path: &Path) -> AppResult<()> {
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
