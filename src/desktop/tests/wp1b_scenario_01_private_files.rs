//! ADR-008 scenario 1: a fresh or migrated database, its `-wal`/`-shm` sidecars and the pre-v4
//! backup carry a protected private DACL, and a relative database path in the current working
//! directory never rewrites that directory's ACL.
//!
//! These tests change the process working directory, so they live in their own test binary and
//! run one at a time.
#![cfg(windows)]

use rusqlite::Connection;
use sshbay_lib::storage::Store;
use sshbay_lib::storage_backup::{list_schema_backups, prepare_db_parent_dir, sidecar_path};
use sshbay_lib::storage_schema::{ensure_core_v1_to_v3_tables, CURRENT_SCHEMA_VERSION};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

static CWD_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    CWD_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Restores the previous working directory when dropped (declare it after the TempDir so it drops first).
struct CwdGuard(PathBuf);

impl CwdGuard {
    fn enter(dir: &Path) -> Self {
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir).unwrap();
        Self(prev)
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

fn read_dacl_sddl(path: &Path) -> String {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    let abs = std::path::absolute(path).unwrap();
    let wide: Vec<u16> = abs.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is a NUL-terminated path; both buffers returned by the API are freed with LocalFree.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let status = GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        assert_eq!(status, ERROR_SUCCESS, "GetNamedSecurityInfoW failed for {}", abs.display());
        let mut sddl_ptr: *mut u16 = std::ptr::null_mut();
        let mut sddl_len: u32 = 0;
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl_ptr,
            &mut sddl_len,
        );
        LocalFree(sd.cast());
        assert_ne!(ok, 0, "ConvertSecurityDescriptorToStringSecurityDescriptorW failed");
        let slice = std::slice::from_raw_parts(sddl_ptr, sddl_len as usize);
        let text = String::from_utf16_lossy(slice).trim_end_matches('\0').to_string();
        LocalFree(sddl_ptr.cast());
        text
    }
}

fn assert_private(path: &Path) {
    assert!(path.exists(), "{} must exist", path.display());
    let sddl = read_dacl_sddl(path);
    let who = path.display();
    assert!(sddl.starts_with("D:P"), "{who}: DACL must be protected (no inheritance): {sddl}");
    assert!(sddl.contains(";FA;;;SY)"), "{who}: DACL must grant SYSTEM: {sddl}");
    assert!(sddl.contains(";FA;;;BA)"), "{who}: DACL must grant Administrators: {sddl}");
    for group in [";;;BU)", ";;;WD)", ";;;AU)"] {
        assert!(!sddl.contains(group), "{who}: DACL must not grant {group}: {sddl}");
    }
}

fn assert_not_yet_private(path: &Path) {
    let sddl = read_dacl_sddl(path);
    assert!(!sddl.starts_with("D:P"), "precondition: {} must start with the inherited DACL: {sddl}", path.display());
}

fn seed_v3(db: &Path, wal: bool) {
    let c = Connection::open(db).unwrap();
    let mode = if wal { "WAL" } else { "DELETE" };
    let _: String = c.query_row(&format!("PRAGMA journal_mode = {mode};"), [], |r| r.get(0)).unwrap();
    ensure_core_v1_to_v3_tables(&c).unwrap();
    c.execute_batch(
        "INSERT INTO servers (id, display_name, alias, created_at, updated_at)
         VALUES ('srv-acl-1', 'ACL Box', 'acl-box', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
         PRAGMA user_version = 3;",
    )
    .unwrap();
}

#[test]
fn scenario_01_fresh_database_and_live_sidecars_get_a_private_dacl() {
    let _g = lock();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");

    let store = Store::open(&db).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_private(&db);
    assert!(list_schema_backups(dir.path()).unwrap().is_empty(), "a fresh install must not create a backup");

    // A second connection creates -wal and -shm with the inherited temp-dir DACL.
    let hold = Connection::open(&db).unwrap();
    let _: i64 = hold.query_row("SELECT COUNT(*) FROM servers", [], |r| r.get(0)).unwrap();
    let wal = sidecar_path(&db, "-wal");
    let shm = sidecar_path(&db, "-shm");
    assert_not_yet_private(&wal);
    assert_not_yet_private(&shm);

    // Reopening through Store::open locks down both live sidecars while they are in use.
    let _store = Store::open(&db).unwrap();
    assert_private(&db);
    assert_private(&wal);
    assert_private(&shm);
    drop(hold);
}

#[test]
fn scenario_01_migration_makes_database_sidecars_and_backup_private() {
    let _g = lock();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    seed_v3(&db, true);
    let hold = Connection::open(&db).unwrap();
    let _: i64 = hold.query_row("SELECT COUNT(*) FROM servers", [], |r| r.get(0)).unwrap();
    assert_not_yet_private(&db);
    assert_not_yet_private(&sidecar_path(&db, "-wal"));

    let store = Store::open(&db).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    assert_private(&db);
    assert_private(&sidecar_path(&db, "-wal"));
    assert_private(&sidecar_path(&db, "-shm"));
    let backups = list_schema_backups(dir.path()).unwrap();
    assert_eq!(backups.len(), 1);
    assert_private(&dir.path().join(&backups[0].filename));
    drop(hold);
}

#[test]
fn scenario_01_relative_database_in_cwd_never_rewrites_the_cwd_acl() {
    let _g = lock();
    let dir = tempfile::tempdir().unwrap();
    let cwd_sddl_before = read_dacl_sddl(dir.path());
    assert!(!cwd_sddl_before.starts_with("D:P"), "precondition: temp dir inherits its DACL: {cwd_sddl_before}");
    let _cwd = CwdGuard::enter(dir.path());

    // Relative filename (parent() == Some("")) normalizes to "." without touching the directory ACL.
    assert_eq!(prepare_db_parent_dir(Path::new("relative-control.sqlite3")).unwrap(), PathBuf::from("."));

    // Fresh install through a relative path.
    let store = Store::open("relative-control.sqlite3").unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    assert_private(Path::new("relative-control.sqlite3"));
    assert_eq!(read_dacl_sddl(dir.path()), cwd_sddl_before, "fresh relative open must not rewrite the CWD ACL");

    // Migration through a relative path puts the backup next to the database, inside the CWD.
    seed_v3(Path::new("relative-v3.sqlite3"), false);
    let store = Store::open("relative-v3.sqlite3").unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    assert_private(Path::new("relative-v3.sqlite3"));
    let baks: Vec<String> = fs::read_dir(".")
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("relative-v3.sqlite3.pre-v4-") && n.ends_with(".bak"))
        .collect();
    assert_eq!(baks.len(), 1, "{baks:?}");
    assert_private(Path::new(&baks[0]));
    assert_eq!(read_dacl_sddl(dir.path()), cwd_sddl_before, "relative migration must not rewrite the CWD ACL");
}
