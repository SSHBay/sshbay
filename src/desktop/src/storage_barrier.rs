//! Per-DB drain-counted SQLite maintenance barrier (`ManagedConn`, `ExclusiveMaintenanceGuard`)
//! and cancellable background task lifecycle tracker (`TaskTracker`) (ADR-008).

use crate::error::{AppError, AppResult};
use rusqlite::Connection;
use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const BARRIER_WAIT_SECS: u64 = 15;

/// Tracks cancellable background loops and detached async DB writers for clean recovery shutdown.
pub struct TaskTracker {
    cancel_tx: watch::Sender<bool>,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl Default for TaskTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskTracker {
    pub fn new() -> Self {
        let (cancel_tx, _) = watch::channel(false);
        Self { cancel_tx, handles: Mutex::new(Vec::new()) }
    }

    pub fn subscribe_cancel(&self) -> watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }

    pub fn is_cancelled(&self) -> bool {
        *self.cancel_tx.borrow()
    }

    pub fn track_handle(&self, handle: JoinHandle<()>) {
        let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        if *self.cancel_tx.borrow() {
            handle.abort();
            return;
        }
        guard.retain(|h| !h.is_finished());
        guard.push(handle);
    }

    pub fn spawn_tracked<F>(&self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        if *self.cancel_tx.borrow() {
            return;
        }
        guard.retain(|h| !h.is_finished());
        let handle = if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(fut)
        } else {
            tauri::async_runtime::handle().inner().spawn(fut)
        };
        guard.push(handle);
    }

    pub async fn cancel_and_await_all(&self, timeout: Duration) {
        let pending = {
            let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            self.cancel_tx.send_replace(true);
            std::mem::take(&mut *guard)
        };
        let deadline = Instant::now() + timeout;
        for mut handle in pending {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                handle.abort();
                let _ = handle.await;
                continue;
            }
            if tokio::time::timeout(rem, &mut handle).await.is_err() {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

#[derive(Default)]
struct BarrierState {
    active_readers: usize,
    exclusive: bool,
    sealed: bool,
}

struct BarrierEntry {
    state: Mutex<BarrierState>,
    cv: Condvar,
}

static BARRIERS: OnceLock<Mutex<HashMap<PathBuf, Arc<BarrierEntry>>>> = OnceLock::new();

pub fn normalize_db_key(path: &Path) -> PathBuf {
    let raw_parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().unwrap_or(path.as_os_str());
    let base = fs::canonicalize(raw_parent).unwrap_or_else(|_| {
        let joined = if raw_parent.is_absolute() {
            raw_parent.to_path_buf()
        } else {
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(raw_parent)
        };
        lexical_normalize(&joined)
    });
    let full = base.join(file_name);
    #[cfg(windows)]
    {
        let s = full.to_string_lossy();
        let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
        PathBuf::from(trimmed.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        full
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn barrier_for(db_path: &Path) -> Arc<BarrierEntry> {
    let key = normalize_db_key(db_path);
    let map = BARRIERS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(key)
        .or_insert_with(|| Arc::new(BarrierEntry { state: Mutex::new(BarrierState::default()), cv: Condvar::new() }))
        .clone()
}

pub struct SqliteReadPermit {
    entry: Arc<BarrierEntry>,
}

impl Drop for SqliteReadPermit {
    fn drop(&mut self) {
        let mut st = self.entry.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active_readers = st.active_readers.saturating_sub(1);
        self.entry.cv.notify_all();
    }
}

/// Hardened SQLite connection holding an active maintenance-barrier read permit.
///
/// SAFETY INVARIANT: `conn` MUST remain declared before `_permit` AND explicitly dropped in
/// `Drop::drop` before `_permit` releases `active_readers`, so OS SQLite handles are guaranteed
/// closed before `acquire_exclusive_maintenance` proceeds. Never reorder these fields.
pub struct ManagedConn {
    conn: Option<Connection>,
    _permit: SqliteReadPermit,
}

impl ManagedConn {
    pub fn new(conn: Connection, permit: SqliteReadPermit) -> Self {
        Self { conn: Some(conn), _permit: permit }
    }
}

impl Deref for ManagedConn {
    type Target = Connection;
    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("ManagedConn used after drop")
    }
}

impl DerefMut for ManagedConn {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.conn.as_mut().expect("ManagedConn used after drop")
    }
}

impl Drop for ManagedConn {
    fn drop(&mut self) {
        drop(self.conn.take());
    }
}

pub struct ExclusiveMaintenanceGuard {
    entry: Arc<BarrierEntry>,
    sealed_on_drop: bool,
}

impl ExclusiveMaintenanceGuard {
    pub fn seal_for_downgrade_exit(&mut self) {
        self.sealed_on_drop = true;
        let mut st = self.entry.state.lock().unwrap_or_else(|e| e.into_inner());
        st.sealed = true;
        self.entry.cv.notify_all();
    }
}

impl Drop for ExclusiveMaintenanceGuard {
    fn drop(&mut self) {
        let mut st = self.entry.state.lock().unwrap_or_else(|e| e.into_inner());
        st.exclusive = false;
        if self.sealed_on_drop {
            st.sealed = true;
        }
        self.entry.cv.notify_all();
    }
}

pub fn acquire_db_read_permit(db_path: &Path) -> AppResult<SqliteReadPermit> {
    let entry = barrier_for(db_path);
    let deadline = Instant::now() + Duration::from_secs(BARRIER_WAIT_SECS);
    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if st.sealed {
            return Err(AppError::unavailable(
                "databaseMaintenanceLocked",
                "The local database was restored to a pre-v4 schema. Restart SSHBay to continue.",
            ));
        }
        if !st.exclusive {
            st.active_readers += 1;
            return Ok(SqliteReadPermit { entry: entry.clone() });
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(AppError::unavailable(
                "databaseMaintenanceLocked",
                "The local database is locked for maintenance. Try again in a moment.",
            ));
        }
        let (next, _) = entry.cv.wait_timeout(st, rem).unwrap_or_else(|e| e.into_inner());
        st = next;
    }
}

pub fn acquire_exclusive_maintenance(db_path: &Path, timeout: Duration) -> AppResult<ExclusiveMaintenanceGuard> {
    let entry = barrier_for(db_path);
    let deadline = Instant::now() + timeout;
    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if st.sealed {
            return Err(AppError::unavailable(
                "databaseMaintenanceLocked",
                "The local database is already sealed for restart.",
            ));
        }
        if !st.exclusive {
            break;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(AppError::unavailable("databaseBusy", "Another database maintenance operation is in progress."));
        }
        let (next, _) = entry.cv.wait_timeout(st, rem).unwrap_or_else(|e| e.into_inner());
        st = next;
    }
    st.exclusive = true;
    while st.active_readers > 0 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            st.exclusive = false;
            entry.cv.notify_all();
            return Err(AppError::unavailable(
                "databaseBusy",
                "Timed out waiting for active database connections to close.",
            ));
        }
        let (next, _) = entry.cv.wait_timeout(st, rem).unwrap_or_else(|e| e.into_inner());
        st = next;
    }
    Ok(ExclusiveMaintenanceGuard { entry: entry.clone(), sealed_on_drop: false })
}

pub fn downgrade_seal_marker_path(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".downgrade-sealed");
    PathBuf::from(os)
}

pub fn write_downgrade_seal_marker(db_path: &Path) -> AppResult<()> {
    let marker = downgrade_seal_marker_path(db_path);
    crate::acl::write_atomic(&marker, b"downgrade-sealed\n")
}

pub fn clear_downgrade_seal_marker(db_path: &Path) {
    let _ = fs::remove_file(downgrade_seal_marker_path(db_path));
}

pub fn has_downgrade_seal_marker(db_path: &Path) -> bool {
    fs::symlink_metadata(downgrade_seal_marker_path(db_path)).is_ok()
}

pub fn disable_ckpt_on_close(conn: &Connection) {
    let _ = conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true);
}

/// Reads SQLite header `user_version` (bytes 60..64) without opening SQLite or creating WAL/SHM
/// sidecars when no non-empty `-wal` or `-journal` sidecar is present.
pub fn peek_sqlite_user_version_non_mutating(db_path: &Path) -> AppResult<Option<i32>> {
    use std::io::Read;
    for suffix in ["-wal", "-journal"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        if fs::symlink_metadata(PathBuf::from(os)).is_ok_and(|m| m.len() > 0) {
            return Ok(None);
        }
    }
    let Ok(mut f) = fs::File::open(db_path) else {
        return Ok(None);
    };
    let Ok(meta) = f.metadata() else { return Ok(None) };
    if meta.len() < 64 {
        return Ok(None);
    }
    let mut hdr = [0u8; 64];
    if f.read_exact(&mut hdr).is_err() || &hdr[0..16] != b"SQLite format 3\0" {
        return Ok(None);
    }
    Ok(Some(i32::from_be_bytes([hdr[60], hdr[61], hdr[62], hdr[63]])))
}

#[cfg(any(test, debug_assertions, feature = "test-hooks"))]
#[doc(hidden)]
pub fn clear_downgrade_seal_for_test(db_path: &Path) {
    clear_downgrade_seal_marker(db_path);
    let entry = barrier_for(db_path);
    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
    st.sealed = false;
    entry.cv.notify_all();
}

pub fn active_reader_count(db_path: &Path) -> usize {
    let entry = barrier_for(db_path);
    let count = entry.state.lock().unwrap_or_else(|e| e.into_inner()).active_readers;
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn task_tracker_cancel_works_with_zero_receivers_and_aborts_late_tracks() {
        let tracker = TaskTracker::new();
        tracker.cancel_and_await_all(Duration::from_secs(1)).await;
        assert!(tracker.is_cancelled(), "cancel_and_await_all must store true even with zero receivers");

        let late = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let abort_check = late.abort_handle();
        tracker.track_handle(late);
        tokio::task::yield_now().await;
        assert!(abort_check.is_finished(), "track_handle after cancel must abort immediately");
    }
}
