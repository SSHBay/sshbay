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
        guard.retain(|h| !h.is_finished());
        guard.push(handle);
    }

    pub fn spawn_tracked<F>(&self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.is_cancelled() {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            self.track_handle(rt.spawn(fut));
        } else {
            self.track_handle(tauri::async_runtime::handle().inner().spawn(fut));
        }
    }

    pub async fn cancel_and_await_all(&self, timeout: Duration) {
        let _ = self.cancel_tx.send(true);
        let pending = {
            let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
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

pub fn clear_downgrade_seal_for_test(db_path: &Path) {
    let entry = barrier_for(db_path);
    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
    st.sealed = false;
    st.exclusive = false;
    entry.cv.notify_all();
}

pub fn active_reader_count(db_path: &Path) -> usize {
    let entry = barrier_for(db_path);
    let count = entry.state.lock().unwrap_or_else(|e| e.into_inner()).active_readers;
    count
}
