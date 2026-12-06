//! Bounded FIFO session transfer scheduler (`FUT-03` / `ADR-010`).
//! Enforces strict FIFO ordering, global (`max_concurrent`) and per-host (`max_per_host`) caps,
//! RAII slot cleanup on dropped/panicked futures, valid `ChangeOperation` `fileTransfer` history
//! in SQLite `operations` (zero schema changes), and lock-interrupted `.sshbay-part.*` preservation.

use crate::commander_types::TransferInfo;
use crate::error::{AppError, AppResult};
use crate::storage::Store;
use crate::transfer_types::{
    load_transfer_settings, record_transfer_operation_history, save_transfer_settings,
    BandwidthLimiter, CancelReason, SpeedEma, TransferSettings,
};
pub use crate::transfer_types::{FinishUpdate, TransferRetrySpec};
use chrono::Utc;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::{broadcast, oneshot, Notify};

pub const MAX_QUEUED_JOBS: usize = 256;
const MAX_RETAINED_FINISHED: usize = 50;

struct JobEntry {
    info: TransferInfo,
    secondary_server_id: Option<String>,
    retry_spec: Option<TransferRetrySpec>,
    cancel_tx: Option<oneshot::Sender<CancelReason>>,
    ema: SpeedEma,
    running: bool,
    queued: bool,
    lock_interrupted: bool,
    history_recorded: bool,
}

impl JobEntry {
    fn touches_host(&self, sid: &str) -> bool {
        self.info.server_id == sid || self.secondary_server_id.as_deref() == Some(sid)
    }
}

pub struct TransferQueueState {
    store: Arc<Store>,
    events_tx: broadcast::Sender<(String, Value)>,
    jobs: Mutex<HashMap<String, JobEntry>>,
    order: Mutex<VecDeque<String>>,
    settings: Mutex<TransferSettings>,
    slot_notify: Arc<Notify>,
    pub limiter: BandwidthLimiter,
    close_confirmed: AtomicBool,
}

fn lock_unpoison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl TransferQueueState {
    pub fn new(store: Arc<Store>, events_tx: broadcast::Sender<(String, Value)>) -> Self {
        let settings = load_transfer_settings(store.db_path());
        let limiter = BandwidthLimiter::new(settings.bandwidth_limit_kbps);
        Self {
            store,
            events_tx,
            jobs: Mutex::new(HashMap::new()),
            order: Mutex::new(VecDeque::new()),
            settings: Mutex::new(settings),
            slot_notify: Arc::new(Notify::new()),
            limiter,
            close_confirmed: AtomicBool::new(false),
        }
    }

    pub fn get_settings(&self) -> TransferSettings { lock_unpoison(&self.settings).clone() }
    pub fn is_close_confirmed(&self) -> bool { self.close_confirmed.load(Ordering::SeqCst) }
    pub fn confirm_close(&self) { self.close_confirmed.store(true, Ordering::SeqCst); }
    pub fn active_or_queued_count(&self) -> usize {
        lock_unpoison(&self.jobs).values().filter(|j| j.running || j.queued).count()
    }
    pub fn list(&self) -> Vec<TransferInfo> {
        let jobs = lock_unpoison(&self.jobs);
        lock_unpoison(&self.order).iter().filter_map(|id| jobs.get(id).map(|j| j.info.clone())).collect()
    }
    pub fn update_settings(&self, next: TransferSettings) -> AppResult<TransferSettings> {
        let saved = save_transfer_settings(self.store.db_path(), next)?;
        *lock_unpoison(&self.settings) = saved.clone();
        self.limiter.set_limit_kbps(saved.bandwidth_limit_kbps);
        self.slot_notify.notify_waiters();
        Ok(saved)
    }

    pub fn get_retry_spec_if_inactive(&self, transfer_id: &str) -> AppResult<(TransferRetrySpec, Option<String>)> {
        let jobs = lock_unpoison(&self.jobs);
        let Some(entry) = jobs.get(transfer_id) else {
            return Err(AppError::not_found("transferNotFound", "Original transfer cannot be found."));
        };
        if entry.running || entry.queued {
            return Err(AppError::conflict("transferActive", "Cannot retry or abort a transfer while it is still active."));
        }
        let spec = entry
            .retry_spec
            .clone()
            .ok_or_else(|| AppError::not_found("transferNotFound", "Original transfer cannot be retried."))?;
        Ok((spec, entry.info.partial_path.clone()))
    }

    /// Validates that a job is inactive, prevents concurrent resumes of the same partial path,
    /// and clears `resumable`/`partial_path` on the superseded row before launching the retry.
    pub fn claim_retry(&self, transfer_id: &str, resume: bool) -> AppResult<TransferRetrySpec> {
        let (spec, updated_old) = {
            let mut jobs = lock_unpoison(&self.jobs);
            let (spec, partial_opt) = {
                let Some(entry) = jobs.get(transfer_id) else {
                    return Err(AppError::not_found("transferNotFound", "Original transfer cannot be retried."));
                };
                if entry.running || entry.queued {
                    return Err(AppError::conflict("transferActive", "Transfer is still active."));
                }
                let s = entry
                    .retry_spec
                    .clone()
                    .ok_or_else(|| AppError::not_found("transferNotFound", "Original transfer cannot be retried."))?;
                (s, entry.info.partial_path.clone())
            };
            if resume {
                if let Some(ref pp) = partial_opt {
                    let conflict = jobs.values().any(|j| {
                        (j.running || j.queued) && j.info.partial_path.as_deref() == Some(pp.as_str())
                    });
                    if conflict {
                        return Err(AppError::conflict(
                            "transferActive",
                            "Another active transfer is already resuming this partial file.",
                        ));
                    }
                }
            }
            let old_snap = jobs.get_mut(transfer_id).map(|e| {
                e.info.resumable = false;
                e.info.partial_path = None;
                e.info.clone()
            });
            (spec, old_snap)
        };
        if let Some(info) = updated_old {
            self.emit(&info);
        }
        Ok(spec)
    }

    fn emit(&self, info: &TransferInfo) {
        let _ = self.events_tx.send((
            "transfer-progress".into(),
            serde_json::to_value(info).unwrap_or(Value::Null),
        ));
    }

    pub fn enqueue(&self, info: TransferInfo, retry_spec: Option<TransferRetrySpec>) -> AppResult<oneshot::Receiver<CancelReason>> {
        self.enqueue_with_secondary(info, retry_spec, None)
    }

    pub fn enqueue_with_secondary(
        &self,
        info: TransferInfo,
        retry_spec: Option<TransferRetrySpec>,
        secondary_server_id: Option<String>,
    ) -> AppResult<oneshot::Receiver<CancelReason>> {
        let mut jobs = lock_unpoison(&self.jobs);
        let active_or_q = jobs.values().filter(|j| j.running || j.queued).count();
        if active_or_q >= MAX_QUEUED_JOBS {
            return Err(AppError::conflict(
                "transferQueueFull",
                format!("Transfer queue limit reached ({MAX_QUEUED_JOBS}). Wait for active jobs to finish."),
            ));
        }
        let (tx, rx) = oneshot::channel();
        let id = info.transfer_id.clone();
        self.emit(&info);
        jobs.insert(id.clone(), JobEntry {
            info, secondary_server_id, retry_spec, cancel_tx: Some(tx),
            ema: SpeedEma::new(), running: false, queued: true, lock_interrupted: false, history_recorded: false,
        });
        lock_unpoison(&self.order).push_front(id);
        Ok(rx)
    }

    /// Waits in strict FIFO order until global `max_concurrent` and per-host `max_per_host` slots allow running.
    pub async fn acquire_slot(&self, transfer_id: &str, server_id: &str) -> AppResult<()> {
        loop {
            let notified = self.slot_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut jobs = lock_unpoison(&self.jobs);
                let order = lock_unpoison(&self.order);
                let settings = lock_unpoison(&self.settings).clone();
                let Some(me) = jobs.get(transfer_id) else {
                    return Err(AppError::conflict("transferCancelled", "Transfer was cancelled while queued."));
                };
                if !me.queued {
                    return if me.lock_interrupted {
                        Err(AppError::conflict("sessionInterrupted", "Transfer interrupted because workspace locked."))
                    } else {
                        Err(AppError::conflict("transferCancelled", "Transfer was cancelled while queued."))
                    };
                }
                let running_total = jobs.values().filter(|j| j.running).count();
                let host_ok = |sid: &str| jobs.values().filter(|j| j.running && j.touches_host(sid)).count() < settings.max_per_host;
                let me_hosts_ok = host_ok(server_id) && me.secondary_server_id.as_deref().is_none_or(host_ok);
                if running_total < settings.max_concurrent && me_hosts_ok {
                    // Strict FIFO: check whether an older queued job is also eligible to start ahead of us.
                    let earlier_eligible = order.iter().rev().take_while(|id| id.as_str() != transfer_id).any(|id| {
                        jobs.get(id).is_some_and(|j| {
                            j.queued && host_ok(&j.info.server_id) && j.secondary_server_id.as_deref().is_none_or(host_ok)
                        })
                    });
                    if !earlier_eligible {
                        if let Some(entry) = jobs.get_mut(transfer_id) {
                            entry.queued = false;
                            entry.running = true;
                            entry.info.status = "running".into();
                            entry.info.started_at = Some(Utc::now().to_rfc3339());
                            self.emit(&entry.info);
                        }
                        return Ok(());
                    }
                }
            }
            notified.await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_progress(
        &self,
        id: &str,
        bytes: u64,
        total: u64,
        status: &str,
        files_completed: Option<u64>,
        files_total: Option<u64>,
        partial_path: Option<String>,
    ) {
        let snap = {
            let mut jobs = lock_unpoison(&self.jobs);
            jobs.get_mut(id).map(|entry| {
                entry.info.bytes_transferred = bytes;
                if total > 0 {
                    entry.info.total_bytes = total;
                }
                entry.info.status = status.into();
                let (speed, eta) = entry.ema.update(bytes, entry.info.total_bytes);
                entry.info.speed_bytes_per_sec = speed;
                entry.info.eta_seconds = eta;
                if let Some(fc) = files_completed {
                    entry.info.files_completed = Some(fc);
                }
                if let Some(ft) = files_total {
                    entry.info.files_total = Some(ft);
                }
                if partial_path.is_some() {
                    entry.info.partial_path = partial_path;
                }
                entry.info.clone()
            })
        };
        if let Some(info) = snap {
            self.emit(&info);
        }
    }

    pub fn finish(&self, id: &str, status: &str, upd: FinishUpdate) -> Option<TransferInfo> {
        let (finished, should_record) = {
            let mut jobs = lock_unpoison(&self.jobs);
            match jobs.get_mut(id) {
                Some(entry) => {
                    let was_lock = entry.lock_interrupted && status != "completed";
                    let final_status = if was_lock { "interrupted" } else { status };
                    entry.running = false;
                    entry.queued = false;
                    entry.cancel_tx = None;
                    if let Some(b) = upd.bytes { entry.info.bytes_transferred = b; }
                    if let Some(t) = upd.total { entry.info.total_bytes = t; }
                    entry.info.status = final_status.into();
                    if upd.sha256.is_some() || final_status == "completed" { entry.info.sha256 = upd.sha256; }
                    if !was_lock {
                        entry.info.error_code = upd.error_code;
                        entry.info.error = upd.error;
                    }
                    entry.info.speed_bytes_per_sec = None;
                    entry.info.eta_seconds = None;
                    if let Some(dst) = upd.dest_override { entry.info.dest_path = dst; }
                    if let Some(fc) = upd.files_completed { entry.info.files_completed = Some(fc); }
                    if let Some(ft) = upd.files_total { entry.info.files_total = Some(ft); }
                    if upd.symlinks_skipped.is_some() { entry.info.symlinks_skipped = upd.symlinks_skipped; }
                    if upd.files_skipped.is_some() { entry.info.files_skipped = upd.files_skipped; }
                    if final_status == "completed" || final_status == "cancelled" {
                        entry.info.partial_path = None;
                        entry.info.resumable = false;
                    } else {
                        entry.info.resumable = entry.info.partial_path.is_some()
                            && entry.info.protocol_used.as_deref() == Some("sftp");
                    }
                    if entry.info.finished_at.is_none() {
                        entry.info.finished_at = Some(Utc::now().to_rfc3339());
                    }
                    let record = !entry.history_recorded;
                    entry.history_recorded = true;
                    (Some(entry.info.clone()), record)
                }
                None => (None, false),
            }
        };
        self.prune_finished();
        self.slot_notify.notify_waiters();
        if let Some(ref info) = finished {
            self.emit(info);
            if should_record {
                self.record_operation_history(info);
            }
        }
        finished
    }

    /// Invoked by `TransferSlotGuard::drop` if a transfer future is dropped or panics before `finish()`.
    pub fn abort_abandoned(&self, transfer_id: &str) {
        let needs_finish = {
            let jobs = lock_unpoison(&self.jobs);
            jobs.get(transfer_id).is_some_and(|e| e.running || e.queued)
        };
        if needs_finish {
            let _ = self.finish(
                transfer_id,
                "cancelled",
                FinishUpdate {
                    error_code: Some("transferCancelled".into()),
                    error: Some("Transfer ended before completion.".into()),
                    ..Default::default()
                },
            );
        }
    }

    pub fn cancel(&self, transfer_id: &str) -> bool {
        let snap = {
            let mut jobs = lock_unpoison(&self.jobs);
            let Some(entry) = jobs.get_mut(transfer_id) else {
                return false;
            };
            if !entry.running && !entry.queued {
                return false;
            }
            if let Some(tx) = entry.cancel_tx.take() {
                let _ = tx.send(CancelReason::UserCancel);
            }
            let was_queued = entry.queued;
            if was_queued {
                entry.queued = false;
                entry.info.status = "cancelled".into();
                entry.info.error_code = Some("transferCancelled".into());
                entry.info.error = Some("Transfer cancelled.".into());
                entry.info.resumable = false;
                entry.info.partial_path = None;
                entry.info.finished_at = Some(Utc::now().to_rfc3339());
                entry.history_recorded = true;
                Some((entry.info.clone(), true))
            } else {
                // Keep `entry.running = true` until worker teardown completes to preserve slot caps.
                Some((entry.info.clone(), false))
            }
        };
        self.prune_finished();
        self.slot_notify.notify_waiters();
        if let Some((info, finalized)) = snap {
            if finalized {
                self.emit(&info);
                self.record_operation_history(&info);
            }
        }
        true
    }

    pub fn cancel_for_server(&self, server_id: &str) {
        let ids: Vec<String> = lock_unpoison(&self.jobs)
            .values()
            .filter(|j| j.touches_host(server_id) && (j.running || j.queued))
            .map(|j| j.info.transfer_id.clone())
            .collect();
        for id in ids { let _ = self.cancel(&id); }
    }

    pub fn cancel_all(&self) {
        let ids: Vec<String> = lock_unpoison(&self.jobs)
            .values()
            .filter(|j| j.running || j.queued)
            .map(|j| j.info.transfer_id.clone())
            .collect();
        for id in ids { let _ = self.cancel(&id); }
    }

    /// Windows Lock / Suspend teardown: signals `CancelReason::LockInterrupt` so SFTP workers
    /// preserve `.sshbay-part.*` files and marks jobs `interrupted` so they can resume after signing back in.
    pub fn interrupt_all_for_lock(&self) {
        let mut emitted = Vec::new();
        {
            let mut jobs = lock_unpoison(&self.jobs);
            for entry in jobs.values_mut() {
                if !entry.running && !entry.queued {
                    continue;
                }
                entry.lock_interrupted = true;
                if let Some(tx) = entry.cancel_tx.take() {
                    let _ = tx.send(CancelReason::LockInterrupt);
                }
                entry.queued = false;
                entry.info.status = "interrupted".into();
                entry.info.error_code = Some("sessionInterrupted".into());
                entry.info.error = Some("Transfer interrupted because Windows locked or suspended.".into());
                entry.info.resumable = entry.info.partial_path.is_some()
                    && entry.info.protocol_used.as_deref() == Some("sftp");
                entry.info.finished_at = Some(Utc::now().to_rfc3339());
                let record = !entry.history_recorded;
                entry.history_recorded = true;
                emitted.push((entry.info.clone(), record));
            }
        }
        self.slot_notify.notify_waiters();
        for (info, record) in emitted {
            self.emit(&info);
            if record {
                self.record_operation_history(&info);
            }
        }
    }

    pub fn clear_finished(&self) -> usize {
        let mut jobs = lock_unpoison(&self.jobs);
        let mut order = lock_unpoison(&self.order);
        let before = jobs.len();
        jobs.retain(|_, j| j.running || j.queued);
        order.retain(|id| jobs.contains_key(id));
        before.saturating_sub(jobs.len())
    }

    pub fn mark_partial_aborted(&self, transfer_id: &str) -> Option<TransferInfo> {
        let snap = {
            let mut jobs = lock_unpoison(&self.jobs);
            jobs.get_mut(transfer_id).and_then(|entry| {
                if entry.running || entry.queued {
                    return None;
                }
                entry.info.partial_path = None;
                entry.info.resumable = false;
                entry.info.status = "cancelled".into();
                entry.info.error = Some("Partial file removed.".into());
                Some(entry.info.clone())
            })
        };
        if let Some(ref info) = snap {
            self.emit(info);
        }
        snap
    }

    fn prune_finished(&self) {
        let mut jobs = lock_unpoison(&self.jobs);
        let mut order = lock_unpoison(&self.order);
        let mut finished_seen = 0usize;
        let mut remove_ids = Vec::new();
        for id in order.iter() {
            if let Some(entry) = jobs.get(id) {
                if !entry.running && !entry.queued {
                    finished_seen += 1;
                    if finished_seen > MAX_RETAINED_FINISHED {
                        remove_ids.push(id.clone());
                    }
                }
            }
        }
        for id in &remove_ids {
            jobs.remove(id);
        }
        order.retain(|id| jobs.contains_key(id));
    }

    fn record_operation_history(&self, info: &TransferInfo) {
        record_transfer_operation_history(&self.store, &self.events_tx, info);
    }
}
