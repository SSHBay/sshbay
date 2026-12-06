//! Background polling loop and pinned known_hosts lease handling for ObservationManager.

use crate::collector_fence::{
    log_fence_discard, record_metric_minute_fenced, verify_collector_fence, CollectorFence,
};
use crate::collectors::{collect_metrics, collect_updates, collect_workloads};
use crate::extensions::MetricAlertEvent;
use crate::observations::{push_ring, ObservationManager};
pub(crate) use crate::observations_probe::probe_target_for_os;
use crate::observations_types::FenceVerdict;
use crate::ssh::{acquire_pinned_known_hosts, PinnedKnownHostsLease, SshAliasBinding};
use crate::storage::VerifiedTarget;
use chrono::{Timelike, Utc};
use std::sync::Arc;
use tokio::sync::Notify;

fn session_revision_matches(mgr: &ObservationManager, server_id: &str, expected_rev: u64) -> bool {
    mgr.sessions
        .lock()
        .unwrap()
        .get(server_id)
        .is_some_and(|s| s.session_rev == expected_rev)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn poll_loop(
    mgr: Arc<ObservationManager>,
    server_id: String,
    fence: CollectorFence,
    binding: SshAliasBinding,
    target: VerifiedTarget,
    wake_metrics: Arc<Notify>,
    wake_workloads: Arc<Notify>,
    wake_updates: Arc<Notify>,
) {
    let mut next_metrics = tokio::time::Instant::now();
    let mut next_workloads = tokio::time::Instant::now();
    let mut next_updates = tokio::time::Instant::now();

    loop {
        if !session_revision_matches(&mgr, &server_id, fence.session_revision) {
            return;
        }
        let now = tokio::time::Instant::now();

        if now >= next_metrics {
            next_metrics = now + std::time::Duration::from_secs(10);
            let Some(lease) = lease_or_handle(&mgr, &server_id, fence.session_revision, &binding, &target.host_key, "metrics") else {
                if !session_revision_matches(&mgr, &server_id, fence.session_revision) {
                    return;
                }
                continue;
            };
            match collect_metrics(&binding, Some(&lease.path)).await {
                Ok(sample)
                    if sample.identity.machine_id == target.machine_id
                        && sample.identity.host_key == target.host_key =>
                {
                    // CollectorFence Site 2: verify live session_revision + SQLite fence before persisting or emitting.
                    if !session_revision_matches(&mgr, &server_id, fence.session_revision) {
                        return;
                    }
                    let bucket = Utc::now()
                        .with_second(0)
                        .and_then(|d| d.with_nanosecond(0))
                        .unwrap_or_else(Utc::now)
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                    let recorded = record_metric_minute_fenced(
                        mgr.store.db_path(),
                        &fence,
                        &server_id,
                        &sample.identity.boot_id,
                        &bucket,
                        sample.cpu_percent,
                        sample.memory_percent,
                        sample.disk_percent,
                        sample.uptime_seconds.map(|u| u as f64),
                    );
                    match mgr.settle_fence_check(&server_id, fence.session_revision, "metrics", recorded) {
                        FenceVerdict::Holds => {}
                        FenceVerdict::Broken => return,
                        FenceVerdict::Unchecked => continue,
                    }
                    if !session_revision_matches(&mgr, &server_id, fence.session_revision) {
                        return;
                    }
                    // A stored sample was checked against this fence, so it carries the SSH generation.
                    if let Some(generation) = fence.profile_generation {
                        let name = mgr
                            .store
                            .get_server(&server_id)
                            .map(|p| p.display_name)
                            .unwrap_or_else(|_| binding.alias.clone());
                        mgr.dispatch_sample_hook(MetricAlertEvent {
                            asset_id: fence.asset_id.clone(),
                            identity_epoch: fence.identity_epoch,
                            profile_generation: generation,
                            server_id: server_id.clone(),
                            display_name: name,
                            alias: binding.alias.clone(),
                            cpu: sample.cpu_percent,
                            memory: sample.memory_percent,
                            disk: sample.disk_percent,
                            observed_at: sample.identity.observed_at.clone(),
                        });
                    }
                    if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                        if sess.session_rev != fence.session_revision {
                            return;
                        }
                        push_ring(&mut sess.cpu_history, sample.cpu_percent);
                        push_ring(&mut sess.memory_history, sample.memory_percent);
                        push_ring(&mut sess.disk_history, sample.disk_percent);
                        sess.metrics = Some(sample);
                        sess.errors.remove("metrics");
                    }
                    mgr.emit_change(&server_id);
                }
                Ok(_) => {
                    mgr.disconnect_if_revision(&server_id, fence.session_revision);
                    return;
                }
                Err(err) => {
                    if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                        if sess.session_rev == fence.session_revision {
                            sess.errors.insert("metrics".into(), err.code);
                        }
                    }
                    next_metrics = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
                    mgr.emit_change(&server_id);
                }
            }
        }

        if tokio::time::Instant::now() >= next_workloads {
            next_workloads = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            if let Some(lease) = lease_or_handle(&mgr, &server_id, fence.session_revision, &binding, &target.host_key, "workloads") {
                match collect_workloads(&binding, Some(&lease.path)).await {
                    Ok(sample)
                        if sample.identity.machine_id == target.machine_id
                            && sample.identity.host_key == target.host_key =>
                    {
                        if !session_revision_matches(&mgr, &server_id, fence.session_revision) {
                            return;
                        }
                        let checked = verify_collector_fence(mgr.store.db_path(), &fence);
                        match mgr.settle_fence_check(&server_id, fence.session_revision, "workloads", checked) {
                            FenceVerdict::Holds => {}
                            FenceVerdict::Broken => return log_fence_discard("workloads", &server_id, &fence.asset_id, fence.identity_epoch, fence.profile_generation, fence.session_revision),
                            FenceVerdict::Unchecked => continue,
                        }
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                            if sess.session_rev != fence.session_revision {
                                return;
                            }
                            sess.workloads = Some(sample);
                            sess.errors.remove("workloads");
                        }
                        mgr.emit_change(&server_id);
                    }
                    Ok(_) => {
                        mgr.disconnect_if_revision(&server_id, fence.session_revision);
                        return;
                    }
                    Err(err) => {
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                            if sess.session_rev == fence.session_revision {
                                sess.errors.insert("workloads".into(), err.code);
                            }
                        }
                        mgr.emit_change(&server_id);
                    }
                }
            } else if !session_revision_matches(&mgr, &server_id, fence.session_revision) {
                return;
            }
        }

        if tokio::time::Instant::now() >= next_updates {
            next_updates = tokio::time::Instant::now() + std::time::Duration::from_secs(600);
            if let Some(lease) = lease_or_handle(&mgr, &server_id, fence.session_revision, &binding, &target.host_key, "updates") {
                match collect_updates(&binding, Some(&lease.path)).await {
                    Ok(sample)
                        if sample.identity.machine_id == target.machine_id
                            && sample.identity.host_key == target.host_key =>
                    {
                        if !session_revision_matches(&mgr, &server_id, fence.session_revision) {
                            return;
                        }
                        let checked = verify_collector_fence(mgr.store.db_path(), &fence);
                        match mgr.settle_fence_check(&server_id, fence.session_revision, "updates", checked) {
                            FenceVerdict::Holds => {}
                            FenceVerdict::Broken => return log_fence_discard("updates", &server_id, &fence.asset_id, fence.identity_epoch, fence.profile_generation, fence.session_revision),
                            FenceVerdict::Unchecked => continue,
                        }
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                            if sess.session_rev != fence.session_revision {
                                return;
                            }
                            sess.updates = Some(sample);
                            sess.errors.remove("updates");
                        }
                        mgr.emit_change(&server_id);
                    }
                    Ok(_) => {
                        mgr.disconnect_if_revision(&server_id, fence.session_revision);
                        return;
                    }
                    Err(err) => {
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                            if sess.session_rev == fence.session_revision {
                                sess.errors.insert("updates".into(), err.code);
                            }
                        }
                        next_updates = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
                        mgr.emit_change(&server_id);
                    }
                }
            } else if !session_revision_matches(&mgr, &server_id, fence.session_revision) {
                return;
            }
        }

        let earliest = next_metrics.min(next_workloads).min(next_updates);
        tokio::select! {
            _ = tokio::time::sleep_until(earliest) => {}
            _ = wake_metrics.notified() => { next_metrics = tokio::time::Instant::now(); }
            _ = wake_workloads.notified() => { next_workloads = tokio::time::Instant::now(); }
            _ = wake_updates.notified() => { next_updates = tokio::time::Instant::now(); }
        }
    }
}

fn lease_or_handle(
    mgr: &ObservationManager,
    server_id: &str,
    expected_rev: u64,
    binding: &SshAliasBinding,
    host_key: &str,
    area: &str,
) -> Option<PinnedKnownHostsLease> {
    match acquire_pinned_known_hosts(&mgr.data_dir, binding, host_key) {
        Ok(lease) => Some(lease),
        Err(err) => {
            if matches!(
                err.code.as_str(),
                "hostTrustRequired" | "hostKeyRevoked" | "hostKeyMismatch" | "hostKeyMissing"
            ) {
                mgr.disconnect_if_revision(server_id, expected_rev);
            } else {
                let updated = if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(server_id) {
                    if sess.session_rev == expected_rev {
                        sess.errors.insert(area.into(), err.code);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if updated {
                    mgr.emit_change(server_id);
                }
            }
            None
        }
    }
}
