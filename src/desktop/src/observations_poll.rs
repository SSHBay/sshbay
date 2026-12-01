//! Background polling loop and pinned known_hosts lease handling for ObservationManager.

use crate::collectors::{collect_metrics, collect_updates, collect_workloads};
use crate::extensions::MetricAlertEvent;
use crate::observations::{push_ring, ObservationManager};
use crate::ssh::{acquire_pinned_known_hosts, PinnedKnownHostsLease, SshAliasBinding};
use crate::storage::VerifiedTarget;
use chrono::{Timelike, Utc};
use std::sync::Arc;
use tokio::sync::Notify;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn poll_loop(
    mgr: Arc<ObservationManager>,
    server_id: String,
    generation: i64,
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
        let now = tokio::time::Instant::now();

        if now >= next_metrics {
            next_metrics = now + std::time::Duration::from_secs(10);
            let Some(lease) = lease_or_handle(&mgr, &server_id, &binding, &target.host_key, "metrics") else {
                if !mgr.sessions.lock().unwrap().contains_key(&server_id) {
                    return;
                }
                continue;
            };
            match collect_metrics(&binding, Some(&lease.path)).await {
                Ok(sample)
                    if sample.identity.machine_id == target.machine_id
                        && sample.identity.host_key == target.host_key =>
                {
                    let bucket = Utc::now()
                        .with_second(0)
                        .and_then(|d| d.with_nanosecond(0))
                        .unwrap_or_else(Utc::now)
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                    let _ = mgr.store.record_metric_minute(
                        &server_id,
                        generation,
                        &sample.identity.boot_id,
                        &bucket,
                        sample.cpu_percent,
                        sample.memory_percent,
                        sample.disk_percent,
                        sample.uptime_seconds.map(|u| u as f64),
                    );
                    if let Some(hook) = mgr.sample_hook.lock().unwrap().clone() {
                        let name = mgr
                            .store
                            .get_server(&server_id)
                            .map(|p| p.display_name)
                            .unwrap_or_else(|_| binding.alias.clone());
                        hook(MetricAlertEvent {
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
                        push_ring(&mut sess.cpu_history, sample.cpu_percent);
                        push_ring(&mut sess.memory_history, sample.memory_percent);
                        push_ring(&mut sess.disk_history, sample.disk_percent);
                        sess.metrics = Some(sample);
                        sess.errors.remove("metrics");
                    }
                    mgr.emit_change(&server_id);
                }
                Ok(_) => {
                    mgr.disconnect(&server_id);
                    return;
                }
                Err(err) => {
                    if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                        sess.errors.insert("metrics".into(), err.code);
                    }
                    next_metrics = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
                    mgr.emit_change(&server_id);
                }
            }
        }

        if tokio::time::Instant::now() >= next_workloads {
            next_workloads = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            if let Some(lease) = lease_or_handle(&mgr, &server_id, &binding, &target.host_key, "workloads") {
                match collect_workloads(&binding, Some(&lease.path)).await {
                    Ok(sample)
                        if sample.identity.machine_id == target.machine_id
                            && sample.identity.host_key == target.host_key =>
                    {
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                            sess.workloads = Some(sample);
                            sess.errors.remove("workloads");
                        }
                        mgr.emit_change(&server_id);
                    }
                    Ok(_) => {
                        mgr.disconnect(&server_id);
                        return;
                    }
                    Err(err) => {
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                            sess.errors.insert("workloads".into(), err.code);
                        }
                        mgr.emit_change(&server_id);
                    }
                }
            } else if !mgr.sessions.lock().unwrap().contains_key(&server_id) {
                return;
            }
        }

        if tokio::time::Instant::now() >= next_updates {
            next_updates = tokio::time::Instant::now() + std::time::Duration::from_secs(600);
            if let Some(lease) = lease_or_handle(&mgr, &server_id, &binding, &target.host_key, "updates") {
                match collect_updates(&binding, Some(&lease.path)).await {
                    Ok(sample)
                        if sample.identity.machine_id == target.machine_id
                            && sample.identity.host_key == target.host_key =>
                    {
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                            sess.updates = Some(sample);
                            sess.errors.remove("updates");
                        }
                        mgr.emit_change(&server_id);
                    }
                    Ok(_) => {
                        mgr.disconnect(&server_id);
                        return;
                    }
                    Err(err) => {
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                            sess.errors.insert("updates".into(), err.code);
                        }
                        next_updates = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
                        mgr.emit_change(&server_id);
                    }
                }
            } else if !mgr.sessions.lock().unwrap().contains_key(&server_id) {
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
    binding: &SshAliasBinding,
    host_key: &str,
    area: &str,
) -> Option<PinnedKnownHostsLease> {
    match acquire_pinned_known_hosts(&mgr.data_dir, binding, host_key) {
        Ok(lease) => Some(lease),
        Err(err) => {
            if err.code == "hostTrustRequired" {
                mgr.disconnect(server_id);
            } else {
                if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(server_id) {
                    sess.errors.insert(area.into(), err.code);
                }
                mgr.emit_change(server_id);
            }
            None
        }
    }
}
