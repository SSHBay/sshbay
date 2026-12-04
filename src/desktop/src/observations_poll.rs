//! Background polling loop and pinned known_hosts lease handling for ObservationManager.

use crate::asset_model::ProbedOsMetadata;
use crate::collector_fence::{
    log_fence_discard, record_metric_minute_fenced, verify_collector_fence, CollectorFence,
};
use crate::collectors::{collect_metrics, collect_updates, collect_workloads, probe_host};
use crate::error::{AppError, AppResult};
use crate::extensions::MetricAlertEvent;
use crate::observations::{push_ring, ObservationManager};
use crate::observations_types::FenceVerdict;
use crate::ssh::{acquire_pinned_known_hosts, PinnedKnownHostsLease, SshAliasBinding};
use crate::ssh_os_probe::probe_ssh_os;
use crate::storage::VerifiedTarget;
use chrono::{Timelike, Utc};
use std::sync::Arc;
use tokio::sync::Notify;

fn format_non_linux_machine_id(fam: &str, raw_mid: Option<&str>) -> String {
    match raw_mid.map(str::trim).filter(|s| !s.is_empty()) {
        Some(mid) => format!("non-linux:{fam}:{mid}"),
        None => format!("non-linux:{fam}"),
    }
}

/// Platform-safe initial SSH identity & OS probe avoiding Linux-only Python on unknown/non-Linux hosts.
pub(crate) async fn probe_target_for_os(
    binding: &SshAliasBinding,
    current_os: &str,
    needs_os_meta: bool,
) -> AppResult<(VerifiedTarget, Option<ProbedOsMetadata>, String)> {
    probe_target_for_os_with(
        binding,
        current_os,
        needs_os_meta,
        || probe_host(binding, None),
        || probe_ssh_os(binding, None),
    )
    .await
}

pub(crate) async fn probe_target_for_os_with<FP, FutP, FO, FutO>(
    binding: &SshAliasBinding,
    current_os: &str,
    needs_os_meta: bool,
    mut run_linux_probe: FP,
    mut run_os_probe: FO,
) -> AppResult<(VerifiedTarget, Option<ProbedOsMetadata>, String)>
where
    FP: FnMut() -> FutP,
    FutP: std::future::Future<Output = AppResult<crate::collectors::LinuxIdentity>>,
    FO: FnMut() -> FutO,
    FutO: std::future::Future<Output = AppResult<crate::ssh_os_probe::SshOsProbeResult>>,
{
    if current_os == "linux" {
        return match run_linux_probe().await {
            Ok(id) => {
                let meta = if needs_os_meta {
                    match run_os_probe().await {
                        Ok(os_res) if os_res.authenticated && os_res.os_family == "linux" => {
                            os_res.to_probed_metadata()
                        }
                        _ => ProbedOsMetadata {
                            os_family: "linux".into(),
                            os_distro: None,
                            os_version: None,
                            os_build: None,
                            arch: None,
                            machine_id: None,
                        },
                    }
                } else {
                    ProbedOsMetadata {
                        os_family: "linux".into(),
                        os_distro: None,
                        os_version: None,
                        os_build: None,
                        arch: None,
                        machine_id: None,
                    }
                };
                Ok((
                    VerifiedTarget {
                        host_key: id.host_key,
                        machine_id: id.machine_id,
                        account: id.account,
                        endpoint: binding.endpoint(),
                    },
                    Some(meta),
                    "linux".into(),
                ))
            }
            Err(linux_err) => match run_os_probe().await {
                Ok(os_res)
                    if os_res.authenticated
                        && os_res.host_key.is_some()
                        && matches!(os_res.os_family.as_str(), "windows" | "macos" | "other") =>
                {
                    let fam = os_res.os_family.clone();
                    let meta = os_res.to_probed_metadata();
                    let mid = format_non_linux_machine_id(&fam, os_res.machine_id.as_deref());
                    Ok((
                        VerifiedTarget {
                            host_key: os_res.host_key.unwrap_or_default(),
                            machine_id: mid,
                            account: binding.account.clone(),
                            endpoint: binding.endpoint(),
                        },
                        Some(meta),
                        fam,
                    ))
                }
                _ => Err(linux_err),
            },
        };
    }
    let os_res = match run_os_probe().await? {
        r if r.authenticated && r.host_key.is_some() => r,
        r => {
            return Err(AppError::unavailable(
                "sshAuthFailed",
                format!("OpenSSH exited with code {} during key authentication.", r.exit_code),
            ))
        }
    };
    let fam = os_res.os_family.clone();
    let meta = os_res.to_probed_metadata();
    if fam == "linux" {
        let id = run_linux_probe().await?;
        Ok((
            VerifiedTarget {
                host_key: id.host_key,
                machine_id: id.machine_id,
                account: id.account,
                endpoint: binding.endpoint(),
            },
            Some(meta),
            "linux".into(),
        ))
    } else {
        let mid = format_non_linux_machine_id(&fam, os_res.machine_id.as_deref());
        Ok((
            VerifiedTarget {
                host_key: os_res.host_key.unwrap_or_default(),
                machine_id: mid,
                account: binding.account.clone(),
                endpoint: binding.endpoint(),
            },
            Some(meta),
            fam,
        ))
    }
}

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
            if err.code == "hostTrustRequired" {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_os_probe::SshOsProbeResult;

    fn sample_binding() -> SshAliasBinding {
        SshAliasBinding {
            alias: "node-1".into(),
            host: "10.0.0.10".into(),
            account: "ops".into(),
            port: 22,
            known_hosts: vec![],
            direct: None,
            proxy_jump: None,
            jump_hops: vec![],
            identity_override: None,
            user_override: None,
        }
    }

    fn os_res(fam: &str, mid: Option<&str>) -> SshOsProbeResult {
        SshOsProbeResult {
            authenticated: true,
            os_family: fam.into(),
            os_distro: Some(fam.into()),
            distro_pretty: None,
            os_version: None,
            os_build: None,
            arch: Some("x86_64".into()),
            machine_id: mid.map(str::to_string),
            host_key: Some("SHA256:hk".into()),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    #[tokio::test]
    async fn m3_stored_linux_probe_error_propagates_unless_confirmed_non_linux() {
        let b = sample_binding();
        let err_lin = probe_target_for_os_with(
            &b,
            "linux",
            false,
            || async { Err(AppError::forbidden("clockSkew", "Clock skew")) },
            || async { Ok(os_res("linux", Some("spoofed-mid"))) },
        )
        .await
        .unwrap_err();
        assert_eq!(err_lin.code, "clockSkew");

        let err_unk = probe_target_for_os_with(
            &b,
            "linux",
            false,
            || async { Err(AppError::forbidden("clockSkew", "Clock skew")) },
            || async { Ok(os_res("unknown", None)) },
        )
        .await
        .unwrap_err();
        assert_eq!(err_unk.code, "clockSkew");

        let (vt, _, fam) = probe_target_for_os_with(
            &b,
            "linux",
            false,
            || async { Err(AppError::unavailable("pythonMissing", "no python")) },
            || async { Ok(os_res("windows", Some("11112222-3333-4444-5555-666677778888"))) },
        )
        .await
        .unwrap();
        assert_eq!(fam, "windows");
        assert_eq!(vt.machine_id, "non-linux:windows:11112222-3333-4444-5555-666677778888");
    }
}
