//! RDP launch support: in-flight launch tracking, the target re-check right before the client
//! starts, and the Activity Log records of RDP sessions (OS-13, ADR-008).
//!
//! A launch registers before it reads its profile. `stop_for_profile`, `stop_for_server` and
//! `stop_all` cancel registered launches, and right before `mstsc.exe` starts the launch re-reads
//! the stored routing hash, so an edit, a delete or a bastion change made while the SSH tunnel was
//! coming up never starts the client with the old target.

use crate::action_types::{ChangeOperation, OperationEvent};
use crate::asset_model::compute_rdp_target_hash_on;
use crate::error::{AppError, AppResult};
use crate::rdp_store::RdpProfile;
use crate::storage::{ServerProfile, Store};
use crate::storage_v4::open_hardened_connection_v4;
use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

#[derive(Default)]
struct InFlight {
    /// `None` until the launch has read its profile, then the profile's bastion, if any.
    bastion_server_id: Option<Option<String>>,
    /// Servers stopped before the launch knew its bastion.
    stopped_servers: Vec<String>,
    cancelled: bool,
}

/// Launches that started but have no registered session yet, keyed by RDP profile id.
#[derive(Clone, Default)]
pub(crate) struct InFlightLaunches(Arc<Mutex<HashMap<String, InFlight>>>);

/// Keeps a profile registered as launching until the launch returns.
pub(crate) struct LaunchTicket {
    launches: InFlightLaunches,
    profile_id: String,
}

impl InFlightLaunches {
    pub(crate) fn begin(&self, profile_id: &str) -> AppResult<LaunchTicket> {
        let mut map = self.0.lock().unwrap();
        if map.contains_key(profile_id) {
            return Err(AppError::conflict("rdpLaunchInProgress", "This RDP profile is already launching."));
        }
        map.insert(profile_id.to_string(), InFlight::default());
        Ok(LaunchTicket { launches: self.clone(), profile_id: profile_id.to_string() })
    }

    pub(crate) fn cancel_profile(&self, profile_id: &str) {
        if let Some(launch) = self.0.lock().unwrap().get_mut(profile_id) {
            launch.cancelled = true;
        }
    }

    pub(crate) fn cancel_server(&self, server_id: &str) {
        for launch in self.0.lock().unwrap().values_mut() {
            match &launch.bastion_server_id {
                Some(bastion) => launch.cancelled |= bastion.as_deref() == Some(server_id),
                None => launch.stopped_servers.push(server_id.to_string()),
            }
        }
    }

    pub(crate) fn cancel_all(&self) {
        for launch in self.0.lock().unwrap().values_mut() {
            launch.cancelled = true;
        }
    }
}

impl LaunchTicket {
    /// Records the bastion the profile names. A stop for that server that came while the profile
    /// was being read cancels the launch too.
    pub(crate) fn set_bastion(&self, bastion_server_id: Option<&str>) {
        if let Some(launch) = self.launches.0.lock().unwrap().get_mut(&self.profile_id) {
            let stopped = std::mem::take(&mut launch.stopped_servers);
            launch.cancelled |= bastion_server_id.is_some_and(|b| stopped.iter().any(|s| s == b));
            launch.bastion_server_id = Some(bastion_server_id.map(str::to_string));
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        match self.launches.0.lock().unwrap().get(&self.profile_id) {
            Some(launch) => launch.cancelled,
            None => true,
        }
    }

    /// Fails when the launch was cancelled or the profile's routing changed since `start_hash`.
    pub(crate) fn ensure_current(&self, db_path: &Path, profile: &RdpProfile, start_hash: &str) -> AppResult<()> {
        if self.is_cancelled() || verified_launch_target(db_path, profile)? != start_hash {
            return Err(launch_cancelled());
        }
        Ok(())
    }
}

impl Drop for LaunchTicket {
    fn drop(&mut self) {
        self.launches.0.lock().unwrap().remove(&self.profile_id);
    }
}

pub(crate) fn launch_cancelled() -> AppError {
    AppError::conflict(
        "rdpLaunchCancelled",
        "The RDP profile or its SSH bastion changed while the session was starting. Start it again.",
    )
}

/// Runs the launch guards for `profile` and returns its stored routing hash, read in one snapshot.
/// Fails when the stored hash does not match the profile about to be launched.
pub(crate) fn verified_launch_target(db_path: &Path, profile: &RdpProfile) -> AppResult<String> {
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction()?;
    crate::asset_query::check_rdp_launch_allowed_on(&tx, &profile.id)?;
    let stored: Option<String> = tx
        .query_row(
            "SELECT bound_target_hash FROM asset_transports WHERE rdp_profile_id = ?1 AND transport_kind = 'rdp'",
            params![profile.id],
            |r| r.get(0),
        )
        .optional()?;
    let launched = compute_rdp_target_hash_on(&tx, &profile.target_host, profile.target_port, profile.bastion_server_id.as_deref())?;
    match stored {
        Some(hash) if hash == launched => Ok(hash),
        _ => Err(launch_cancelled()),
    }
}

pub(crate) fn build_rdp_operation(
    session_id: &str,
    profile: &RdpProfile,
    bastion: Option<&ServerProfile>,
    connect_address: &str,
    detail: String,
) -> ChangeOperation {
    let now = Utc::now().to_rfc3339();
    ChangeOperation {
        id: format!("rdp-{session_id}"),
        plan_id: format!("rdp-plan-{session_id}"),
        server_id: bastion.map(|b| b.id.clone()).unwrap_or_else(|| "__direct_rdp__".into()),
        generation: bastion.map(|b| b.generation).unwrap_or(1),
        policy_revision: bastion.map(|b| b.policy_revision).unwrap_or(1),
        display_name: bastion.map(|b| b.display_name.clone()).unwrap_or_else(|| profile.name.clone()),
        alias: bastion.map(|b| b.alias.clone()).unwrap_or_else(|| "direct-rdp".into()),
        endpoint: connect_address.to_string(),
        account: profile.username.clone().unwrap_or_else(|| "CredSSP".into()),
        host_key: bastion
            .and_then(|b| b.target.as_ref().map(|t| t.host_key.clone()))
            .unwrap_or_else(|| "strict-nla-tls".into()),
        kind: "rdpSession".into(),
        targets: vec![format!("{} ({}:{})", profile.name, profile.target_host, profile.target_port)],
        status: "running".into(),
        updated_at: now.clone(),
        events: vec![OperationEvent { status: "running".into(), occurred_at: now, detail }],
    }
}

pub(crate) fn persist_op(store: &Store, events_tx: &broadcast::Sender<(String, Value)>, op: &ChangeOperation) {
    if let Ok(payload) = serde_json::to_string(op) {
        let _ = store.save_operation(&op.id, &op.plan_id, &op.server_id, &op.status, &payload);
        let _ = events_tx.send(("operation-changed".into(), json!({ "serverId": op.server_id })));
    }
}

#[cfg(test)]
mod tests {
    use super::InFlightLaunches;

    #[test]
    fn stopping_a_bastion_cancels_only_the_launches_through_it() {
        let launches = InFlightLaunches::default();
        let via_a = launches.begin("rdp-a").unwrap();
        via_a.set_bastion(Some("bastion-a"));
        let via_b = launches.begin("rdp-b").unwrap();
        via_b.set_bastion(Some("bastion-b"));
        let direct = launches.begin("rdp-c").unwrap();
        assert!(launches.begin("rdp-a").is_err(), "a profile launches once at a time");
        launches.cancel_server("bastion-a");
        assert!(via_a.is_cancelled());
        assert!(!via_b.is_cancelled());
        assert!(!direct.is_cancelled());
        launches.cancel_profile("rdp-c");
        assert!(direct.is_cancelled());
        drop(via_a);
        assert!(launches.begin("rdp-a").is_ok(), "a finished launch releases its profile");
        launches.cancel_all();
        assert!(via_b.is_cancelled());
    }

    #[test]
    fn a_bastion_stop_before_the_launch_read_its_profile_still_cancels_it() {
        let launches = InFlightLaunches::default();
        let via_a = launches.begin("rdp-a").unwrap();
        let via_b = launches.begin("rdp-b").unwrap();
        let direct = launches.begin("rdp-c").unwrap();
        launches.cancel_server("bastion-a");
        via_a.set_bastion(Some("bastion-a"));
        via_b.set_bastion(Some("bastion-b"));
        direct.set_bastion(None);
        assert!(via_a.is_cancelled());
        assert!(!via_b.is_cancelled());
        assert!(!direct.is_cancelled());
    }
}
