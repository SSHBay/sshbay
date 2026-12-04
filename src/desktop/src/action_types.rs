//! Action data types, lockout unit guards, target validation, and canonical manifest hashing.

use crate::error::{AppError, AppResult};
use crate::storage::{ServerProfile, VerifiedTarget};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::OnceLock;

pub const ADAPTER_VERSION: &str = "ubuntu-production-v1";
pub const MAX_PACKAGES: usize = 20;
pub const MAX_SERVICES: usize = 64;

const FORBIDDEN_SERVICES: &[&str] = &[
    "ssh.service",
    "sshd.service",
    "tailscaled.service",
    "networkmanager.service",
    "systemd-networkd.service",
    "systemd-resolved.service",
    "systemd-journald.service",
    "systemd-logind.service",
    "systemd-udevd.service",
    "dbus.service",
    "polkit.service",
    "containerd.service",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductionCapabilities {
    pub allowed_services: Vec<String>,
    pub apt_refresh: bool,
    pub package_update: bool,
    pub max_packages_per_operation: usize,
    pub policy_hash: String,
    #[serde(default = "default_capability_version")]
    pub capability_version: u32,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub allowed_local_probes: Vec<String>,
    #[serde(default)]
    pub sshd_pq_kex_drop_in: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sshd_kex: Option<Value>,
}

fn default_capability_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageChange {
    pub name: String,
    pub installed_version: Option<String>,
    pub candidate_version: Option<String>,
    pub effect: String,
    pub held: bool,
    #[serde(default)]
    pub exclusions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkloadChange {
    pub id: String,
    pub owner: String,
    pub identity: String,
    pub image_digest: Option<String>,
    #[serde(default)]
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangePlan {
    pub id: String,
    pub operation_id: String,
    pub server_id: String,
    pub generation: i64,
    pub policy_revision: i64,
    pub display_name: String,
    pub alias: String,
    pub endpoint: String,
    pub account: String,
    pub host_key: String,
    pub machine_id: String,
    pub kind: String,
    pub targets: Vec<String>,
    pub manifest_hash: String,
    pub expires_at: String,
    pub executable: bool,
    pub status: String,
    pub blockers: Vec<String>,
    pub impact: Vec<String>,
    pub preconditions: Vec<String>,
    pub verification: Vec<String>,
    pub recovery: String,
    pub packages: Vec<PackageChange>,
    pub workload: Option<WorkloadChange>,
    pub execution_description: String,
    pub adapter_version: String,
    pub evidence_revision: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationEvent {
    pub status: String,
    pub occurred_at: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeOperation {
    pub id: String,
    pub plan_id: String,
    pub server_id: String,
    pub generation: i64,
    pub policy_revision: i64,
    pub display_name: String,
    pub alias: String,
    pub endpoint: String,
    pub account: String,
    pub host_key: String,
    pub kind: String,
    pub targets: Vec<String>,
    pub status: String,
    pub updated_at: String,
    pub events: Vec<OperationEvent>,
}

pub fn is_valid_unit(unit: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}\.service$").unwrap());
    !unit.contains("..")
        && re.is_match(unit)
        && !FORBIDDEN_SERVICES
            .iter()
            .any(|f| f.eq_ignore_ascii_case(unit))
}

pub fn is_valid_package(pkg: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9+.-]{0,127}(?::[a-z0-9][a-z0-9-]{0,31})?$").unwrap());
    re.is_match(pkg)
}

pub fn validate_targets(kind: &str, targets: &[String]) -> AppResult<()> {
    match kind {
        "aptRefresh" => {
            if !targets.is_empty() {
                return Err(AppError::bad_request("invalidTargets", "APT refresh takes no target list."));
            }
        }
        "configureSshdPqKex" => {
            if !targets.is_empty() {
                return Err(AppError::bad_request("invalidTargets", "Guided sshd PQ-KEX hardening takes no target list."));
            }
        }
        "serviceRestart" => {
            if targets.len() != 1 || !is_valid_unit(&targets[0]) {
                return Err(AppError::bad_request(
                    "invalidTargets",
                    "Service restart requires a single allowlisted non-protected systemd unit.",
                ));
            }
        }
        "packageUpdate" => {
            if targets.is_empty() || targets.len() > MAX_PACKAGES {
                return Err(AppError::bad_request(
                    "invalidTargets",
                    format!("Select between 1 and {MAX_PACKAGES} packages per operation."),
                ));
            }
            let mut seen = HashSet::new();
            for p in targets {
                if !is_valid_package(p) || !seen.insert(p.as_str()) {
                    return Err(AppError::bad_request("invalidTargets", "Invalid or duplicate package name."));
                }
            }
        }
        _ => return Err(AppError::bad_request("invalidActionKind", "Unsupported guided action kind.")),
    }
    Ok(())
}

pub fn parse_capabilities(reply: &Value, expected_machine: &str) -> Option<ProductionCapabilities> {
    if reply.get("protocol")?.as_i64()? != 1
        || !reply.get("ok")?.as_bool()?
        || reply.get("machineId")?.as_str()? != expected_machine
    {
        return None;
    }
    let caps: ProductionCapabilities = serde_json::from_value(reply.get("capabilities")?.clone()).ok()?;
    if caps.allowed_services.len() > MAX_SERVICES
        || caps.max_packages_per_operation == 0
        || caps.max_packages_per_operation > MAX_PACKAGES
        || caps.policy_hash.len() != 64
        || !caps.policy_hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut seen = HashSet::new();
    for u in &caps.allowed_services {
        if !is_valid_unit(u) || !seen.insert(u.as_str()) {
            return None;
        }
    }
    Some(caps)
}

/// Capabilities parsed from a helper reply plus the transport record to store for it. A failed call
/// returns `None`: an SSH timeout or a busy host says nothing about the helper, so the stored record stays.
pub(crate) fn capabilities_record(
    reply: &AppResult<Value>,
    expected_machine: &str,
) -> Option<(Option<ProductionCapabilities>, String)> {
    let reply = reply.as_ref().ok()?;
    let caps = parse_capabilities(reply, expected_machine);
    let stored = match &caps {
        Some(c) => serde_json::to_string(&json!({
            "guidedHelper": true,
            "capabilityVersion": c.capability_version,
            "policyHash": c.policy_hash,
        }))
        .unwrap_or_else(|_| "{}".into()),
        None => "{}".into(),
    };
    Some((caps, stored))
}

pub fn compute_manifest_hash(
    profile: &ServerProfile,
    target: &VerifiedTarget,
    kind: &str,
    targets: &[String],
    revision: &str,
    packages: &[PackageChange],
    workload: Option<&WorkloadChange>,
) -> String {
    let canonical = json!({
        "serverId": profile.id,
        "generation": profile.generation,
        "policyRevision": profile.policy_revision,
        "alias": profile.alias,
        "hostKey": target.host_key,
        "machineId": target.machine_id,
        "account": target.account,
        "endpoint": target.endpoint,
        "kind": kind,
        "targets": targets,
        "revision": revision,
        "packages": packages,
        "workload": workload,
    });
    hex::encode(Sha256::digest(canonical.to_string().as_bytes()))
}

pub fn str_vec(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

pub(crate) fn push_op_event(op: &mut ChangeOperation, status: &str, detail: String) {
    let t = chrono::Utc::now().to_rfc3339();
    op.status = status.into();
    op.updated_at = t.clone();
    op.events.push(OperationEvent { status: status.into(), occurred_at: t, detail });
}

pub(crate) fn map_remote_status(remote: &str, verified: bool) -> &'static str {
    match remote {
        "accepted" => "accepted",
        "running" => "running",
        "completed" if verified => "succeeded",
        "completed" => "verifying",
        "failed" => "failed",
        _ => "outcomeUnknown",
    }
}

pub(crate) fn build_operation(plan: &ChangePlan, status: &str, detail: &str) -> ChangeOperation {
    let now = chrono::Utc::now().to_rfc3339();
    ChangeOperation {
        id: plan.operation_id.clone(),
        plan_id: plan.id.clone(),
        server_id: plan.server_id.clone(),
        generation: plan.generation,
        policy_revision: plan.policy_revision,
        display_name: plan.display_name.clone(),
        alias: plan.alias.clone(),
        endpoint: plan.endpoint.clone(),
        account: plan.account.clone(),
        host_key: plan.host_key.clone(),
        kind: plan.kind.clone(),
        targets: plan.targets.clone(),
        status: status.into(),
        updated_at: now.clone(),
        events: vec![OperationEvent { status: status.into(), occurred_at: now, detail: detail.into() }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockout_units_and_package_bounds_are_enforced() {
        assert!(is_valid_unit("docker.service"));
        assert!(is_valid_unit("postfix@-.service"));
        assert!(!is_valid_unit("ssh.service"));
        assert!(!is_valid_unit("sshd.service"));
        assert!(!is_valid_unit("tailscaled.service"));
        assert!(!is_valid_unit("containerd.service"));
        assert!(!is_valid_unit("../bad.service"));

        let twenty: Vec<String> = (0..20).map(|i| format!("pkg{i}")).collect();
        assert!(validate_targets("packageUpdate", &twenty).is_ok());
        let twenty_one: Vec<String> = (0..21).map(|i| format!("pkg{i}")).collect();
        assert!(validate_targets("packageUpdate", &twenty_one).is_err());
    }

    #[test]
    fn a_failed_capabilities_call_leaves_the_stored_record_alone() {
        let failed: AppResult<Value> = Err(AppError::unavailable("sshTimeout", "The SSH command timed out."));
        assert!(capabilities_record(&failed, "mid-1").is_none(), "a failed call must not overwrite stored capabilities");

        let unusable: AppResult<Value> = Ok(json!({ "protocol": 1, "ok": true, "machineId": "mid-1" }));
        let (caps, stored) = capabilities_record(&unusable, "mid-1").expect("a helper reply is recorded");
        assert!(caps.is_none());
        assert_eq!(stored, "{}");
    }
}
