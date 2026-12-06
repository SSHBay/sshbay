//! Read-only Linux observation collectors and bounded workload log tailing.

use crate::collector_scripts::{wrap_python, COMMON_PY, METRICS_BODY, UPDATES_BODY, WORKLOADS_BODY};
use crate::error::{AppError, AppResult};
use crate::ssh::{run_ssh, SshAliasBinding};
use chrono::{DateTime, TimeZone, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxIdentity {
    pub machine_id: String,
    pub boot_id: String,
    pub account: String,
    pub hostname: String,
    pub observed_at: String,
    pub received_at: String,
    pub host_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskSample {
    pub mount: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_percent: f64,
    pub total_inodes: Option<u64>,
    pub available_inodes: Option<u64>,
    pub inode_percent: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricsSample {
    pub identity: LinuxIdentity,
    pub cpu_percent: Option<f64>,
    pub memory_percent: Option<f64>,
    pub disk_percent: Option<f64>,
    pub uptime_seconds: Option<u64>,
    pub memory_total_bytes: Option<u64>,
    pub memory_available_bytes: Option<u64>,
    pub load1: Option<f64>,
    pub cpus: Option<u64>,
    pub reboot_required: Option<bool>,
    pub cpu_state: String,
    pub memory_state: String,
    pub disk_state: String,
    pub uptime_state: String,
    pub disks: Vec<DiskSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkloadItem {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub owner: String,
    pub runtime: String,
    pub health: String,
    pub restarts: Option<i64>,
    pub guided_restart: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkloadsSample {
    pub identity: LinuxIdentity,
    pub systemd_state: String,
    pub docker_state: String,
    pub pm2_state: String,
    pub items: Vec<WorkloadItem>,
}

fn default_eligibility_state() -> String {
    "installable".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageItem {
    pub name: String,
    pub installed: String,
    pub candidate: Option<String>,
    pub category: String,
    pub origin: String,
    pub eligible: bool,
    #[serde(default = "default_eligibility_state")]
    pub eligibility_state: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatesSample {
    pub identity: LinuxIdentity,
    pub state: String,
    pub index_updated_at: Option<String>,
    pub automatic_updates: String,
    pub constraints: String,
    pub items: Vec<PackageItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkloadLogs {
    pub target_id: String,
    pub kind: String,
    pub source: String,
    pub truncated: bool,
    pub observed_at: String,
    pub lines: Vec<String>,
}

async fn run_collector(
    binding: &SshAliasBinding,
    pinned_kh: Option<&Path>,
    script: &str,
) -> AppResult<(LinuxIdentity, Value)> {
    let cmd = wrap_python(script);
    let out = run_ssh(binding, pinned_kh, &cmd, None, Duration::from_secs(24), 524_288).await?;
    if out.exit_code == 255 {
        let classified = crate::ssh_error_classify::classify_ssh_stderr(
            &out.stderr,
            out.exit_code,
            crate::ssh_auth::SshAuthMode::Auto,
            binding.proxy_jump.is_some(),
            None,
        );
        return Err(AppError::unavailable(classified.code, classified.detail));
    }
    if out.exit_code != 0 {
        let diag = classify_ssh_failure(out.exit_code, &out.stderr);
        return Err(AppError::unavailable(diag.0, diag.1));
    }
    let host_key = out.host_key.ok_or_else(|| {
        AppError::unavailable("hostIdentityUnavailable", "Could not verify the SSH host key fingerprint.")
    })?;
    let received_at = Utc::now();
    let root: Value = serde_json::from_str(out.stdout.trim())
        .map_err(|_| AppError::unavailable("invalidObservation", "Collector returned invalid JSON."))?;
    let identity = parse_identity(&root, binding, &host_key, received_at)?;
    Ok((identity, root))
}

fn classify_ssh_failure(exit_code: i32, stderr: &str) -> (&'static str, &'static str) {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("host key verification failed") || lower.contains("remote host identification has changed") {
        return ("hostTrustRequired", "The SSH host key is unknown or changed. Verify it via native OpenSSH.");
    }
    if lower.contains("permission denied") || lower.contains("publickey") {
        return ("nativeAuthenticationRequired", "SSH public-key authentication failed. Unlock your SSH key.");
    }
    if exit_code == 127
        || ((lower.contains("/usr/bin/python3") || lower.contains("python3:"))
            && (lower.contains("not found") || lower.contains("no such file")))
        || ((lower.contains("/usr/bin/timeout") || lower.contains("timeout:"))
            && (lower.contains("not found") || lower.contains("no such file")))
    {
        return (
            "pythonUnavailable",
            "Remote Linux host does not have /usr/bin/python3 or /usr/bin/timeout installed.",
        );
    }
    ("nativeReadFailed", "Native SSH read failed. Verify host connectivity and ~/.ssh/config.")
}

fn parse_identity(
    root: &Value,
    binding: &SshAliasBinding,
    host_key: &str,
    received_at: DateTime<Utc>,
) -> AppResult<LinuxIdentity> {
    if root.get("protocol").and_then(Value::as_i64) != Some(1) {
        return Err(AppError::unavailable("invalidObservation", "Unexpected collector protocol version."));
    }
    let id = root
        .get("identity")
        .ok_or_else(|| AppError::unavailable("invalidObservation", "Missing identity payload."))?;
    let machine = id.get("machine").and_then(Value::as_str).unwrap_or("");
    let boot = id.get("boot").and_then(Value::as_str).unwrap_or("");
    let end_boot = id.get("endBoot").and_then(Value::as_str).unwrap_or("");
    let account = id.get("account").and_then(Value::as_str).unwrap_or("");
    let hostname = id.get("hostname").and_then(Value::as_str).unwrap_or("");
    let obs_ts = id
        .get("observed")
        .and_then(Value::as_i64)
        .ok_or_else(|| AppError::unavailable("invalidObservation", "Missing observed timestamp."))?;
    let observed_at = Utc
        .timestamp_opt(obs_ts, 0)
        .single()
        .ok_or_else(|| AppError::unavailable("invalidObservation", "Invalid observed timestamp."))?;
    let valid_machine = machine.len() == 32 && machine.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid_machine
        || boot.is_empty()
        || boot != end_boot
        || account != binding.account
        || observed_at > received_at + chrono::Duration::minutes(5)
        || observed_at < received_at - chrono::Duration::days(1)
    {
        return Err(AppError::unavailable(
            "remoteIdentityMismatch",
            "Remote machine identity, boot ID, account, or clock did not match.",
        ));
    }
    Ok(LinuxIdentity {
        machine_id: machine.to_string(),
        boot_id: boot.to_string(),
        account: account.to_string(),
        hostname: hostname.to_string(),
        observed_at: observed_at.to_rfc3339(),
        received_at: received_at.to_rfc3339(),
        host_key: host_key.to_string(),
    })
}

pub async fn probe_host(binding: &SshAliasBinding, pinned_kh: Option<&Path>) -> AppResult<LinuxIdentity> {
    let script = format!("{COMMON_PY}\nfinish()\n");
    let (identity, _) = run_collector(binding, pinned_kh, &script).await?;
    Ok(identity)
}

pub async fn collect_metrics(binding: &SshAliasBinding, pinned_kh: Option<&Path>) -> AppResult<MetricsSample> {
    let script = format!("{COMMON_PY}\n{METRICS_BODY}");
    let (identity, root) = run_collector(binding, pinned_kh, &script).await?;
    let m = root
        .get("metrics")
        .ok_or_else(|| AppError::unavailable("invalidObservation", "Missing metrics payload."))?;
    let mut disks = Vec::new();
    if let Some(arr) = m.get("disks").and_then(Value::as_array) {
        for d in arr {
            let Some(mount) = d.get("mount").and_then(Value::as_str) else { continue };
            disks.push(DiskSample {
                mount: mount.to_string(),
                total_bytes: d.get("total").and_then(Value::as_u64).unwrap_or(0),
                available_bytes: d.get("available").and_then(Value::as_u64).unwrap_or(0),
                used_percent: d.get("percent").and_then(Value::as_f64).unwrap_or(0.0).clamp(0.0, 100.0),
                total_inodes: d.get("inodes").and_then(Value::as_u64),
                available_inodes: d.get("freeInodes").and_then(Value::as_u64),
                inode_percent: d.get("inodePercent").and_then(Value::as_f64),
            });
        }
    }
    let root_disk = disks
        .iter()
        .find(|d| d.mount == "/")
        .or_else(|| disks.first())
        .map(|d| d.used_percent);
    Ok(MetricsSample {
        identity,
        cpu_percent: m.get("cpu").and_then(Value::as_f64).map(|v| v.clamp(0.0, 100.0)),
        memory_percent: m.get("memory").and_then(Value::as_f64).map(|v| v.clamp(0.0, 100.0)),
        disk_percent: root_disk,
        uptime_seconds: m.get("uptime").and_then(Value::as_u64),
        memory_total_bytes: m.get("memoryTotal").and_then(Value::as_u64),
        memory_available_bytes: m.get("memoryAvailable").and_then(Value::as_u64),
        load1: m.get("load1").and_then(Value::as_f64),
        cpus: m.get("cpus").and_then(Value::as_u64),
        reboot_required: m.get("reboot").and_then(Value::as_bool),
        cpu_state: m.get("cpuState").and_then(Value::as_str).unwrap_or("unavailable").into(),
        memory_state: m.get("memoryState").and_then(Value::as_str).unwrap_or("unavailable").into(),
        disk_state: m.get("diskState").and_then(Value::as_str).unwrap_or("unavailable").into(),
        uptime_state: m.get("uptimeState").and_then(Value::as_str).unwrap_or("unavailable").into(),
        disks,
    })
}

pub async fn collect_workloads(binding: &SshAliasBinding, pinned_kh: Option<&Path>) -> AppResult<WorkloadsSample> {
    let script = format!("{COMMON_PY}\n{WORKLOADS_BODY}");
    let (identity, root) = run_collector(binding, pinned_kh, &script).await?;
    let w = root
        .get("workloads")
        .ok_or_else(|| AppError::unavailable("invalidObservation", "Missing workloads payload."))?;
    let mut items = Vec::new();
    if let Some(arr) = w.get("items").and_then(Value::as_array) {
        for item in arr {
            let (Some(id), Some(name), Some(kind)) = (
                item.get("id").and_then(Value::as_str),
                item.get("name").and_then(Value::as_str),
                item.get("kind").and_then(Value::as_str),
            ) else {
                continue;
            };
            items.push(WorkloadItem {
                id: id.into(),
                name: name.into(),
                kind: kind.into(),
                owner: item.get("owner").and_then(Value::as_str).unwrap_or("Unknown").into(),
                runtime: item.get("runtime").and_then(Value::as_str).unwrap_or("unknown").into(),
                health: item.get("health").and_then(Value::as_str).unwrap_or("unconfigured").into(),
                restarts: item.get("restarts").and_then(Value::as_i64),
                guided_restart: false,
                detail: item.get("detail").and_then(Value::as_str).unwrap_or("").into(),
            });
        }
    }
    Ok(WorkloadsSample {
        identity,
        systemd_state: w.get("systemd").and_then(Value::as_str).unwrap_or("unavailable").into(),
        docker_state: w.get("docker").and_then(Value::as_str).unwrap_or("unavailable").into(),
        pm2_state: w.get("pm2").and_then(Value::as_str).unwrap_or("unsupported").into(),
        items,
    })
}

pub async fn collect_updates(binding: &SshAliasBinding, pinned_kh: Option<&Path>) -> AppResult<UpdatesSample> {
    let script = format!("{COMMON_PY}\n{UPDATES_BODY}");
    let (identity, root) = run_collector(binding, pinned_kh, &script).await?;
    let u = root
        .get("updates")
        .ok_or_else(|| AppError::unavailable("invalidObservation", "Missing updates payload."))?;
    let index_updated_at = u
        .get("indexTime")
        .and_then(Value::as_i64)
        .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
        .map(|dt| dt.to_rfc3339());
    let mut items = Vec::new();
    if let Some(arr) = u.get("items").and_then(Value::as_array) {
        for item in arr {
            let (Some(name), Some(installed), Some(category)) = (
                item.get("name").and_then(Value::as_str),
                item.get("installed").and_then(Value::as_str),
                item.get("category").and_then(Value::as_str),
            ) else {
                continue;
            };
            let raw_elig = item.get("eligibility").and_then(Value::as_str);
            let eligibility_state = crate::updates_qualify::normalize_eligibility_state(category, raw_elig);
            let reason = crate::updates_qualify::default_package_reason(&eligibility_state);
            items.push(PackageItem {
                name: name.into(),
                installed: installed.into(),
                candidate: item.get("candidate").and_then(Value::as_str).map(String::from),
                category: category.into(),
                origin: item.get("origin").and_then(Value::as_str).unwrap_or("Unknown").into(),
                eligible: false,
                eligibility_state,
                reason,
            });
        }
    }
    Ok(UpdatesSample {
        identity,
        state: u.get("state").and_then(Value::as_str).unwrap_or("unavailable").into(),
        index_updated_at,
        automatic_updates: u.get("automatic").and_then(Value::as_str).unwrap_or("Unknown").into(),
        constraints: u.get("constraints").and_then(Value::as_str).unwrap_or("").into(),
        items,
    })
}

/// Bounded read-only log tail for systemd units (`journalctl`) or Docker containers (`docker logs`).
pub async fn collect_workload_logs(
    binding: &SshAliasBinding,
    pinned_kh: &Path,
    expected_host_key: &str,
    kind: &str,
    target_id: &str,
    max_lines: u16,
) -> AppResult<WorkloadLogs> {
    let lines_cap = max_lines.clamp(10, 120);
    static UNIT_RE: OnceLock<Regex> = OnceLock::new();
    let (source, remote_cmd) = match kind {
        "systemd" => {
            let re = UNIT_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}\.service$").unwrap());
            if !re.is_match(target_id) || target_id.contains("..") {
                return Err(AppError::bad_request("invalidUnit", "Invalid systemd unit name."));
            }
            (
                format!("journalctl -u {target_id} -n {lines_cap}"),
                format!(
                    "/usr/bin/timeout --signal=TERM --kill-after=1s 8s /usr/bin/journalctl --no-pager --output=short-iso -n {lines_cap} -u '{target_id}' 2>&1"
                ),
            )
        }
        "container" | "Container" => {
            let cid = crate::containers::validate_container_id(target_id)?;
            (
                format!("docker logs --tail {lines_cap}"),
                format!(
                    "/usr/bin/timeout --signal=TERM --kill-after=1s 8s /usr/bin/docker --host unix:///var/run/docker.sock --config /nonexistent-sshbay-read-config logs --timestamps --tail {lines_cap} -- '{cid}' 2>&1"
                ),
            )
        }
        _ => {
            return Err(AppError::bad_request(
                "unsupportedLogAdapter",
                "Bounded logs are supported for systemd units and Docker containers.",
            ));
        }
    };

    let out = run_ssh(binding, Some(pinned_kh), &remote_cmd, None, Duration::from_secs(12), 48 * 1024).await?;
    if out.host_key.as_deref() != Some(expected_host_key) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    if out.exit_code == 255 {
        let diag = classify_ssh_failure(out.exit_code, &out.stderr);
        return Err(AppError::unavailable(diag.0, diag.1));
    }
    let mut lines: Vec<String> = out
        .stdout
        .lines()
        .map(|l| l.chars().filter(|c| !c.is_control() || *c == '\t').take(400).collect::<String>())
        .collect();
    let truncated = lines.len() > lines_cap as usize;
    if truncated {
        lines.drain(0..(lines.len() - lines_cap as usize));
    }
    Ok(WorkloadLogs {
        target_id: target_id.to_string(),
        kind: kind.to_string(),
        source,
        truncated,
        observed_at: Utc::now().to_rfc3339(),
        lines,
    })
}
