//! Read-only host inspection for systemd timers, cron jobs, structured UFW/firewall rules,
//! and local Windows SSH-Agent public-key inspector (`ssh-add -L`, strictly public metadata only) (OS-10).

use crate::collector_scripts::wrap_python;
use crate::commander_types::verified_fresh_binding;
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, run_ssh, SshExecOutput};
use crate::storage::Store;
use crate::system_inspect_script::INSPECT_SCHEDULE_FW_PY;
use base64::Engine;
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemdTimerItem {
    pub unit: String,
    pub activates: String,
    pub next_run: String,
    pub last_run: String,
    pub left: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CronJobItem {
    pub source: String,
    pub schedule: String,
    pub user: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRuleItem {
    pub index: usize,
    pub to: String,
    pub action: String,
    pub from: String,
    pub comment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallPosture {
    pub backend: String,
    pub status: String,
    pub default_incoming: String,
    pub default_outgoing: String,
    pub rules: Vec<FirewallRuleItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemScheduleFirewallReport {
    pub observed_at: String,
    pub timers: Vec<SystemdTimerItem>,
    pub cron_jobs: Vec<CronJobItem>,
    pub firewall: FirewallPosture,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentKeyInfo {
    pub key_type: String,
    pub fingerprint: String,
    pub comment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentInspectResult {
    pub status: String,
    pub detail: String,
    pub keys: Vec<SshAgentKeyInfo>,
}

pub fn parse_ufw_output(backend: &str, raw: &str) -> FirewallPosture {
    static ACTION_RE: OnceLock<Regex> = OnceLock::new();
    let action_re = ACTION_RE.get_or_init(|| {
        Regex::new(r"(?i)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?(?:\s+|$)").unwrap()
    });

    let mut status = "unknown".to_string();
    let mut default_in = "-".to_string();
    let mut default_out = "-".to_string();
    let mut rules = Vec::new();
    let mut in_table = false;

    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Status:") {
            status = rest.trim().to_string();
            continue;
        }
        if let Some(rest) = t.strip_prefix("Default:") {
            for part in rest.split(',') {
                let p = part.trim();
                if p.contains("(incoming)") {
                    default_in = p.replace("(incoming)", "").trim().to_string();
                } else if p.contains("(outgoing)") {
                    default_out = p.replace("(outgoing)", "").trim().to_string();
                }
            }
            continue;
        }
        if t.starts_with("--") {
            in_table = true;
            continue;
        }
        if !in_table || t.is_empty() {
            continue;
        }
        let cleaned = if t.starts_with('[') {
            t.split_once(']').map(|(_, r)| r.trim()).unwrap_or(t)
        } else {
            t
        };
        let (main_part, comment) = match cleaned.split_once('#') {
            Some((a, b)) => (a.trim(), b.trim().to_string()),
            None => (cleaned, String::new()),
        };
        if let Some(caps) = action_re.captures(main_part) {
            let m = caps.get(0).unwrap();
            let to = main_part[..m.start()].trim();
            let from = main_part[m.end()..].trim();
            let verb = caps.get(1).map(|c| c.as_str().to_ascii_uppercase()).unwrap_or_default();
            let dir = caps.get(2).map(|c| c.as_str().to_ascii_uppercase());
            let action = match dir {
                Some(d) => format!("{verb} {d}"),
                None => verb,
            };
            if !to.is_empty() {
                rules.push(FirewallRuleItem {
                    index: rules.len() + 1,
                    to: to.to_string(),
                    action,
                    from: if from.is_empty() { "Anywhere".into() } else { from.to_string() },
                    comment,
                });
            }
        }
    }

    FirewallPosture {
        backend: backend.to_string(),
        status,
        default_incoming: default_in,
        default_outgoing: default_out,
        rules,
    }
}

pub async fn inspect_schedule_and_firewall(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
) -> AppResult<SystemScheduleFirewallReport> {
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "System timers and firewall inspection")?;
    if !profile.access.view {
        return Err(AppError::forbidden(
            "viewDenied",
            "View access is required to inspect timers, cron, and firewall.",
        ));
    }
    let (fresh, target) = verified_fresh_binding(observations, server_id).await?;
    let lease = acquire_pinned_known_hosts(data_dir, &fresh, &target.host_key)?;
    let out = run_ssh(
        &fresh,
        Some(&lease.path),
        &wrap_python(INSPECT_SCHEDULE_FW_PY),
        None,
        Duration::from_secs(18),
        256 * 1024,
    )
    .await?;
    schedule_firewall_report(&out, &target.host_key)
}

/// Turns one inspection run into a report, refusing a reply from another host key or a run that
/// did not finish cleanly.
fn schedule_firewall_report(out: &SshExecOutput, expected_host_key: &str) -> AppResult<SystemScheduleFirewallReport> {
    if out.host_key.as_deref() != Some(expected_host_key) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    if out.exit_code != 0 {
        return Err(AppError::unavailable("inspectFailed", "Timers and firewall inspection did not finish."));
    }
    let root: Value = serde_json::from_str(out.stdout.trim())
        .map_err(|_| AppError::unavailable("inspectFailed", "Invalid timers/firewall inspection payload."))?;
    let timers: Vec<SystemdTimerItem> = root
        .get("timers")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| serde_json::from_value(v.clone()).ok()).collect())
        .unwrap_or_default();
    let cron_jobs: Vec<CronJobItem> = root
        .get("cronJobs")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| serde_json::from_value(v.clone()).ok()).collect())
        .unwrap_or_default();
    let backend = root.get("firewallBackend").and_then(Value::as_str).unwrap_or("ufw");
    let fw_raw = root.get("firewallRaw").and_then(Value::as_str).unwrap_or("");
    let firewall = parse_ufw_output(backend, fw_raw);
    Ok(SystemScheduleFirewallReport {
        observed_at: Utc::now().to_rfc3339(),
        timers,
        cron_jobs,
        firewall,
    })
}

use crate::ssh::ssh_add_executable;

pub fn parse_ssh_add_public_keys(stdout: &str) -> Vec<SshAgentKeyInfo> {
    let mut keys = Vec::new();
    for line in stdout.lines().take(64) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains("PRIVATE KEY") {
            continue;
        }
        let mut parts = trimmed.splitn(3, char::is_whitespace);
        let Some(key_type) = parts.next().filter(|t| t.starts_with("ssh-") || t.starts_with("ecdsa-") || t.starts_with("sk-")) else {
            continue;
        };
        let Some(b64_blob) = parts.next() else { continue };
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64_blob.as_bytes()) else {
            continue;
        };
        let digest = Sha256::digest(&decoded);
        let fp = format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
        );
        let comment = parts.next().unwrap_or("").trim().chars().take(120).collect();
        keys.push(SshAgentKeyInfo {
            key_type: key_type.to_string(),
            fingerprint: fp,
            comment,
        });
    }
    keys
}

pub async fn inspect_local_ssh_agent() -> AppResult<SshAgentInspectResult> {
    let exe = match ssh_add_executable() {
        Ok(p) => p,
        Err(e) => {
            return Ok(SshAgentInspectResult {
                status: "unavailable".into(),
                detail: e.message,
                keys: vec![],
            });
        }
    };
    let mut cmd = Command::new(exe);
    cmd.arg("-L")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_remove("SSH_ASKPASS")
        .env_remove("SSH_SK_PROVIDER")
        .env("SSH_ASKPASS_REQUIRE", "never");
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .map_err(|_| AppError::unavailable("timeout", "ssh-add -L timed out."))?
        .map_err(|e| AppError::unavailable("nativeClientUnavailable", format!("Could not run ssh-add -L: {e}")))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let keys = parse_ssh_add_public_keys(&stdout);
    if out.status.success() {
        return Ok(SshAgentInspectResult {
            status: "available".into(),
            detail: format!("Found {} public key identity(ies) loaded in local ssh-agent.", keys.len()),
            keys,
        });
    }
    let combined = format!("{stdout} {stderr}").to_ascii_lowercase();
    if combined.contains("no identities") {
        return Ok(SshAgentInspectResult {
            status: "empty".into(),
            detail: "Local ssh-agent is running but currently has 0 keys loaded. Run ssh-add in your terminal to load a key.".into(),
            keys: vec![],
        });
    }
    Ok(SshAgentInspectResult {
        status: "unavailable".into(),
        detail: "Local ssh-agent service is not reachable. Start the Windows OpenSSH Authentication Agent service if you use passphrase-protected keys.".into(),
        keys: vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ufw_rules_including_single_space_ipv6_and_sudo_fallback() {
        let ufw = "\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
[ 1] 22/tcp                ALLOW IN    Anywhere                   # SSH
[ 2] 443/tcp               ALLOW IN    Anywhere
[ 3] 10000:20000/tcp (v6) LIMIT IN 2001:db8::/32 # Long To single space
25/tcp DENY OUT Anywhere
";
        let fw = parse_ufw_output("ufw", ufw);
        assert_eq!(fw.status, "active");
        assert_eq!(fw.default_incoming, "deny");
        assert_eq!(fw.default_outgoing, "allow");
        assert_eq!(fw.rules.len(), 4);
        assert_eq!(fw.rules[0].to, "22/tcp");
        assert_eq!(fw.rules[0].action, "ALLOW IN");
        assert_eq!(fw.rules[0].comment, "SSH");
        assert_eq!(fw.rules[2].to, "10000:20000/tcp (v6)");
        assert_eq!(fw.rules[2].action, "LIMIT IN");
        assert_eq!(fw.rules[2].from, "2001:db8::/32");
        assert_eq!(fw.rules[2].comment, "Long To single space");
        assert_eq!(fw.rules[3].to, "25/tcp");
        assert_eq!(fw.rules[3].action, "DENY OUT");

        let fallback = parse_ufw_output("ufw", "Status: active (rules require sudo)\n");
        assert_eq!(fallback.status, "active (rules require sudo)");
        assert!(fallback.rules.is_empty());

        let sample_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@workstation\n";
        let keys = parse_ssh_add_public_keys(sample_pub);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_type, "ssh-ed25519");
        assert!(keys[0].fingerprint.starts_with("SHA256:"));
        assert_eq!(keys[0].comment, "ops@workstation");
        let fake_priv = format!("{}{}\n", "-----BEGIN OPENSSH ", "PRIVATE KEY-----");
        assert!(parse_ssh_add_public_keys(&fake_priv).is_empty());
    }

    #[test]
    fn a_failed_inspection_run_is_refused_even_when_its_reply_parses() {
        let failed = SshExecOutput {
            stdout: r#"{"timers":[],"cronJobs":[],"firewallBackend":"ufw","firewallRaw":"Status: active"}"#.into(),
            stderr: String::new(),
            exit_code: 1,
            host_key: Some("SHA256:k".into()),
        };
        let err = schedule_firewall_report(&failed, "SHA256:k").expect_err("a non-zero exit must not produce a report");
        assert_eq!(err.code, "inspectFailed");
        let ok = SshExecOutput { exit_code: 0, ..failed };
        assert_eq!(schedule_firewall_report(&ok, "SHA256:k").unwrap().firewall.status, "active");
    }
}
