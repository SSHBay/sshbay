//! Read-only host inspection for systemd timers, cron jobs, structured UFW/firewall rules,
//! and local Windows SSH-Agent public-key inspector (`ssh-add -L`, strictly public metadata only) (OS-10).

use crate::collector_scripts::wrap_python;
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, run_ssh};
use crate::storage::Store;
use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Stdio;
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

const INSPECT_SCHEDULE_FW_PY: &str = r#"import glob, json, os, re, shutil, subprocess
def run(args, sec=5):
    try:
        p = subprocess.run(['/usr/bin/timeout','--signal=TERM','--kill-after=1s',f'{sec}s'] + args,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        return p.returncode, p.stdout[:131072].decode('utf-8', errors='replace'), p.stderr[:16384].decode('utf-8', errors='replace')
    except Exception:
        return 1, '', ''

timers = []
sc = shutil.which('systemctl')
if sc:
    rc, out, _ = run([sc, 'list-timers', '--all', '--no-pager', '--no-legend'])
    if rc == 0:
        for line in out.splitlines()[:64]:
            s = line.strip()
            if not s: continue
            parts = re.split(r'\s{2,}', s)
            if len(parts) >= 5:
                timers.append({'nextRun': parts[0][:40], 'left': parts[1][:24], 'lastRun': parts[2][:40], 'unit': parts[-2][:80], 'activates': parts[-1][:80]})

cron_jobs = []
def parse_cron_lines(src, text, has_user):
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or ('=' in line and not line.startswith('@') and not line[0].isdigit() and not line[0] == '*'):
            continue
        toks = line.split()
        if line.startswith('@'):
            if has_user and len(toks) >= 3:
                cron_jobs.append({'source': src, 'schedule': toks[0][:32], 'user': toks[1][:32], 'command': ' '.join(toks[2:])[:180]})
            elif not has_user and len(toks) >= 2:
                cron_jobs.append({'source': src, 'schedule': toks[0][:32], 'user': os.environ.get('USER', 'user'), 'command': ' '.join(toks[1:])[:180]})
        elif len(toks) >= (7 if has_user else 6):
            sched = ' '.join(toks[:5])
            usr = toks[5] if has_user else os.environ.get('USER', 'user')
            cmd = ' '.join(toks[6:] if has_user else toks[5:])
            cron_jobs.append({'source': src, 'schedule': sched[:48], 'user': usr[:32], 'command': cmd[:180]})
        if len(cron_jobs) >= 80:
            break

ct = shutil.which('crontab')
if ct:
    rc, out, _ = run([ct, '-l'])
    if rc == 0: parse_cron_lines('user crontab', out, False)
for path in ['/etc/crontab'] + sorted(glob.glob('/etc/cron.d/*'))[:16]:
    try:
        if os.path.isfile(path) and os.access(path, os.R_OK):
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                parse_cron_lines(path, f.read(32768), True)
    except OSError:
        pass

fw_raw = ''
fw_backend = 'ufw'
ufw = shutil.which('ufw')
if ufw:
    rc, out, _ = run([ufw, 'status', 'verbose'])
    if rc == 0 and out.strip():
        fw_raw = out
    else:
        rc2, out2, _ = run([ufw, 'status', 'numbered'])
        if rc2 == 0 and out2.strip():
            fw_raw = out2
if not fw_raw:
    try:
        if os.path.isfile('/etc/ufw/ufw.conf') and os.access('/etc/ufw/ufw.conf', os.R_OK):
            with open('/etc/ufw/ufw.conf', 'r', encoding='utf-8', errors='replace') as f:
                txt = f.read(4096)
            fw_raw = 'Status: active' if 'ENABLED=yes' in txt else 'Status: inactive'
    except OSError:
        pass

print(json.dumps({'timers': timers, 'cronJobs': cron_jobs[:80], 'firewallBackend': fw_backend, 'firewallRaw': fw_raw[:32768]}, separators=(',', ':')))
"#;

pub fn parse_ufw_output(backend: &str, raw: &str) -> FirewallPosture {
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
        let cols: Vec<&str> = main_part
            .split("  ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if cols.len() >= 3 {
            rules.push(FirewallRuleItem {
                index: rules.len() + 1,
                to: cols[0].to_string(),
                action: cols[1].to_string(),
                from: cols[2..].join(" "),
                comment,
            });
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
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required to inspect timers, cron, and firewall."));
    }
    let (binding, target, _) = observations.verified_binding(server_id)?;
    let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key)?;
    let out = run_ssh(
        &binding,
        Some(&lease.path),
        &wrap_python(INSPECT_SCHEDULE_FW_PY),
        None,
        Duration::from_secs(18),
        256 * 1024,
    )
    .await?;
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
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

fn ssh_add_executable() -> AppResult<PathBuf> {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let p = PathBuf::from(root).join("System32").join("OpenSSH").join("ssh-add.exe");
        if p.is_file() {
            return Ok(p);
        }
        Err(AppError::unavailable("nativeClientUnavailable", "Windows OpenSSH ssh-add.exe was not found."))
    }
    #[cfg(not(windows))]
    {
        let p = PathBuf::from("/usr/bin/ssh-add");
        if p.is_file() {
            return Ok(p);
        }
        Err(AppError::unavailable("nativeClientUnavailable", "OpenSSH ssh-add was not found."))
    }
}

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
        .kill_on_drop(true);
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
    fn parses_ufw_rules_and_ssh_agent_public_keys_without_private_data() {
        let ufw = "\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
[ 1] 22/tcp                ALLOW IN    Anywhere                   # SSH
[ 2] 443/tcp               ALLOW IN    Anywhere
";
        let fw = parse_ufw_output("ufw", ufw);
        assert_eq!(fw.status, "active");
        assert_eq!(fw.default_incoming, "deny");
        assert_eq!(fw.default_outgoing, "allow");
        assert_eq!(fw.rules.len(), 2);
        assert_eq!(fw.rules[0].to, "22/tcp");
        assert_eq!(fw.rules[0].action, "ALLOW IN");
        assert_eq!(fw.rules[0].comment, "SSH");

        // Known ssh-ed25519 public key blob (public test data only)
        let sample_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@workstation\n";
        let keys = parse_ssh_add_public_keys(sample_pub);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_type, "ssh-ed25519");
        assert!(keys[0].fingerprint.starts_with("SHA256:"));
        assert_eq!(keys[0].comment, "ops@workstation");
        let fake_priv = format!("{}{}\n", "-----BEGIN OPENSSH ", "PRIVATE KEY-----");
        assert!(parse_ssh_add_public_keys(&fake_priv).is_empty());
    }
}
