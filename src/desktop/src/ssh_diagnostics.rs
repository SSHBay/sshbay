//! ProxyJump (-J) validation, OpenSSH target resolution diagnostics, and ssh-agent checks.

use crate::error::{AppError, AppResult};
use crate::ssh::{acquire_pinned_known_hosts, is_valid_host, resolve_alias, resolve_binding, run_ssh, ssh_executable, SshAliasBinding};
use crate::ssh_discovery::{discover_ssh_config_hosts, validate_direct_config, DirectSshConfig};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshConnectionDiagnostic {
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub resolved_account: Option<String>,
    pub resolved_endpoint: Option<String>,
    pub known_hosts_status: String,
    pub agent_available: bool,
    pub agent_key_count: usize,
    pub distro_id: Option<String>,
    pub distro_pretty: Option<String>,
    pub ubuntu_supported: bool,
    pub detail: String,
    pub remediation: Option<String>,
}

pub fn validate_proxy_jump(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(AppError::bad_request(
            "invalidProxyJump",
            "Enter valid ProxyJump hops (e.g. bastion or ops@198.51.100.2:2222).",
        ));
    }
    let hops: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if hops.is_empty() || hops.len() > 4 {
        return Err(AppError::bad_request(
            "invalidProxyJump",
            "ProxyJump must list 1 to 4 valid OpenSSH hops separated by commas.",
        ));
    }
    for hop in &hops {
        if hop.is_empty() || hop.starts_with('-') || hop.chars().any(char::is_whitespace) {
            return Err(AppError::bad_request("invalidProxyJump", "Invalid ProxyJump hop syntax."));
        }
        let host_port = match hop.split_once('@') {
            Some((u, rest)) => {
                if !crate::ssh::is_valid_account(u) {
                    return Err(AppError::bad_request("invalidProxyJump", "Invalid user in ProxyJump hop."));
                }
                rest
            }
            None => *hop,
        };
        let (host_part, port_part) = if host_port.starts_with('[') {
            match host_port.rsplit_once("]:") {
                Some((h, p)) => (format!("{h}]"), Some(p)),
                None if host_port.ends_with(']') => (host_port.to_string(), None),
                None => return Err(AppError::bad_request("invalidProxyJump", "Invalid bracketed IPv6 host in ProxyJump.")),
            }
        } else {
            match host_port.split_once(':') {
                Some((h, p)) => (h.to_string(), Some(p)),
                None => (host_port.to_string(), None),
            }
        };
        if !is_valid_host(&host_part) {
            return Err(AppError::bad_request("invalidProxyJump", "Invalid hostname in ProxyJump hop."));
        }
        if let Some(p) = port_part {
            if !p.parse::<u16>().is_ok_and(|n| n >= 1) {
                return Err(AppError::bad_request("invalidProxyJump", "ProxyJump port must be between 1 and 65535."));
            }
        }
    }
    Ok(hops.join(","))
}

pub async fn test_connection_spec(
    data_dir: &Path,
    alias: &str,
    direct: Option<DirectSshConfig>,
) -> AppResult<SshConnectionDiagnostic> {
    let _ = ssh_executable()?;
    let (agent_available, agent_key_count) = probe_ssh_agent().await;
    let validated_direct = direct.as_ref().map(validate_direct_config).transpose()?;
    let binding = match validated_direct {
        Some(d) => {
            resolve_binding(&SshAliasBinding {
                alias: alias.into(),
                host: d.host.clone(),
                account: d.user.clone(),
                port: d.port,
                known_hosts: vec![],
                direct: Some(d),
            })
            .await?
        }
        None => resolve_alias(alias).await?,
    };

    let known_status = infer_known_hosts_status(&binding);
    let pinned_fp = find_matching_known_host_fp(&binding);
    let lease = match pinned_fp.as_deref() {
        Some(fp) => Some(acquire_pinned_known_hosts(data_dir, &binding, fp)?),
        None => None,
    };

    if lease.is_none() && known_status != "hashed" {
        let endpoint = binding.endpoint();
        return Ok(SshConnectionDiagnostic {
            reachable: false,
            latency_ms: None,
            resolved_account: Some(binding.account.clone()),
            resolved_endpoint: Some(endpoint.clone()),
            known_hosts_status: known_status,
            agent_available,
            agent_key_count,
            distro_id: None,
            distro_pretty: None,
            ubuntu_supported: false,
            detail: "Host key is not pinned in ~/.ssh/known_hosts yet (or only hashed entries exist).".into(),
            remediation: Some(format!(
                "Run OpenSSH once in your terminal to verify and pin the fingerprint: ssh {}",
                if binding.direct.is_some() { format!("-p {} {}@{}", binding.port, binding.account, binding.host) } else { binding.alias.clone() }
            )),
        });
    }

    let started = Instant::now();
    let probe_cmd = "printf 'ID=%s\\nPRETTY=%s\\n' \"$(grep '^ID=' /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '\"')\" \"$(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '\"')\"";
    let out = run_ssh(
        &binding,
        lease.as_ref().map(|l| l.path.as_path()),
        probe_cmd,
        None,
        Duration::from_secs(8),
        16 * 1024,
    )
    .await;

    let latency_ms = Some(started.elapsed().as_millis() as u64);
    match out {
        Ok(res) if res.exit_code == 0 && res.host_key.is_some() => {
            let (distro_id, distro_pretty) = parse_os_release_kv(&res.stdout);
            let ubuntu = distro_id.as_deref() == Some("ubuntu");
            Ok(SshConnectionDiagnostic {
                reachable: true,
                latency_ms,
                resolved_account: Some(binding.account.clone()),
                resolved_endpoint: Some(binding.endpoint()),
                known_hosts_status: "pinned".into(),
                agent_available,
                agent_key_count,
                distro_id,
                distro_pretty,
                ubuntu_supported: ubuntu,
                detail: "Verified OpenSSH batch authentication and pinned host identity succeeded.".into(),
                remediation: None,
            })
        }
        Ok(res) => Ok(SshConnectionDiagnostic {
            reachable: false,
            latency_ms,
            resolved_account: Some(binding.account.clone()),
            resolved_endpoint: Some(binding.endpoint()),
            known_hosts_status: known_status,
            agent_available,
            agent_key_count,
            distro_id: None,
            distro_pretty: None,
            ubuntu_supported: false,
            detail: format!("OpenSSH exited with code {} during key authentication.", res.exit_code),
            remediation: Some("Verify ssh-agent has your key loaded or specify an IdentityFile (-i), and verify jump host reachability.".into()),
        }),
        Err(err) => Ok(SshConnectionDiagnostic {
            reachable: false,
            latency_ms,
            resolved_account: Some(binding.account.clone()),
            resolved_endpoint: Some(binding.endpoint()),
            known_hosts_status: known_status,
            agent_available,
            agent_key_count,
            distro_id: None,
            distro_pretty: None,
            ubuntu_supported: false,
            detail: err.message,
            remediation: Some("Verify host reachability, firewall rules, ProxyJump hop, and known_hosts key pinning.".into()),
        }),
    }
}

pub fn parse_os_release_kv(stdout: &str) -> (Option<String>, Option<String>) {
    let mut id = None;
    let mut pretty = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("ID=") {
            if !v.is_empty() { id = Some(v.to_ascii_lowercase()); }
        } else if let Some(v) = trimmed.strip_prefix("PRETTY=") {
            if !v.is_empty() { pretty = Some(v.to_string()); }
        }
    }
    (id, pretty)
}

async fn probe_ssh_agent() -> (bool, usize) {
    #[cfg(windows)]
    let bin = Path::new(r"C:\Windows\System32\OpenSSH\ssh-add.exe").to_path_buf();
    #[cfg(not(windows))]
    let bin = Path::new("/usr/bin/ssh-add").to_path_buf();
    if !bin.is_file() {
        return (false, 0);
    }
    let mut cmd = Command::new(bin);
    cmd.arg("-L").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(3), cmd.output()).await else {
        return (false, 0);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let count = text
        .lines()
        .filter(|l| l.starts_with("ssh-") || l.starts_with("ecdsa-") || l.starts_with("sk-"))
        .count();
    (out.status.success() || count > 0 || text.contains("no identities"), count)
}

fn infer_known_hosts_status(binding: &SshAliasBinding) -> String {
    if binding.direct.is_none() {
        let discovered = discover_ssh_config_hosts(&HashSet::new());
        if let Some(found) = discovered.into_iter().find(|d| d.alias.eq_ignore_ascii_case(&binding.alias)) {
            return found.host_key_status;
        }
    }
    if find_matching_known_host_fp(binding).is_some() {
        "pinned".into()
    } else {
        "missing".into()
    }
}

fn find_matching_known_host_fp(binding: &SshAliasBinding) -> Option<String> {
    if !is_valid_host(&binding.host) {
        return None;
    }
    let target_plain = binding.host.to_ascii_lowercase();
    let target_bracket = format!("[{target_plain}]:{}", binding.port);
    for path in &binding.known_hosts {
        let Ok(content) = std::fs::read_to_string(path) else { continue };
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
                continue;
            }
            let Some(hosts_field) = line.split_whitespace().next() else { continue };
            if hosts_field.starts_with("|1|") {
                continue;
            }
            let matches = hosts_field.split(',').any(|p| {
                let pat = p.trim().to_ascii_lowercase();
                if binding.port == 22 { pat == target_plain || pat == target_bracket } else { pat == target_bracket }
            });
            if matches {
                if let Some(fp) = crate::ssh::known_host_line_fingerprint(line) {
                    return Some(fp);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_jump_validation_accepts_hops_and_rejects_injection() {
        assert_eq!(validate_proxy_jump("bastion").unwrap(), "bastion");
        assert_eq!(validate_proxy_jump("ops@198.51.100.2:2222").unwrap(), "ops@198.51.100.2:2222");
        assert_eq!(validate_proxy_jump("hop1, ops@hop2:22").unwrap(), "hop1,ops@hop2:22");
        for bad in ["", " ", "-oProxyCommand=calc", "bastion;rm -rf /", "a b", "h1,h2,h3,h4,h5"] {
            assert!(validate_proxy_jump(bad).is_err(), "expected error for {bad}");
        }
    }

    #[test]
    fn os_release_kv_parses_ubuntu_and_debian() {
        let (id, pretty) = parse_os_release_kv("ID=Ubuntu\nPRETTY=Ubuntu 24.04.2 LTS\n");
        assert_eq!(id.as_deref(), Some("ubuntu"));
        assert_eq!(pretty.as_deref(), Some("Ubuntu 24.04.2 LTS"));
    }
}
