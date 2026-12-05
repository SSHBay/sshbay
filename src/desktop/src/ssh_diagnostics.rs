//! ProxyJump (-J) validation, OpenSSH target resolution diagnostics, and ssh-agent checks.

use crate::error::{AppError, AppResult};
use crate::ssh::{acquire_pinned_known_hosts, is_valid_host, resolve_alias, resolve_binding, ssh_executable, SshAliasBinding};
use crate::ssh_discovery::{discover_ssh_config_hosts, validate_direct_config, DirectSshConfig};
use crate::ssh_kex::{classify_connection_kex, probe_client_kex_capabilities, SshKexDiagnostic};
use crate::ssh_kex_target::connection_kex;
use crate::ssh_os_probe::probe_ssh_os;
use crate::ssh_proxyjump::find_known_host_lines_for_endpoint;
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
    pub detected_os_family: Option<String>,
    pub distro_id: Option<String>,
    pub distro_pretty: Option<String>,
    pub ubuntu_supported: bool,
    pub detail: String,
    pub remediation: Option<String>,
    pub kex: SshKexDiagnostic,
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
    let ssh_bin = ssh_executable()?;
    let client_kex = probe_client_kex_capabilities(&ssh_bin).await;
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
                proxy_jump: None,
                jump_hops: vec![],
                identity_override: None,
                user_override: None,
            })
            .await?
        }
        None => resolve_alias(alias).await?,
    };

    let (known_status, pinned_fp) = inspect_known_hosts(&binding)?;
    let lease = match pinned_fp.as_deref() {
        Some(fp) => Some(acquire_pinned_known_hosts(data_dir, &binding, fp)?),
        None => None,
    };

    if lease.is_none() {
        let endpoint = binding.endpoint();
        return Ok(SshConnectionDiagnostic {
            reachable: false,
            latency_ms: None,
            resolved_account: Some(binding.account.clone()),
            resolved_endpoint: Some(endpoint.clone()),
            known_hosts_status: known_status,
            agent_available,
            agent_key_count,
            detected_os_family: None,
            distro_id: None,
            distro_pretty: None,
            ubuntu_supported: false,
            detail: "Host key is not pinned in ~/.ssh/known_hosts yet.".into(),
            remediation: Some(format!(
                "Run OpenSSH once in your terminal to verify and pin the fingerprint: ssh {}",
                if binding.direct.is_some() { format!("-p {} {}@{}", binding.port, binding.account, binding.host) } else { binding.alias.clone() }
            )),
            kex: classify_connection_kex(&client_kex, None),
        });
    }

    let started = Instant::now();
    let out = probe_ssh_os(&binding, lease.as_ref().map(|l| l.path.as_path())).await;
    let latency_ms = Some(started.elapsed().as_millis() as u64);
    match out {
        Ok(res) if res.authenticated && pinned_fp.is_some() && res.host_key == pinned_fp => {
            let ubuntu = res.os_family == "linux" && res.os_distro.as_deref() == Some("ubuntu");
            let kex = connection_kex(&client_kex, Some(&res.stderr), pinned_fp.as_deref());
            let detail = if res.os_family == "linux" {
                "Verified OpenSSH batch authentication and pinned host identity succeeded.".into()
            } else {
                format!(
                    "Verified OpenSSH authentication succeeded on {} (Terminal, Tunnels, and Bastion supported; Linux collectors are skipped).",
                    res.os_family
                )
            };
            Ok(SshConnectionDiagnostic {
                reachable: true,
                latency_ms,
                resolved_account: Some(binding.account.clone()),
                resolved_endpoint: Some(binding.endpoint()),
                known_hosts_status: "pinned".into(),
                agent_available,
                agent_key_count,
                detected_os_family: Some(res.os_family),
                distro_id: res.os_distro,
                distro_pretty: res.distro_pretty,
                ubuntu_supported: ubuntu,
                detail,
                remediation: None,
                kex,
            })
        }
        Ok(res) => {
            let kex = connection_kex(&client_kex, Some(&res.stderr), pinned_fp.as_deref());
            let detail = if res.authenticated && res.host_key != pinned_fp {
                "Verified OpenSSH host key did not match the pinned fingerprint in known_hosts.".into()
            } else {
                format!("OpenSSH exited with code {} during key authentication.", res.exit_code)
            };
            Ok(SshConnectionDiagnostic {
                reachable: false,
                latency_ms,
                resolved_account: Some(binding.account.clone()),
                resolved_endpoint: Some(binding.endpoint()),
                known_hosts_status: known_status,
                agent_available,
                agent_key_count,
                detected_os_family: None,
                distro_id: None,
                distro_pretty: None,
                ubuntu_supported: false,
                detail,
                remediation: Some("Verify ssh-agent has your key loaded or specify an IdentityFile (-i), and verify jump host reachability.".into()),
                kex,
            })
        }
        Err(err) => Ok(SshConnectionDiagnostic {
            reachable: false,
            latency_ms,
            resolved_account: Some(binding.account.clone()),
            resolved_endpoint: Some(binding.endpoint()),
            known_hosts_status: known_status,
            agent_available,
            agent_key_count,
            detected_os_family: None,
            distro_id: None,
            distro_pretty: None,
            ubuntu_supported: false,
            detail: err.message,
            remediation: Some("Verify host reachability, firewall rules, ProxyJump hop, and known_hosts key pinning.".into()),
            kex: classify_connection_kex(&client_kex, None),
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
    let Ok(bin) = crate::ssh::ssh_add_executable() else {
        return (false, 0);
    };
    let mut cmd = Command::new(bin);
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
    let Ok(child) = cmd.spawn() else {
        return (false, 0);
    };
    crate::job_object::assign_child_to_job(child.id());
    let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(3), child.wait_with_output()).await else {
        return (false, 0);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let count = text
        .lines()
        .filter(|l| l.starts_with("ssh-") || l.starts_with("ecdsa-") || l.starts_with("sk-"))
        .count();
    (out.status.success() || count > 0 || text.contains("no identities"), count)
}

fn inspect_known_hosts(binding: &SshAliasBinding) -> AppResult<(String, Option<String>)> {
    let (_lines, fp) = find_known_host_lines_for_endpoint(&binding.known_hosts, &binding.host, binding.port)?;
    if fp.is_some() {
        return Ok(("pinned".into(), fp));
    }
    if binding.direct.is_none() {
        let discovered = discover_ssh_config_hosts(&HashSet::new());
        if let Some(found) = discovered.into_iter().find(|d| d.alias.eq_ignore_ascii_case(&binding.alias)) {
            return Ok((found.host_key_status, None));
        }
    }
    Ok(("missing".into(), None))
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

    #[test]
    fn direct_banner_cannot_spoof_diagnostics_host_key_or_kex() {
        let pinned = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let spoof = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let stderr = format!(
            "debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1\n\
             debug1: kex: algorithm: curve25519-sha256\n\
             debug1: Server host key: ssh-ed25519 {pinned}\n\
             debug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n\
             debug1: SSH2_MSG_NEWKEYS sent\n\
             debug1: SSH2_MSG_NEWKEYS received\n\
             debug1: Remote protocol version 2.0, remote software version OpenSSH_10.0p2\n\
             debug1: kex: algorithm: mlkem768x25519-sha256\n\
             debug1: Server host key: ssh-ed25519 {spoof}\n\
             debug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n\
             debug1: Authenticated to 203.0.113.10 ([203.0.113.10]:22) using \"publickey\".\n"
        );
        let parsed_hk = crate::ssh_hostkey::verified_fingerprint_from_stderr(&stderr);
        assert_eq!(parsed_hk.as_deref(), Some(pinned));
        let (supported_kex, pq_algorithms) =
            crate::ssh_kex::parse_client_kex_list("curve25519-sha256\nmlkem768x25519-sha256\n");
        let client = crate::ssh_kex::ClientKexCapabilities {
            client_path: "ssh.exe".into(),
            client_version: Some("OpenSSH_for_Windows_10.4p1".into()),
            supports_pq_hybrid: true,
            supported_kex,
            pq_algorithms,
            prefer_program_files: true,
            active_source: "programFiles".into(),
            program_files_verified: true,
            verification_detail: String::new(),
        };
        let diag = connection_kex(&client, Some(&stderr), Some(pinned));
        assert_eq!(diag.status, "classical");
        assert_eq!(diag.algorithm.as_deref(), Some("curve25519-sha256"));
    }
}
