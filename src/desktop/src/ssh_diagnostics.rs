//! ProxyJump (-J) validation, OpenSSH target resolution diagnostics, and ssh-agent checks.

use crate::error::{AppError, AppResult};
use crate::ssh::{is_valid_host, resolve_alias, resolve_binding, ssh_executable, SshAliasBinding};
use crate::ssh_auth::SshAuthMode;
use crate::ssh_discovery::{discover_ssh_config_hosts, validate_direct_config, DirectSshConfig};
use crate::ssh_error_classify::classify_ssh_stderr;
use crate::ssh_hostkey::collect_revoked_fingerprints;
use crate::ssh_kex::{classify_connection_kex, probe_client_kex_capabilities, SshKexDiagnostic};
use crate::ssh_kex_target::connection_kex;
use crate::ssh_os_probe::probe_ssh_os;
use crate::ssh_trust_store::{
    acquire_known_endpoint_lease, all_known_hosts_for_binding, inspect_endpoint_trust,
};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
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
    test_connection_spec_with_mode(data_dir, alias, direct, SshAuthMode::Auto).await
}

pub async fn test_connection_spec_with_mode(
    data_dir: &Path,
    alias: &str,
    direct: Option<DirectSshConfig>,
    auth_mode: SshAuthMode,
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
                host_key_alias: None,
            })
            .await?
        }
        None => resolve_alias(alias).await?,
    };

    let target_cli = if binding.direct.is_some() {
        let host_fmt = if binding.host.contains(':') && !binding.host.starts_with('[') {
            format!("[{}]", binding.host)
        } else {
            binding.host.clone()
        };
        if binding.port != 22 {
            format!("{}@{}:{}", binding.account, host_fmt, binding.port)
        } else {
            format!("{}@{}", binding.account, host_fmt)
        }
    } else {
        binding.alias.clone()
    };
    let cli_cmd = if binding.direct.is_some() && binding.port != 22 {
        format!("ssh -p {} {}@{}", binding.port, binding.account, binding.host)
    } else if binding.direct.is_some() {
        format!("ssh {}@{}", binding.account, binding.host)
    } else {
        format!("ssh {}", binding.alias)
    };

    let (known_status, ca_trusted, pinned_fps) = inspect_known_hosts(data_dir, &binding)?;
    if known_status == "revoked" {
        return Ok(revoked_diag(
            &binding, None, agent_available, agent_key_count, &client_kex,
            "This server's host key is marked @revoked in known_hosts. SSHBay blocked the connection.".into(),
        ));
    }

    let (lease, lease_err_msg) = match acquire_known_endpoint_lease(data_dir, &binding) {
        Ok((l, _, _)) => (Some(l), None),
        Err(e) if e.code == "hostKeyMissing" => (None, Some(e.message)),
        Err(e) if e.code == "hostKeyRevoked" => {
            return Ok(revoked_diag(&binding, None, agent_available, agent_key_count, &client_kex, e.message));
        }
        Err(e) => return Err(e),
    };

    if lease.is_none() {
        let endpoint = binding.endpoint();
        return Ok(SshConnectionDiagnostic {
            reachable: false,
            latency_ms: None,
            resolved_account: Some(binding.account.clone()),
            resolved_endpoint: Some(endpoint),
            known_hosts_status: if known_status == "pinned" { "missing".into() } else { known_status },
            agent_available,
            agent_key_count,
            detected_os_family: None,
            distro_id: None,
            distro_pretty: None,
            ubuntu_supported: false,
            detail: lease_err_msg.unwrap_or_else(|| "Host key is not pinned in ~/.ssh/known_hosts or SSHBay's trust store yet.".into()),
            remediation: Some("Use 'Verify & pin host key' below or verify the SHA-256 fingerprint once with OpenSSH.".into()),
            remediation_command: Some(cli_cmd),
            error_code: Some("hostKeyMissing".into()),
            kex: classify_connection_kex(&client_kex, None),
        });
    }

    let revoked_fps = collect_revoked_fingerprints(&all_known_hosts_for_binding(data_dir, &binding));
    let started = Instant::now();
    let out = probe_ssh_os(&binding, lease.as_ref().map(|l| l.path.as_path())).await;
    let latency_ms = Some(started.elapsed().as_millis() as u64);
    match out {
        Ok(res) => {
            if res.host_key.as_ref().is_some_and(|hk| revoked_fps.contains(hk)) {
                return Ok(revoked_diag(
                    &binding, latency_ms, agent_available, agent_key_count, &client_kex,
                    "The presented SSH host key is marked @revoked in known_hosts. SSHBay blocked the connection.".into(),
                ));
            }
            let matched_fp = res
                .host_key
                .as_ref()
                .filter(|hk| pinned_fps.iter().any(|p| p == *hk))
                .cloned();
            let host_key_ok = if ca_trusted {
                res.host_key.is_some()
            } else {
                matched_fp.is_some()
            };
            if res.authenticated && host_key_ok {
                let ubuntu = res.os_family == "linux" && res.os_distro.as_deref() == Some("ubuntu");
                let kex = connection_kex(
                    &client_kex,
                    Some(&res.stderr),
                    matched_fp.as_deref().or(res.host_key.as_deref()),
                );
                let detail = if res.os_family == "linux" {
                    "Verified OpenSSH batch authentication and pinned host identity succeeded.".into()
                } else {
                    format!(
                        "Verified OpenSSH authentication succeeded on {} (Terminal, Tunnels, and Bastion supported; Linux collectors are skipped).",
                        res.os_family
                    )
                };
                return Ok(SshConnectionDiagnostic {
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
                    remediation_command: None,
                    error_code: None,
                    kex,
                });
            }
            let kex = connection_kex(
                &client_kex,
                Some(&res.stderr),
                matched_fp.as_deref().or_else(|| pinned_fps.first().map(String::as_str)),
            );
            if res.authenticated && !host_key_ok {
                return Ok(SshConnectionDiagnostic {
                    reachable: false,
                    latency_ms,
                    resolved_account: Some(binding.account.clone()),
                    resolved_endpoint: Some(binding.endpoint()),
                    known_hosts_status: "mismatch".into(),
                    agent_available,
                    agent_key_count,
                    detected_os_family: None,
                    distro_id: None,
                    distro_pretty: None,
                    ubuntu_supported: false,
                    detail: "Verified OpenSSH host key did not match any pinned fingerprint on record.".into(),
                    remediation: Some("Verify the new SHA-256 fingerprint out of band before rotating the pinned host key.".into()),
                    remediation_command: None,
                    error_code: Some("hostKeyMismatch".into()),
                    kex,
                });
            }
            let classified = classify_ssh_stderr(
                &res.stderr,
                res.exit_code,
                auth_mode,
                binding.proxy_jump.is_some(),
                Some(&target_cli),
            );
            let next_kh = if classified.code == "hostKeyMismatch" {
                "mismatch".into()
            } else if classified.code == "hostKeyRevoked" {
                "revoked".into()
            } else {
                known_status
            };
            Ok(SshConnectionDiagnostic {
                reachable: false,
                latency_ms,
                resolved_account: Some(binding.account.clone()),
                resolved_endpoint: Some(binding.endpoint()),
                known_hosts_status: next_kh,
                agent_available,
                agent_key_count,
                detected_os_family: None,
                distro_id: None,
                distro_pretty: None,
                ubuntu_supported: false,
                detail: classified.detail,
                remediation: Some(classified.remediation),
                remediation_command: classified.remediation_command,
                error_code: Some(classified.code),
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
            remediation_command: None,
            error_code: Some(err.code),
            kex: classify_connection_kex(&client_kex, None),
        }),
    }
}

fn revoked_diag(
    binding: &SshAliasBinding,
    latency_ms: Option<u64>,
    agent_available: bool,
    agent_key_count: usize,
    client_kex: &crate::ssh_kex::ClientKexCapabilities,
    detail: String,
) -> SshConnectionDiagnostic {
    SshConnectionDiagnostic {
        reachable: false,
        latency_ms,
        resolved_account: Some(binding.account.clone()),
        resolved_endpoint: Some(binding.endpoint()),
        known_hosts_status: "revoked".into(),
        agent_available,
        agent_key_count,
        detected_os_family: None,
        distro_id: None,
        distro_pretty: None,
        ubuntu_supported: false,
        detail,
        remediation: Some("Confirm the host key rotation out of band with the server administrator before updating known_hosts.".into()),
        remediation_command: None,
        error_code: Some("hostKeyRevoked".into()),
        kex: classify_connection_kex(client_kex, None),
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
        .kill_on_drop(true)
        .env_remove("SSH_ASKPASS")
        .env_remove("SSH_SK_PROVIDER")
        .env_remove("OPENSSH_STDIO_MODE")
        .env("SSH_ASKPASS_REQUIRE", "never");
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

fn inspect_known_hosts(data_dir: &Path, binding: &SshAliasBinding) -> AppResult<(String, bool, Vec<String>)> {
    let state = inspect_endpoint_trust(data_dir, None, binding)?;
    if state.status == "revoked" {
        return Ok(("revoked".into(), false, vec![]));
    }
    if state.status == "pinned" {
        return Ok(("pinned".into(), state.ca_trusted, state.fingerprints));
    }
    if binding.direct.is_none() {
        let discovered = discover_ssh_config_hosts(&HashSet::new());
        if let Some(found) = discovered.into_iter().find(|d| d.alias.eq_ignore_ascii_case(&binding.alias)) {
            return Ok((found.host_key_status, false, vec![]));
        }
    }
    Ok(("missing".into(), false, vec![]))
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
