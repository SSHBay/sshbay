//! Hardened ProxyJump hop-chain resolution, hashed `known_hosts` lookup (`ssh-keygen -F`),
//! and nested `-o ProxyCommand` generation so jump hops never bypass `BatchMode=yes`
//! or `PinnedKnownHostsLease` host-key pinning (CRIT-01, MED-10).

use crate::error::{AppError, AppResult};
use crate::ssh::{is_valid_account, is_valid_host, ssh_executable, REQUIRED_OPTIONS};
use crate::ssh_diagnostics::validate_proxy_jump;
use crate::ssh_discovery::{expand_ssh_path, split_ssh_tokens};
pub use crate::ssh_proxyjump_cmd::{build_hardened_proxy_command, find_known_host_lines_for_endpoint};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const MAX_JUMP_HOPS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedJumpHop {
    pub spec: String,
    pub host: String,
    pub user: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_files: Vec<PathBuf>,
    #[serde(default)]
    pub identities_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_hosts: Vec<PathBuf>,
}

pub fn ssh_keygen_executable() -> AppResult<PathBuf> {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let p = PathBuf::from(root).join("System32").join("OpenSSH").join("ssh-keygen.exe");
        if p.is_file() {
            return Ok(p);
        }
        Err(AppError::unavailable("nativeClientUnavailable", "Windows OpenSSH ssh-keygen.exe was not found."))
    }
    #[cfg(not(windows))]
    {
        let p = PathBuf::from("/usr/bin/ssh-keygen");
        if p.is_file() {
            return Ok(p);
        }
        Err(AppError::unavailable("nativeClientUnavailable", "OpenSSH ssh-keygen was not found."))
    }
}

pub fn default_user_known_hosts() -> Vec<PathBuf> {
    let mut list = Vec::new();
    if let Some(home) = dirs::home_dir() {
        list.push(home.join(".ssh").join("known_hosts"));
        list.push(home.join(".ssh").join("known_hosts2"));
    }
    list
}

fn parse_hop_token(raw: &str) -> AppResult<(Option<String>, String, Option<u16>)> {
    let (user, host_port) = match raw.split_once('@') {
        Some((u, rest)) => (Some(u.to_string()), rest),
        None => (None, raw),
    };
    let (host, port) = if host_port.starts_with('[') {
        match host_port.rsplit_once("]:") {
            Some((h, p)) => (h.trim_start_matches('[').to_string(), p.parse::<u16>().ok()),
            None => (host_port.trim_matches(['[', ']']).to_string(), None),
        }
    } else if let Some((h, p)) = host_port.split_once(':') {
        (h.to_string(), p.parse::<u16>().ok())
    } else {
        (host_port.to_string(), None)
    };
    if !is_valid_host(&host) {
        return Err(AppError::bad_request("invalidProxyJump", "Invalid hostname in ProxyJump hop."));
    }
    if let Some(ref u) = user {
        if !is_valid_account(u) {
            return Err(AppError::bad_request("invalidProxyJump", "Invalid user in ProxyJump hop."));
        }
    }
    Ok((user, host, port))
}

async fn resolve_single_hop_spec(
    raw_spec: &str,
    fallback_identity: Option<&str>,
) -> AppResult<(ResolvedJumpHop, Option<String>)> {
    let ssh = ssh_executable()?;
    let (opt_user, raw_host, opt_port) = parse_hop_token(raw_spec)?;
    let mut args: Vec<String> = vec!["-G".into()];
    for opt in REQUIRED_OPTIONS {
        args.push("-o".into());
        args.push((*opt).into());
    }
    if let Some(p) = opt_port {
        args.push("-p".into());
        args.push(p.to_string());
    }
    if let Some(ref u) = opt_user {
        args.push("-l".into());
        args.push(u.clone());
    }
    args.push("--".into());
    args.push(raw_host.clone());

    let mut cmd = Command::new(&ssh);
    cmd.args(&args)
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
    let out = tokio::time::timeout(Duration::from_secs(8), cmd.output())
        .await
        .map_err(|_| AppError::unavailable("timeout", "OpenSSH ProxyJump resolution timed out."))?
        .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not run ssh -G for ProxyJump hop."))?;
    if !out.status.success() {
        return Err(AppError::unavailable(
            "nativeResolutionFailed",
            format!("OpenSSH could not resolve ProxyJump hop '{raw_spec}'."),
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let home = dirs::home_dir().unwrap_or_default();
    let prog_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());

    let mut host = raw_host;
    let mut user = opt_user.unwrap_or_default();
    let mut port = opt_port.unwrap_or(22);
    let mut identities_only = false;
    let mut identity_files = Vec::new();
    let mut known_hosts = Vec::new();
    let mut nested_jump: Option<String> = None;

    for line in stdout.lines() {
        let Some((k, v)) = line.split_once(' ') else { continue };
        let val = v.trim();
        match k {
            "hostname" if is_valid_host(val) => host = val.to_string(),
            "user" if is_valid_account(val) => user = val.to_string(),
            "port" => {
                if let Ok(p) = val.parse::<u16>() {
                    if p > 0 { port = p; }
                }
            }
            "identitiesonly" => identities_only = val.eq_ignore_ascii_case("yes"),
            "identityfile" => {
                let p = expand_ssh_path(val);
                if p.is_file() && !identity_files.contains(&p) && identity_files.len() < 4 {
                    identity_files.push(p);
                }
            }
            "proxyjump" if !val.eq_ignore_ascii_case("none") && !val.is_empty() => {
                nested_jump = Some(val.to_string());
            }
            "userknownhostsfile" | "globalknownhostsfile" => {
                for tok in split_ssh_tokens(val) {
                    if tok.eq_ignore_ascii_case("none") || known_hosts.len() >= 16 {
                        continue;
                    }
                    let expanded = if let Some(rest) = tok.strip_prefix("~/").or_else(|| tok.strip_prefix("~\\")) {
                        home.join(rest)
                    } else if let Some(rest) = tok.strip_prefix("__PROGRAMDATA__") {
                        PathBuf::from(&prog_data).join(rest.trim_start_matches(['/', '\\']))
                    } else {
                        PathBuf::from(&tok)
                    };
                    if expanded.is_absolute() && !known_hosts.contains(&expanded) {
                        known_hosts.push(expanded);
                    }
                }
            }
            _ => {}
        }
    }
    if user.is_empty() {
        return Err(AppError::unavailable(
            "invalidNativeResolution",
            format!("ProxyJump hop '{raw_spec}' resolved without a valid username."),
        ));
    }
    if identity_files.is_empty() {
        if let Some(fb) = fallback_identity {
            let p = expand_ssh_path(fb);
            if p.is_file() {
                identity_files.push(p);
                identities_only = true;
            }
        }
    }
    for d in default_user_known_hosts() {
        if !known_hosts.contains(&d) {
            known_hosts.push(d);
        }
    }
    Ok((
        ResolvedJumpHop {
            spec: raw_spec.to_string(),
            host,
            user,
            port,
            identity_files,
            identities_only,
            known_hosts,
        },
        nested_jump,
    ))
}

/// Expands a comma-separated ProxyJump chain (including nested alias hops) into ordered hops.
pub async fn resolve_jump_chain(
    raw_proxy_jump: &str,
    fallback_identity: Option<&str>,
) -> AppResult<Vec<ResolvedJumpHop>> {
    let mut visited = HashSet::new();
    let mut resolved = Vec::new();
    resolve_jump_chain_inner(raw_proxy_jump, fallback_identity, &mut visited, &mut resolved).await?;
    Ok(resolved)
}

async fn resolve_jump_chain_inner(
    raw_proxy_jump: &str,
    fallback_identity: Option<&str>,
    visited: &mut HashSet<String>,
    resolved: &mut Vec<ResolvedJumpHop>,
) -> AppResult<()> {
    let cleaned = validate_proxy_jump(raw_proxy_jump)?;
    for spec in cleaned.split(',') {
        let key = spec.to_ascii_lowercase();
        if !visited.insert(key) {
            return Err(AppError::bad_request("invalidProxyJump", "ProxyJump hop cycle detected."));
        }
        if resolved.len() >= MAX_JUMP_HOPS {
            return Err(AppError::bad_request("invalidProxyJump", "ProxyJump chain exceeds maximum depth of 4 hops."));
        }
        let (hop, nested) = resolve_single_hop_spec(spec, fallback_identity).await?;
        if let Some(inner) = nested {
            Box::pin(resolve_jump_chain_inner(&inner, fallback_identity, visited, resolved)).await?;
        }
        if resolved.len() >= MAX_JUMP_HOPS {
            return Err(AppError::bad_request("invalidProxyJump", "ProxyJump chain exceeds maximum depth of 4 hops."));
        }
        resolved.push(hop);
    }
    Ok(())
}
