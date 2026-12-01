//! Read-only PuTTY session discovery from HKCU\Software\SimonTatham\PuTTY\Sessions.
//! Imports only SSH sessions (blocks Telnet/Rlogin/Raw/Serial), ignores AgentFwd (-A), and never reads secrets.

use crate::error::{AppError, AppResult};
use crate::ssh::{is_valid_account, is_valid_host};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PuttySessionCandidate {
    pub name: String,
    pub alias: String,
    pub host: String,
    pub user: String,
    pub port: u16,
    pub keepalive_interval: u16,
    pub ppk_notice: bool,
    pub agent_fwd_stripped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PuttySkippedSession {
    pub name: String,
    pub protocol: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PuttyDiscoveryResult {
    pub sessions: Vec<PuttySessionCandidate>,
    pub skipped_unsupported: Vec<PuttySkippedSession>,
}

pub async fn discover_putty_sessions() -> AppResult<PuttyDiscoveryResult> {
    #[cfg(not(windows))]
    {
        Ok(PuttyDiscoveryResult::default())
    }
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let reg = PathBuf::from(root).join("System32").join("reg.exe");
        if !reg.is_file() {
            return Ok(PuttyDiscoveryResult::default());
        }
        let mut cmd = Command::new(&reg);
        cmd.args(["query", r"HKCU\Software\SimonTatham\PuTTY\Sessions", "/s"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
        let child = cmd
            .spawn()
            .map_err(|e| AppError::unavailable("registryUnavailable", format!("Could not query PuTTY registry: {e}")))?;
        crate::job_object::assign_child_to_job(child.id());
        let out = tokio::time::timeout(Duration::from_secs(4), child.wait_with_output())
            .await
            .map_err(|_| AppError::unavailable("timeout", "PuTTY registry query timed out."))?
            .map_err(|e| AppError::unavailable("registryUnavailable", format!("PuTTY query failed: {e}")))?;
        if !out.status.success() {
            return Ok(PuttyDiscoveryResult::default());
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(parse_putty_reg_query_output(&text))
    }
}

pub fn parse_putty_reg_query_output(raw: &str) -> PuttyDiscoveryResult {
    let mut blocks: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current_name: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(sub) = extract_session_subkey(trimmed) {
            let decoded = url_decode_putty(sub);
            if decoded.eq_ignore_ascii_case("Default Settings") || decoded.is_empty() {
                current_name = None;
            } else {
                blocks.entry(decoded.clone()).or_default();
                current_name = Some(decoded);
            }
            continue;
        }
        let Some(ref name) = current_name else { continue };
        if let Some((k, v)) = parse_reg_value_line(trimmed) {
            if let Some(map) = blocks.get_mut(name) {
                map.insert(k.to_ascii_lowercase(), v);
            }
        }
    }

    let mut out = PuttyDiscoveryResult::default();
    for (name, kv) in blocks {
        let proto = kv.get("protocol").map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
        if !proto.is_empty() && proto != "ssh" {
            out.skipped_unsupported.push(PuttySkippedSession {
                name,
                protocol: proto,
            });
            continue;
        }
        let raw_host = kv.get("hostname").map(String::as_str).unwrap_or("").trim();
        if raw_host.is_empty() {
            continue;
        }
        let (host_user, host_only) = match raw_host.split_once('@') {
            Some((u, h)) => (Some(u.trim()), h.trim()),
            None => (None, raw_host),
        };
        if !is_valid_host(host_only) {
            continue;
        }
        let user_raw = kv
            .get("username")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(host_user)
            .unwrap_or("ubuntu");
        let user = if is_valid_account(user_raw) {
            user_raw.to_string()
        } else {
            "ubuntu".to_string()
        };
        let port = kv
            .get("portnumber")
            .and_then(|v| parse_reg_dword(v))
            .and_then(|n| u16::try_from(n).ok())
            .filter(|&p| p >= 1)
            .unwrap_or(22);
        let ping_mins = kv.get("pinginterval").and_then(|v| parse_reg_dword(v)).unwrap_or(0);
        let ping_secs = kv.get("pingintervalsecs").and_then(|v| parse_reg_dword(v)).unwrap_or(0);
        let keepalive = (ping_mins.saturating_mul(60).saturating_add(ping_secs)).min(600) as u16;
        let ppk_notice = kv
            .get("publickeyfile")
            .is_some_and(|p| p.trim().to_ascii_lowercase().ends_with(".ppk"));
        let agent_fwd_stripped = kv
            .get("agentfwd")
            .and_then(|v| parse_reg_dword(v))
            .is_some_and(|n| n != 0);

        out.sessions.push(PuttySessionCandidate {
            alias: slugify_putty_alias(&name),
            name,
            host: host_only.to_string(),
            user,
            port,
            keepalive_interval: if keepalive > 0 { keepalive } else { 15 },
            ppk_notice,
            agent_fwd_stripped,
        });
    }
    out
}

fn extract_session_subkey(line: &str) -> Option<&str> {
    let marker = r"\PuTTY\Sessions\";
    let idx = line.find(marker)?;
    let rest = &line[idx + marker.len()..];
    if rest.is_empty() || rest.contains('\\') {
        None
    } else {
        Some(rest)
    }
}

fn parse_reg_value_line(line: &str) -> Option<(String, String)> {
    for marker in ["REG_SZ", "REG_DWORD", "REG_EXPAND_SZ"] {
        if let Some(pos) = line.find(marker) {
            let key = line[..pos].trim();
            let val = line[pos + marker.len()..].trim();
            if !key.is_empty() {
                return Some((key.to_string(), val.to_string()));
            }
        }
    }
    None
}

fn parse_reg_dword(raw: &str) -> Option<u32> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn url_decode_putty(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out)
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect::<String>()
        .trim()
        .to_string()
}

fn slugify_putty_alias(name: &str) -> String {
    let mut s = String::new();
    let mut prev_dash = false;
    for c in name.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
            s.push(c);
            prev_dash = false;
        } else if !prev_dash && !s.is_empty() {
            s.push('-');
            prev_dash = true;
        }
    }
    let trimmed = s.trim_matches('-').chars().take(60).collect::<String>();
    if trimmed.is_empty() || !trimmed.as_bytes()[0].is_ascii_alphanumeric() {
        format!("putty-{trimmed}")
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_sessions_strips_agentfwd_and_blocks_legacy_protocols() {
        let sample = r#"
HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Default%20Settings
    Protocol    REG_SZ    ssh
    HostName    REG_SZ    192.0.2.1

HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Prod%20EU%20API
    Protocol    REG_SZ    ssh
    HostName    REG_SZ    ops@203.0.113.10
    PortNumber    REG_DWORD    0x8ae
    PublicKeyFile    REG_SZ    C:\Users\ops\prod.ppk
    AgentFwd    REG_DWORD    0x1
    PingInterval    REG_DWORD    0x0
    PingIntervalSecs    REG_DWORD    0x1e

HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Legacy%20Switch
    Protocol    REG_SZ    telnet
    HostName    REG_SZ    10.0.0.1

HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Old%20Rlogin
    Protocol    REG_SZ    rlogin
    HostName    REG_SZ    10.0.0.2
"#;
        let res = parse_putty_reg_query_output(sample);
        assert_eq!(res.sessions.len(), 1);
        let s = &res.sessions[0];
        assert_eq!(s.name, "Prod EU API");
        assert_eq!(s.alias, "prod-eu-api");
        assert_eq!(s.host, "203.0.113.10");
        assert_eq!(s.user, "ops");
        assert_eq!(s.port, 2222);
        assert_eq!(s.keepalive_interval, 30);
        assert!(s.ppk_notice);
        assert!(s.agent_fwd_stripped);
        assert_eq!(res.skipped_unsupported.len(), 2);
        assert!(res.skipped_unsupported.iter().any(|x| x.protocol == "telnet"));
        assert!(res.skipped_unsupported.iter().any(|x| x.protocol == "rlogin"));
    }
}
