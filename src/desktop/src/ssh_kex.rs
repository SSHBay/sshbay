//! Post-Quantum Key Exchange (PQ-KEX, OS-15 Phase 1) detection and diagnostics.
//! Probes `ssh -Q kex` and `ssh -V` once per OpenSSH client binary path (cached in memory),
//! parses negotiated KEX from the diagnostic `ssh -v` stderr path (without adding `-v` to normal sessions),
//! and classifies connections into `pqHybrid`, `classical`, or `unknown` with factual root-cause guidance.

use crate::ssh::ssh_executable;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::process::Command;

pub const PQ_HYBRID_KEX_ALGORITHMS: &[&str] = &[
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem1024nistp384-sha384",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClientKexCapabilities {
    pub client_path: String,
    pub client_version: Option<String>,
    pub supported_kex: Vec<String>,
    pub pq_algorithms: Vec<String>,
    pub supports_pq_hybrid: bool,
    #[serde(default)]
    pub prefer_program_files: bool,
    #[serde(default)]
    pub active_source: String,
    #[serde(default)]
    pub program_files_verified: bool,
    #[serde(default)]
    pub verification_detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SshKexDiagnostic {
    /// `"pqHybrid"` | `"classical"` | `"unknown"`
    pub status: String,
    pub algorithm: Option<String>,
    /// `None` when `pqHybrid`; otherwise `"clientUnsupported"` | `"serverUnsupported"` | `"serverConfigOverride"` | `"unknown"`
    pub cause: Option<String>,
    pub client_version: Option<String>,
    pub server_ssh_version: Option<String>,
    pub client_supports_pq: bool,
    pub client_pq_algorithms: Vec<String>,
}

static CLIENT_KEX_CACHE: OnceLock<Mutex<HashMap<PathBuf, ClientKexCapabilities>>> = OnceLock::new();

pub fn is_pq_hybrid_kex(alg: &str) -> bool {
    let trimmed = alg.trim();
    PQ_HYBRID_KEX_ALGORITHMS
        .iter()
        .any(|pq| pq.eq_ignore_ascii_case(trimmed))
}

pub fn parse_client_kex_list(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut all = Vec::new();
    let mut pq = Vec::new();
    for line in raw.lines() {
        let alg = line.trim();
        if alg.is_empty() || alg.contains(char::is_whitespace) {
            continue;
        }
        if !all.iter().any(|x: &String| x == alg) {
            all.push(alg.to_string());
        }
        if is_pq_hybrid_kex(alg) && !pq.iter().any(|x: &String| x == alg) {
            pq.push(alg.to_string());
        }
    }
    (all, pq)
}

pub fn parse_client_version(raw: &str) -> Option<String> {
    raw.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(120).collect())
}

/// Extracts the negotiated KEX algorithm for the target hop (the final `debug1: kex: algorithm:` line).
pub fn parse_negotiated_kex(stderr: &str) -> Option<String> {
    let mut last = None;
    for line in stderr.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("debug1: kex: algorithm:")
            .or_else(|| trimmed.strip_prefix("kex: algorithm:"))
        {
            let alg = rest.split_whitespace().next().unwrap_or("").trim();
            if !alg.is_empty() {
                last = Some(alg.to_string());
            }
        }
    }
    last
}

/// Extracts the target server software version from the final `debug1: Remote protocol version ...` line.
pub fn parse_remote_ssh_version(stderr: &str) -> Option<String> {
    let marker = "remote software version ";
    let mut last = None;
    for line in stderr.lines() {
        if let Some(idx) = line.find(marker) {
            let ver = line[idx + marker.len()..].trim();
            if !ver.is_empty() {
                last = Some(ver.chars().take(120).collect());
            }
        }
    }
    last
}

fn parse_openssh_major_minor(version_str: &str) -> Option<(u32, u32)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"OpenSSH(?:_for_Windows)?_(\d+)\.(\d+)").unwrap());
    let caps = re.captures(version_str)?;
    let major = caps.get(1)?.as_str().parse::<u32>().ok()?;
    let minor = caps.get(2)?.as_str().parse::<u32>().ok()?;
    Some((major, minor))
}

pub fn classify_connection_kex(
    client: &ClientKexCapabilities,
    debug_stderr: Option<&str>,
) -> SshKexDiagnostic {
    let algorithm = debug_stderr.and_then(parse_negotiated_kex);
    let server_ssh_version = debug_stderr.and_then(parse_remote_ssh_version);

    let (status, cause) = match algorithm.as_deref() {
        Some(alg) if is_pq_hybrid_kex(alg) => ("pqHybrid".to_string(), None),
        Some(_) => {
            let reason = if !client.supports_pq_hybrid {
                "clientUnsupported"
            } else if let Some(ref sv) = server_ssh_version {
                match parse_openssh_major_minor(sv) {
                    Some((maj, _)) if maj >= 9 => "serverConfigOverride",
                    Some(_) => "serverUnsupported",
                    None => "unknown",
                }
            } else {
                "unknown"
            };
            ("classical".to_string(), Some(reason.to_string()))
        }
        None => {
            let reason = if !client.supports_pq_hybrid {
                "clientUnsupported"
            } else {
                "unknown"
            };
            ("unknown".to_string(), Some(reason.to_string()))
        }
    };

    SshKexDiagnostic {
        status,
        algorithm,
        cause,
        client_version: client.client_version.clone(),
        server_ssh_version,
        client_supports_pq: client.supports_pq_hybrid,
        client_pq_algorithms: client.pq_algorithms.clone(),
    }
}

pub async fn probe_client_kex_capabilities(ssh_bin: &Path) -> ClientKexCapabilities {
    let status = crate::ssh_win32_verify::open_ssh_source_status();
    let cache = CLIENT_KEX_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(mut hit) = cache.lock().unwrap().get(ssh_bin).cloned() {
        hit.prefer_program_files = status.prefer_program_files;
        hit.active_source = status.active_source;
        hit.program_files_verified = status.program_files_verified;
        hit.verification_detail = status.verification_detail;
        return hit;
    }

    let kex_out = run_ssh_probe(ssh_bin, &["-Q", "kex"]).await;
    let ver_out = run_ssh_probe(ssh_bin, &["-V"]).await;

    let (supported_kex, pq_algorithms) = parse_client_kex_list(&kex_out);
    let client_version = parse_client_version(&ver_out);
    let caps = ClientKexCapabilities {
        client_path: ssh_bin.to_string_lossy().into_owned(),
        client_version,
        supports_pq_hybrid: !pq_algorithms.is_empty(),
        supported_kex,
        pq_algorithms,
        prefer_program_files: status.prefer_program_files,
        active_source: status.active_source,
        program_files_verified: status.program_files_verified,
        verification_detail: status.verification_detail,
    };
    cache.lock().unwrap().insert(ssh_bin.to_path_buf(), caps.clone());
    caps
}

pub async fn probe_default_client_kex() -> ClientKexCapabilities {
    let status = crate::ssh_win32_verify::open_ssh_source_status();
    match ssh_executable() {
        Ok(path) => probe_client_kex_capabilities(&path).await,
        Err(_) => ClientKexCapabilities {
            client_path: String::new(),
            client_version: None,
            supported_kex: Vec::new(),
            pq_algorithms: Vec::new(),
            supports_pq_hybrid: false,
            prefer_program_files: status.prefer_program_files,
            active_source: status.active_source,
            program_files_verified: status.program_files_verified,
            verification_detail: status.verification_detail,
        },
    }
}

async fn run_ssh_probe(ssh_bin: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new(ssh_bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let Ok(child) = cmd.spawn() else { return String::new() };
    crate::job_object::assign_child_to_job(child.id());
    let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(3), child.wait_with_output()).await else {
        return String::new();
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !stdout.trim().is_empty() {
        stdout.into_owned()
    } else {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIN_9_5_KEX: &str = "\
diffie-hellman-group1-sha1
diffie-hellman-group14-sha1
diffie-hellman-group14-sha256
diffie-hellman-group16-sha512
diffie-hellman-group18-sha512
diffie-hellman-group-exchange-sha1
diffie-hellman-group-exchange-sha256
ecdh-sha2-nistp256
ecdh-sha2-nistp384
ecdh-sha2-nistp521
curve25519-sha256
curve25519-sha256@libssh.org
";

    const WIN_10_4_KEX: &str = "\
diffie-hellman-group14-sha256
curve25519-sha256
sntrup761x25519-sha512
sntrup761x25519-sha512@openssh.com
mlkem768x25519-sha256
";

    fn caps_from(ver: &str, kex_raw: &str) -> ClientKexCapabilities {
        let (supported_kex, pq_algorithms) = parse_client_kex_list(kex_raw);
        ClientKexCapabilities {
            client_path: "ssh.exe".into(),
            client_version: Some(ver.into()),
            supports_pq_hybrid: !pq_algorithms.is_empty(),
            supported_kex,
            pq_algorithms,
            prefer_program_files: false,
            active_source: "system32".into(),
            program_files_verified: false,
            verification_detail: String::new(),
        }
    }

    #[test]
    fn classifies_windows_9_5p2_inbox_as_classical_client_unsupported() {
        let client = caps_from("OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2", WIN_9_5_KEX);
        assert!(!client.supports_pq_hybrid);
        let stderr = "\
debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
debug1: kex: algorithm: curve25519-sha256
debug1: kex: host key algorithm: ssh-ed25519
";
        let diag = classify_connection_kex(&client, Some(stderr));
        assert_eq!(diag.status, "classical");
        assert_eq!(diag.algorithm.as_deref(), Some("curve25519-sha256"));
        assert_eq!(diag.cause.as_deref(), Some("clientUnsupported"));
        assert_eq!(diag.server_ssh_version.as_deref(), Some("OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"));
    }

    #[test]
    fn classifies_openssh_9_6_sntrup_and_10_4_mlkem_as_pq_hybrid() {
        let client_9_6 = caps_from(
            "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13",
            "curve25519-sha256\nsntrup761x25519-sha512@openssh.com\n",
        );
        let stderr_9_6 = "\
debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
debug1: kex: algorithm: sntrup761x25519-sha512@openssh.com
";
        let d1 = classify_connection_kex(&client_9_6, Some(stderr_9_6));
        assert_eq!(d1.status, "pqHybrid");
        assert_eq!(d1.algorithm.as_deref(), Some("sntrup761x25519-sha512@openssh.com"));
        assert_eq!(d1.cause, None);

        let client_10_4 = caps_from("OpenSSH_for_Windows_10.4p1 Win32-OpenSSH-GitHub, LibreSSL 4.3.3", WIN_10_4_KEX);
        assert!(client_10_4.supports_pq_hybrid);
        let stderr_10 = "\
debug1: Remote protocol version 2.0, remote software version OpenSSH_10.0p2 Ubuntu-5
debug1: kex: algorithm: mlkem768x25519-sha256
";
        let d2 = classify_connection_kex(&client_10_4, Some(stderr_10));
        assert_eq!(d2.status, "pqHybrid");
        assert_eq!(d2.algorithm.as_deref(), Some("mlkem768x25519-sha256"));
        assert_eq!(d2.cause, None);
    }

    #[test]
    fn distinguishes_server_unsupported_server_override_and_proxyjump_target_hop() {
        let client = caps_from("OpenSSH_for_Windows_10.4p1", WIN_10_4_KEX);
        let ubuntu_22 = "\
debug1: Remote protocol version 2.0, remote software version OpenSSH_8.9p1 Ubuntu-3ubuntu0.10
debug1: kex: algorithm: curve25519-sha256
";
        let d_old = classify_connection_kex(&client, Some(ubuntu_22));
        assert_eq!(d_old.status, "classical");
        assert_eq!(d_old.cause.as_deref(), Some("serverUnsupported"));

        let ubuntu_24_override = "\
debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
debug1: kex: algorithm: curve25519-sha256
";
        let d_ovr = classify_connection_kex(&client, Some(ubuntu_24_override));
        assert_eq!(d_ovr.status, "classical");
        assert_eq!(d_ovr.cause.as_deref(), Some("serverConfigOverride"));

        let proxyjump = "\
debug1: Remote protocol version 2.0, remote software version OpenSSH_8.9p1 Ubuntu-3ubuntu0.10
debug1: kex: algorithm: curve25519-sha256
debug1: Remote protocol version 2.0, remote software version OpenSSH_10.0p2 Ubuntu-5
debug1: kex: algorithm: mlkem768x25519-sha256
";
        let d_jump = classify_connection_kex(&client, Some(proxyjump));
        assert_eq!(d_jump.status, "pqHybrid");
        assert_eq!(d_jump.algorithm.as_deref(), Some("mlkem768x25519-sha256"));
        assert_eq!(d_jump.server_ssh_version.as_deref(), Some("OpenSSH_10.0p2 Ubuntu-5"));
    }
}
