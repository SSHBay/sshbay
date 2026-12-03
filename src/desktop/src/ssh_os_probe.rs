//! Platform-safe, local-timeout read-only SSH OS identification probe (ADR-008).
//! Enforces timeouts locally in Rust via `run_ssh` (`tokio::time::timeout`) with zero
//! dependency on remote `/usr/bin/timeout` or `/usr/bin/python3`, and distinguishes
//! authenticated non-POSIX Windows shells from SSH key-authentication failures.

use crate::asset_model::ProbedOsMetadata;
use crate::error::AppResult;
use crate::ssh::{run_ssh, SshAliasBinding, SshExecOutput};
use std::future::Future;
use std::path::Path;
use std::time::Duration;

const PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const PROBE_MAX_BYTES: usize = 16 * 1024;

const POSIX_OS_PROBE_CMD: &str = "sh -c 'u=$(uname -s 2>/dev/null); m=$(uname -m 2>/dev/null); id=\"\"; pretty=\"\"; ver=\"\"; mid=\"\"; if [ \"$u\" = \"Linux\" ]; then id=$(grep \"^ID=\" /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2 | tr -d \"\\\"\"); pretty=$(grep \"^PRETTY_NAME=\" /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2- | tr -d \"\\\"\"); ver=$(grep \"^VERSION_ID=\" /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2 | tr -d \"\\\"\"); mid=$(cat /etc/machine-id 2>/dev/null | tr -d \"\\r\\n\"); elif [ \"$u\" = \"Darwin\" ]; then id=\"macos\"; pretty=\"macOS\"; ver=$(sw_vers -productVersion 2>/dev/null); mid=$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F\\\" \"/IOPlatformUUID/{print \\$4}\"); fi; printf \"SSHBAY_OS=%s\\nSSHBAY_ARCH=%s\\nSSHBAY_ID=%s\\nSSHBAY_PRETTY=%s\\nSSHBAY_VER=%s\\nSSHBAY_MID=%s\\n\" \"$u\" \"$m\" \"$id\" \"$pretty\" \"$ver\" \"$mid\"'";

const WINDOWS_CMD_PROBE_CMD: &str = r#"cmd.exe /d /c "ver & reg query HKLM\SOFTWARE\Microsoft\Cryptography /v MachineGuid 2>nul & echo SSHBAY_WIN_ARCH=%PROCESSOR_ARCHITECTURE%""#;

#[derive(Debug, Clone)]
pub struct SshOsProbeResult {
    pub authenticated: bool,
    pub os_family: String,
    pub os_distro: Option<String>,
    pub distro_pretty: Option<String>,
    pub os_version: Option<String>,
    pub os_build: Option<String>,
    pub arch: Option<String>,
    pub machine_id: Option<String>,
    pub host_key: Option<String>,
    pub stderr: String,
    pub exit_code: i32,
}

impl SshOsProbeResult {
    pub fn to_probed_metadata(&self) -> ProbedOsMetadata {
        ProbedOsMetadata {
            os_family: self.os_family.clone(),
            os_distro: self.os_distro.clone(),
            os_version: self.os_version.clone(),
            os_build: self.os_build.clone(),
            arch: self.arch.clone(),
            machine_id: self.machine_id.clone(),
        }
    }
}

/// Returns `true` when OpenSSH verified the pinned host key and completed authentication,
/// even if a non-POSIX remote login shell (such as Windows `cmd.exe` or `pwsh.exe`) rejected
/// a POSIX command with a non-255 exit code.
pub fn is_ssh_authenticated_output(exit_code: i32, host_key: Option<&str>, stderr: &str) -> bool {
    if host_key.is_none() || exit_code == 255 {
        return false;
    }
    if exit_code == 0 {
        return true;
    }
    let lower = stderr.to_ascii_lowercase();
    !lower.contains("permission denied")
        && !lower.contains("host key verification failed")
        && !lower.contains("authentication failed")
}

pub async fn probe_ssh_os(
    binding: &SshAliasBinding,
    pinned_kh: Option<&Path>,
) -> AppResult<SshOsProbeResult> {
    probe_ssh_os_with(|cmd| run_ssh(binding, pinned_kh, cmd, None, PROBE_TIMEOUT, PROBE_MAX_BYTES)).await
}

pub async fn probe_ssh_os_with<F, Fut>(mut runner: F) -> AppResult<SshOsProbeResult>
where
    F: FnMut(&'static str) -> Fut,
    Fut: Future<Output = AppResult<SshExecOutput>>,
{
    let posix_out = runner(POSIX_OS_PROBE_CMD).await?;
    let authed = (posix_out.host_key.is_some() && posix_out.stdout.contains("SSHBAY_OS="))
        || is_ssh_authenticated_output(
            posix_out.exit_code,
            posix_out.host_key.as_deref(),
            &posix_out.stderr,
        );
    if !authed {
        return Ok(SshOsProbeResult {
            authenticated: false,
            os_family: "unknown".into(),
            os_distro: None,
            distro_pretty: None,
            os_version: None,
            os_build: None,
            arch: None,
            machine_id: None,
            host_key: posix_out.host_key,
            stderr: posix_out.stderr,
            exit_code: posix_out.exit_code,
        });
    }

    if let Some(parsed) = parse_posix_probe(&posix_out) {
        return Ok(parsed);
    }

    // Authenticated non-POSIX shell: run bounded Windows cmd.exe identification probe.
    let win_out = runner(WINDOWS_CMD_PROBE_CMD).await?;
    if let Some(parsed) = parse_windows_probe(&win_out, posix_out.host_key.as_deref()) {
        return Ok(parsed);
    }

    let combined_err = format!("{}\n{}", posix_out.stderr, win_out.stderr).to_ascii_lowercase();
    let looks_windows = combined_err.contains("is not recognized as an internal or external command")
        || combined_err.contains("term 'sh' is not recognized")
        || combined_err.contains("powershell")
        || combined_err.contains("cmd.exe");
    Ok(SshOsProbeResult {
        authenticated: true,
        os_family: if looks_windows { "windows".into() } else { "other".into() },
        os_distro: looks_windows.then(|| "windows".into()),
        distro_pretty: looks_windows.then(|| "Windows".into()),
        os_version: None,
        os_build: None,
        arch: None,
        machine_id: None,
        host_key: win_out.host_key.or(posix_out.host_key),
        stderr: if !win_out.stderr.is_empty() { win_out.stderr } else { posix_out.stderr },
        exit_code: win_out.exit_code,
    })
}

fn normalize_arch(raw: &str) -> Option<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => None,
        "x86_64" | "amd64" => Some("x86_64".into()),
        "arm64" | "aarch64" => Some("arm64".into()),
        "riscv64" => Some("riscv64".into()),
        _ => Some("other".into()),
    }
}

pub fn parse_posix_probe(out: &SshExecOutput) -> Option<SshOsProbeResult> {
    if !out.stdout.contains("SSHBAY_OS=") {
        return None;
    }
    let (mut uname, mut arch, mut id, mut pretty, mut ver, mut mid) =
        (String::new(), None, None, None, None, None);
    for line in out.stdout.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("SSHBAY_OS=") {
            uname = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("SSHBAY_ARCH=") {
            arch = normalize_arch(v);
        } else if let Some(v) = t.strip_prefix("SSHBAY_ID=").filter(|s| !s.trim().is_empty()) {
            id = Some(v.trim().to_ascii_lowercase());
        } else if let Some(v) = t.strip_prefix("SSHBAY_PRETTY=").filter(|s| !s.trim().is_empty()) {
            pretty = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("SSHBAY_VER=").filter(|s| !s.trim().is_empty()) {
            ver = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("SSHBAY_MID=").filter(|s| !s.trim().is_empty()) {
            mid = Some(v.trim().to_string());
        }
    }
    if uname.is_empty() {
        return None;
    }
    let os_family = match uname.to_ascii_lowercase().as_str() {
        "linux" => "linux",
        "darwin" => "macos",
        u if u.contains("mingw") || u.contains("msys") || u.contains("cygwin") => "windows",
        _ => "other",
    };
    Some(SshOsProbeResult {
        authenticated: true,
        os_family: os_family.into(),
        os_distro: id.or_else(|| (os_family == "macos").then(|| "macos".into())),
        distro_pretty: pretty,
        os_version: ver,
        os_build: None,
        arch,
        machine_id: mid,
        host_key: out.host_key.clone(),
        stderr: out.stderr.clone(),
        exit_code: out.exit_code,
    })
}

fn extract_windows_ver_build(line: &str) -> Option<String> {
    let start = line.find('[')?;
    let rest = &line[start + 1..];
    let end = rest.find(']')?;
    let inside = rest[..end].trim();
    let token = inside.split_whitespace().last()?;
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() >= 2 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
        Some(token.to_string())
    } else {
        None
    }
}

pub fn parse_windows_probe(out: &SshExecOutput, fallback_host_key: Option<&str>) -> Option<SshOsProbeResult> {
    let text = &out.stdout;
    if !text.contains("Windows") && !text.contains("SSHBAY_WIN_ARCH=") && !text.contains("MachineGuid") {
        return None;
    }
    let mut os_build = None;
    let mut os_version = None;
    let mut arch = None;
    let mut machine_id = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(full) = extract_windows_ver_build(t) {
            let parts: Vec<&str> = full.split('.').collect();
            if parts.len() >= 2 {
                os_version = Some(format!("{}.{}", parts[0], parts[1]));
            }
            os_build = Some(full);
        } else if let Some(v) = t.strip_prefix("SSHBAY_WIN_ARCH=") {
            arch = normalize_arch(v);
        } else if t.contains("MachineGuid") && t.contains("REG_SZ") {
            if let Some(guid) = t.split_whitespace().last().filter(|s| s.len() >= 8) {
                machine_id = Some(guid.to_string());
            }
        }
    }
    let pretty = match &os_build {
        Some(b) => Some(format!("Microsoft Windows {b}")),
        None => Some("Microsoft Windows".into()),
    };
    Some(SshOsProbeResult {
        authenticated: true,
        os_family: "windows".into(),
        os_distro: Some("windows".into()),
        distro_pretty: pretty,
        os_version,
        os_build,
        arch,
        machine_id,
        host_key: out.host_key.clone().or_else(|| fallback_host_key.map(str::to_string)),
        stderr: out.stderr.clone(),
        exit_code: out.exit_code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn distinguishes_authenticated_windows_shell_from_ssh_auth_failure() {
        let mut step = 0usize;
        let win = probe_ssh_os_with(|_cmd| {
            step += 1;
            let cur = step;
            async move {
                if cur == 1 {
                    Ok(SshExecOutput {
                        stdout: String::new(),
                        stderr: "'sh' is not recognized as an internal or external command".into(),
                        exit_code: 1,
                        host_key: Some("SHA256:winhostkey123".into()),
                    })
                } else {
                    Ok(SshExecOutput {
                        stdout: "Microsoft Windows [Version 10.0.20348.2849]\r\n    MachineGuid    REG_SZ    11112222-3333-4444-5555-666677778888\r\nSSHBAY_WIN_ARCH=AMD64\r\n".into(),
                        stderr: String::new(),
                        exit_code: 0,
                        host_key: Some("SHA256:winhostkey123".into()),
                    })
                }
            }
        })
        .await
        .unwrap();
        assert!(win.authenticated);
        assert_eq!(win.os_family, "windows");
        assert_eq!(win.arch.as_deref(), Some("x86_64"));
        assert_eq!(win.machine_id.as_deref(), Some("11112222-3333-4444-5555-666677778888"));

        let auth_fail = probe_ssh_os_with(|_cmd| async {
            Ok(SshExecOutput {
                stdout: String::new(),
                stderr: "Permission denied (publickey).".into(),
                exit_code: 255,
                host_key: None,
            })
        })
        .await
        .unwrap();
        assert!(!auth_fail.authenticated);
    }
}
