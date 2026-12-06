//! Platform-safe, local-timeout read-only SSH OS identification probe (ADR-008).
//! Enforces timeouts locally in Rust via `run_ssh` (`tokio::time::timeout`) with zero
//! dependency on remote `/usr/bin/timeout` or `/usr/bin/python3`, and distinguishes
//! authenticated non-POSIX Windows shells from SSH key-authentication failures.

use crate::asset_model::ProbedOsMetadata;
use crate::error::{AppError, AppResult};
use crate::ssh::{run_ssh_lossy, SshAliasBinding, SshExecOutput};
use crate::ssh_hostkey::client_debug_before_auth;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

const PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const PROBE_MAX_BYTES: usize = 64 * 1024;

// Zero >, <, |, or & characters so non-POSIX Windows cmd.exe fails fast with zero file side effects.
const POSIX_OS_PROBE_CMD: &str = r#"sh -c 'u=$(uname -s); m=$(uname -m); printf "SSHBAY_OS=%s\nSSHBAY_ARCH=%s\n" "$u" "$m"; if [ "$u" = "Linux" ]; then if [ -r /etc/os-release ]; then awk -F= "/^ID=/{v=substr(\$0,4); gsub(/[\"\r]/,\"\",v); printf \"SSHBAY_ID=%s\n\",v} /^PRETTY_NAME=/{v=substr(\$0,13); gsub(/[\"\r]/,\"\",v); printf \"SSHBAY_PRETTY=%s\n\",v} /^VERSION_ID=/{v=substr(\$0,12); gsub(/[\"\r]/,\"\",v); printf \"SSHBAY_VER=%s\n\",v}" /etc/os-release; fi; if [ -r /etc/machine-id ]; then awk "NR==1{gsub(/[\r\n ]/,\"\"); printf \"SSHBAY_MID=%s\n\",\$0}" /etc/machine-id; fi; elif [ "$u" = "Darwin" ]; then printf "SSHBAY_ID=macos\nSSHBAY_PRETTY=macOS\n"; if [ -x /usr/bin/sw_vers ]; then printf "SSHBAY_VER=%s\n" "$(/usr/bin/sw_vers -productVersion)"; fi; if [ -x /usr/sbin/ioreg ]; then raw=$(/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice); case "$raw" in *IOPlatformUUID*) mid=${raw#*IOPlatformUUID}; mid=${mid#*=}; mid=${mid#*\"}; mid=${mid%%\"*}; printf "SSHBAY_MID=%s\n" "$mid";; esac; fi; fi'"#;

const WINDOWS_CMD_PROBE_CMD: &str = r#"cmd.exe /d /c "ver & reg query HKLM\SOFTWARE\Microsoft\Cryptography /v MachineGuid /reg:64 & echo SSHBAY_WIN_ARCH=%PROCESSOR_ARCHITECTURE%""#;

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

fn validate_probe_machine_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("non-linux:")
        || lower.starts_with("unverified:")
        || lower == "linux-minimal"
        || lower.starts_with("linux-minimal:")
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Returns `true` when OpenSSH verified the pinned host key and completed authentication,
/// even if a non-POSIX remote login shell rejected a POSIX command with a non-255 exit code.
pub fn is_ssh_authenticated_output(exit_code: i32, host_key: Option<&str>, stderr: &str) -> bool {
    if host_key.is_none() || exit_code < 0 || exit_code == 255 {
        return false;
    }
    let (pre_auth, saw_auth_line) = client_debug_before_auth(stderr);
    let pre_lower = pre_auth.to_ascii_lowercase();
    let has_auth_error = pre_lower.contains("permission denied")
        || pre_lower.contains("host key verification failed")
        || pre_lower.contains("authentication failed");
    if saw_auth_line {
        return !has_auth_error;
    }
    if pre_auth.contains("debug1:") {
        return false;
    }
    if exit_code == 0 {
        return true;
    }
    !has_auth_error
}

pub async fn probe_ssh_os(
    binding: &SshAliasBinding,
    pinned_kh: Option<&Path>,
) -> AppResult<SshOsProbeResult> {
    probe_ssh_os_with(|cmd| run_ssh_lossy(binding, pinned_kh, cmd, None, PROBE_TIMEOUT, PROBE_MAX_BYTES)).await
}

fn unauthenticated_result(out: SshExecOutput) -> SshOsProbeResult {
    SshOsProbeResult {
        authenticated: false,
        os_family: "unknown".into(),
        os_distro: None,
        distro_pretty: None,
        os_version: None,
        os_build: None,
        arch: None,
        machine_id: None,
        host_key: out.host_key,
        stderr: out.stderr,
        exit_code: out.exit_code,
    }
}

pub async fn probe_ssh_os_with<F, Fut>(mut runner: F) -> AppResult<SshOsProbeResult>
where
    F: FnMut(&'static str) -> Fut,
    Fut: Future<Output = AppResult<SshExecOutput>>,
{
    let posix_out = runner(POSIX_OS_PROBE_CMD).await?;
    let authed = (posix_out.host_key.is_some() && posix_out.exit_code == 0 && posix_out.stdout.contains("SSHBAY_OS="))
        || is_ssh_authenticated_output(
            posix_out.exit_code,
            posix_out.host_key.as_deref(),
            &posix_out.stderr,
        );
    if !authed {
        return Ok(unauthenticated_result(posix_out));
    }

    if let Some(mut parsed) = parse_posix_probe(&posix_out) {
        // Consistent Windows identity regardless of default shell (Git Bash / MSYS / Cygwin).
        if parsed.os_family == "windows" && parsed.machine_id.is_none() {
            let win_out = runner(WINDOWS_CMD_PROBE_CMD).await?;
            if win_out.host_key.is_some() && win_out.host_key != posix_out.host_key {
                return Err(AppError::forbidden(
                    "hostTrustRequired",
                    "SSH host key changed between OS probe steps.",
                ));
            }
            let win_authed = win_out.host_key == posix_out.host_key
                && is_ssh_authenticated_output(win_out.exit_code, win_out.host_key.as_deref(), &win_out.stderr);
            if win_authed {
                if let Some(wp) = parse_windows_probe(&win_out, posix_out.host_key.as_deref()) {
                    parsed.machine_id = wp.machine_id.or(parsed.machine_id);
                    parsed.os_version = wp.os_version.or(parsed.os_version);
                    parsed.os_build = wp.os_build.or(parsed.os_build);
                    parsed.arch = wp.arch.or(parsed.arch);
                    parsed.distro_pretty = wp.distro_pretty.or(parsed.distro_pretty);
                }
            }
        }
        return Ok(parsed);
    }

    // Authenticated non-POSIX shell: run bounded Windows cmd.exe identification probe.
    let win_out = runner(WINDOWS_CMD_PROBE_CMD).await?;
    if win_out.host_key.is_some() && win_out.host_key != posix_out.host_key {
        return Err(AppError::forbidden(
            "hostTrustRequired",
            "SSH host key changed between OS probe steps.",
        ));
    }
    let win_authed = win_out.host_key == posix_out.host_key
        && is_ssh_authenticated_output(win_out.exit_code, win_out.host_key.as_deref(), &win_out.stderr);
    if !win_authed {
        return Ok(unauthenticated_result(win_out));
    }
    if let Some(parsed) = parse_windows_probe(&win_out, posix_out.host_key.as_deref()) {
        return Ok(parsed);
    }

    Ok(SshOsProbeResult {
        authenticated: true,
        os_family: "unknown".into(),
        os_distro: None,
        distro_pretty: None,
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
        } else if let Some(v) = t.strip_prefix("SSHBAY_MID=") {
            mid = validate_probe_machine_id(v);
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
    let mut os_build = None;
    let mut os_version = None;
    let mut arch = None;
    let mut machine_id = None;
    let mut saw_expanded_win_arch = false;
    for line in out.stdout.lines() {
        let t = line.trim();
        if let Some(full) = extract_windows_ver_build(t) {
            let parts: Vec<&str> = full.split('.').collect();
            if parts.len() >= 2 {
                os_version = Some(format!("{}.{}", parts[0], parts[1]));
            }
            os_build = Some(full);
        } else if let Some(v) = t.strip_prefix("SSHBAY_WIN_ARCH=") {
            let trimmed = v.trim();
            if !trimmed.is_empty() && !trimmed.contains('%') {
                saw_expanded_win_arch = true;
                arch = normalize_arch(trimmed);
            }
        } else if t.contains("MachineGuid") && t.contains("REG_SZ") {
            if let Some(guid) = t.split_whitespace().last().filter(|s| s.len() >= 8) {
                machine_id = validate_probe_machine_id(guid);
            }
        }
    }
    if !saw_expanded_win_arch {
        return None;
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

    #[tokio::test]
    async fn m2_silent_shell_with_debug_cmd_exe_returns_unknown_not_windows() {
        let mut step = 0usize;
        let res = probe_ssh_os_with(|_| {
            step += 1;
            let cur = step;
            async move {
                let cmd_dbg = if cur == 1 { "sh -c ..." } else { "cmd.exe /d /c ..." };
                Ok(SshExecOutput {
                    stdout: String::new(),
                    stderr: format!("debug1: Authenticated to 10.0.0.5 ([10.0.0.5]:22) using \"publickey\".\ndebug1: Sending command: {cmd_dbg}\n"),
                    exit_code: 127,
                    host_key: Some("SHA256:appliancehk".into()),
                })
            }
        }).await.unwrap();
        assert!(res.authenticated && res.os_family == "unknown" && res.os_distro.is_none() && step == 2);
    }

    #[tokio::test]
    async fn second_probe_auth_failure_and_hostkey_change_fail_closed() {
        let mut step = 0usize;
        let unauth = probe_ssh_os_with(|_| {
            step += 1;
            let cur = step;
            async move {
                if cur == 1 {
                    Ok(SshExecOutput { stdout: String::new(), stderr: "debug1: Authenticated to h ([10.0.0.5]:22) using \"publickey\".\n".into(), exit_code: 1, host_key: Some("SHA256:hk1".into()) })
                } else {
                    Ok(SshExecOutput { stdout: String::new(), stderr: "Permission denied (publickey).".into(), exit_code: 255, host_key: None })
                }
            }
        }).await.unwrap();
        assert!(!unauth.authenticated);

        let mut step2 = 0usize;
        let swapped = probe_ssh_os_with(|_| {
            step2 += 1;
            let cur = step2;
            async move {
                if cur == 1 {
                    Ok(SshExecOutput { stdout: String::new(), stderr: "debug1: Authenticated to h ([10.0.0.5]:22) using \"publickey\".\n".into(), exit_code: 1, host_key: Some("SHA256:hk1".into()) })
                } else {
                    Ok(SshExecOutput { stdout: "Microsoft Windows [Version 10.0.20348.2849]\r\nSSHBAY_WIN_ARCH=AMD64\r\n".into(), stderr: "debug1: Authenticated to h ([10.0.0.5]:22) using \"publickey\".\n".into(), exit_code: 0, host_key: Some("SHA256:hk2".into()) })
                }
            }
        }).await;
        assert!(swapped.is_err());
    }

    #[tokio::test]
    async fn mingw_windows_shell_fetches_machine_guid_and_rejects_spoofed_mid() {
        let mut step = 0usize;
        let win = probe_ssh_os_with(|_| {
            step += 1;
            let cur = step;
            async move {
                if cur == 1 {
                    Ok(SshExecOutput { stdout: "SSHBAY_OS=MINGW64_NT-10.0-20348\nSSHBAY_ARCH=x86_64\n".into(), stderr: "debug1: Authenticated to w ([10.0.0.8]:22) using \"publickey\".\n".into(), exit_code: 0, host_key: Some("SHA256:winmingw".into()) })
                } else {
                    Ok(SshExecOutput { stdout: "Microsoft Windows [Version 10.0.20348.2849]\r\n    MachineGuid    REG_SZ    11112222-3333-4444-5555-666677778888\r\nSSHBAY_WIN_ARCH=AMD64\r\n".into(), stderr: "debug1: Authenticated to w ([10.0.0.8]:22) using \"publickey\".\n".into(), exit_code: 0, host_key: Some("SHA256:winmingw".into()) })
                }
            }
        }).await.unwrap();
        assert_eq!(win.os_family, "windows");
        assert_eq!(win.machine_id.as_deref(), Some("11112222-3333-4444-5555-666677778888"));

        let spoofed = parse_posix_probe(&SshExecOutput {
            stdout: "SSHBAY_OS=Linux\nSSHBAY_ARCH=x86_64\nSSHBAY_MID=non-linux:spoof\n".into(),
            stderr: String::new(), exit_code: 0, host_key: Some("SHA256:lin".into()),
        }).unwrap();
        assert!(spoofed.machine_id.is_none());

        assert!(parse_windows_probe(&SshExecOutput {
            stdout: "Welcome to Windows-like banner\r\nSSHBAY_WIN_ARCH=%PROCESSOR_ARCHITECTURE%\r\n".into(),
            stderr: String::new(), exit_code: 0, host_key: Some("SHA256:banner".into()),
        }, None).is_none());

        assert!(!POSIX_OS_PROBE_CMD.contains(['>', '<', '|', '&']));
        assert!(PROBE_MAX_BYTES >= 64 * 1024 && WINDOWS_CMD_PROBE_CMD.contains("/reg:64") && !WINDOWS_CMD_PROBE_CMD.contains("2>nul"));
    }
}
