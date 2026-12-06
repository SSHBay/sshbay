//! Bounded `ssh -G` verification for ADR-009 managed OpenSSH config integration (`WP-B9`).

use crate::acl::write_atomic_preserving_parent_acl;
use crate::error::{AppError, AppResult};
use crate::ssh_config_export::default_user_ssh_dir;
use crate::ssh_config_export_parse::{rewrite_sshbay_include_for_verify, ExportedHostSpec};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SSH_G_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SSH_G_BYTES: u64 = 256 * 1024;

pub fn verify_effective_with_ssh_g(config_path: &Path, specs: &[ExportedHostSpec]) -> AppResult<()> {
    let ssh_exe = crate::ssh_win32_verify::ssh_executable()?;
    let ssh_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let ssh_dir_canon = fs::canonicalize(ssh_dir).ok();
    let default_canon = default_user_ssh_dir().ok().and_then(|d| fs::canonicalize(d).ok());
    let temp_verify = if ssh_dir_canon.is_some() && ssh_dir_canon == default_canon {
        None
    } else {
        let cfg_text = fs::read_to_string(config_path).unwrap_or_default();
        let abs_drop_in = ssh_dir
            .join("config.d")
            .join("sshbay.conf")
            .to_string_lossy()
            .replace('\\', "/");
        let rewritten = rewrite_sshbay_include_for_verify(&cfg_text, &abs_drop_in);
        let tmp = ssh_dir.join(format!(".sshbay-verify-{}.tmp", uuid::Uuid::new_v4().simple()));
        write_atomic_preserving_parent_acl(&tmp, rewritten.as_bytes())?;
        Some(tmp)
    };
    let effective_cfg = temp_verify.as_deref().unwrap_or(config_path);
    let res = verify_effective_with_ssh_g_inner(&ssh_exe, effective_cfg, specs);
    if let Some(tmp) = temp_verify {
        let _ = fs::remove_file(tmp);
    }
    res
}

fn verify_effective_with_ssh_g_inner(
    ssh_exe: &Path,
    config_path: &Path,
    specs: &[ExportedHostSpec],
) -> AppResult<()> {
    if specs.is_empty() {
        run_bounded_ssh_g(ssh_exe, config_path, "sshbay-syntax-probe")?;
        return Ok(());
    }
    for spec in specs {
        let text = run_bounded_ssh_g(ssh_exe, config_path, &spec.alias)?;
        verify_spec_output(&text, spec)?;
    }
    Ok(())
}

fn run_bounded_ssh_g(ssh_exe: &Path, config_path: &Path, target: &str) -> AppResult<String> {
    let mut cmd = Command::new(ssh_exe);
    cmd.arg("-G")
        .arg("-F")
        .arg(config_path)
        .arg("--")
        .arg(target)
        .env("SSH_ASKPASS_REQUIRE", "never")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().map_err(|e| {
        AppError::internal(format!("Failed to validate OpenSSH config with ssh -G: {e}"))
    })?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = stdout_pipe {
            let _ = p.take(MAX_SSH_G_BYTES).read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = stderr_pipe {
            let _ = p.take(MAX_SSH_G_BYTES).read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= SSH_G_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(AppError::internal(format!(
                        "OpenSSH validation (ssh -G) timed out for '{target}' and changes were rolled back."
                    )));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(AppError::internal(format!("Failed waiting for ssh -G: {e}")));
            }
        }
    };
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    if !status.success() {
        let msg = String::from_utf8_lossy(&stderr);
        return Err(AppError::internal(format!(
            "OpenSSH validation (ssh -G) failed for '{target}' and changes were rolled back: {}",
            msg.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

fn verify_spec_output(text: &str, spec: &ExportedHostSpec) -> AppResult<()> {
    let mut got_host = None;
    let mut got_user = None;
    let mut got_port = None;
    let mut got_identities_only = None;
    let mut got_proxy_jump = None;
    let mut got_identity_files: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("hostname ") {
            got_host = Some(v.trim());
        } else if let Some(v) = line.strip_prefix("user ") {
            got_user = Some(v.trim());
        } else if let Some(v) = line.strip_prefix("port ") {
            got_port = Some(v.trim());
        } else if let Some(v) = line.strip_prefix("identitiesonly ") {
            got_identities_only = Some(v.trim());
        } else if let Some(v) = line.strip_prefix("proxyjump ") {
            got_proxy_jump = Some(v.trim());
        } else if let Some(v) = line.strip_prefix("identityfile ") {
            got_identity_files.push(v.trim().replace('\\', "/").to_ascii_lowercase());
        }
    }
    let port_str = spec.port.to_string();
    let basic_ok = got_host.is_some_and(|h| h.eq_ignore_ascii_case(&spec.host_name))
        && got_user == Some(spec.user.as_str())
        && got_port == Some(port_str.as_str());
    let id_ok = match spec.identity_file.as_deref() {
        None => true,
        Some(expected) => {
            let norm = expected.replace('\\', "/").to_ascii_lowercase();
            let suffix = norm.strip_prefix("~/").unwrap_or(&norm);
            got_identities_only.is_some_and(|v| v.eq_ignore_ascii_case("yes"))
                && got_identity_files.iter().any(|f| f == &norm || f.ends_with(suffix))
        }
    };
    let jump_ok = match spec.proxy_jump.as_deref() {
        None => true,
        Some(expected) => got_proxy_jump.is_some_and(|j| j.eq_ignore_ascii_case(expected)),
    };
    if !basic_ok || !id_ok || !jump_ok {
        return Err(AppError::conflict(
            "sshConfigValidationFailed",
            format!(
                "Effective OpenSSH config (ssh -G) for '{}' did not match expected target; changes were rolled back.",
                spec.alias
            ),
        ));
    }
    Ok(())
}
