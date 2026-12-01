//! Read-only ~/.ssh key discovery (filenames & public-key SHA-256 fingerprints only),
//! native Windows file browse dialog, and 1-click OS-native `ssh-add` delegation.

use crate::error::{AppError, AppResult};
use crate::ssh_discovery::expand_ssh_path;
use crate::ssh_discovery_include::is_safe_local_ssh_path;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredLocalSshKey {
    pub file_name: String,
    pub path: String,
    pub key_type: Option<String>,
    pub fingerprint: Option<String>,
    pub loaded_in_agent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAddKeyResult {
    pub status: String,
    pub detail: String,
}

fn ssh_keygen_executable() -> AppResult<PathBuf> {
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

fn is_non_key_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("config")
        || lower.starts_with("known_hosts")
        || lower.starts_with("authorized_keys")
        || lower == "environment"
        || lower == "rc"
        || lower.ends_with(".pub")
        || lower.ends_with(".old")
        || lower.ends_with(".bak")
        || lower.ends_with(".txt")
        || lower.ends_with(".log")
        || lower.ends_with(".ppk")
        || lower.ends_with("-cert.pub")
}

pub fn parse_ssh_keygen_fingerprint_line(line: &str) -> (Option<String>, Option<String>) {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return (None, None);
    }
    let fp = parts
        .iter()
        .find(|p| p.starts_with("SHA256:"))
        .map(|s| (*s).to_string());
    let key_type = parts.last().and_then(|tok| {
        tok.strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .filter(|s| !s.is_empty())
            .map(String::from)
    });
    (key_type, fp)
}

async fn read_public_fingerprint(keygen: &Path, path: &Path) -> (Option<String>, Option<String>) {
    let mut cmd = Command::new(keygen);
    cmd.args(["-l", "-E", "sha256", "-f"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_remove("SSH_ASKPASS")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let Ok(child) = cmd.spawn() else { return (None, None) };
    crate::job_object::assign_child_to_job(child.id());
    let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(3), child.wait_with_output()).await else {
        return (None, None);
    };
    if !out.status.success() {
        return (None, None);
    }
    let line = String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or("").to_string();
    parse_ssh_keygen_fingerprint_line(&line)
}

pub async fn scan_local_ssh_keys() -> AppResult<Vec<DiscoveredLocalSshKey>> {
    let Some(home) = dirs::home_dir() else { return Ok(Vec::new()) };
    let ssh_dir = home.join(".ssh");
    if !ssh_dir.is_dir() {
        return Ok(Vec::new());
    }
    let agent_fps: HashSet<String> = crate::system_inspect::inspect_local_ssh_agent()
        .await
        .map(|r| r.keys.into_iter().map(|k| k.fingerprint).collect())
        .unwrap_or_default();
    let keygen = ssh_keygen_executable().ok();

    let mut candidates: Vec<(String, PathBuf, Option<PathBuf>)> = Vec::new();
    let Ok(entries) = std::fs::read_dir(&ssh_dir) else { return Ok(Vec::new()) };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > 65_536 {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else { continue };
        if is_non_key_filename(name) || name.starts_with('.') {
            continue;
        }
        let pub_path = ssh_dir.join(format!("{name}.pub"));
        let has_pub = std::fs::symlink_metadata(&pub_path)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false);
        let looks_like_key = has_pub
            || name.starts_with("id_")
            || name.ends_with(".pem")
            || name.ends_with(".key");
        if looks_like_key {
            candidates.push((name.to_string(), path, has_pub.then_some(pub_path)));
        }
    }
    candidates.sort_by_key(|a| a.0.to_ascii_lowercase());
    candidates.truncate(32);

    let mut result = Vec::with_capacity(candidates.len());
    for (file_name, key_path, pub_path) in candidates {
        let probe_target = pub_path.as_deref().unwrap_or(key_path.as_path());
        let (key_type, fingerprint) = match keygen.as_deref() {
            Some(kg) => read_public_fingerprint(kg, probe_target).await,
            None => (None, None),
        };
        let loaded_in_agent = fingerprint
            .as_deref()
            .is_some_and(|fp| agent_fps.contains(fp));
        result.push(DiscoveredLocalSshKey {
            path: format!("~/.ssh/{file_name}"),
            file_name,
            key_type,
            fingerprint,
            loaded_in_agent,
        });
    }
    Ok(result)
}

pub async fn ssh_agent_add_key(key_path: &str) -> AppResult<SshAddKeyResult> {
    let trimmed = key_path.trim();
    if trimmed.is_empty() || !is_safe_local_ssh_path(trimmed) {
        return Err(AppError::bad_request(
            "invalidIdentityFile",
            "Select a safe local SSH private key file path first.",
        ));
    }
    let expanded = expand_ssh_path(trimmed);
    crate::acl::check_regular_file(&expanded)?;
    if !expanded.is_file() {
        return Err(AppError::not_found("keyNotFound", "SSH key file was not found."));
    }
    let ssh_add = ssh_add_executable()?;

    let mut cmd = Command::new(&ssh_add);
    cmd.arg(&expanded)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("SSH_ASKPASS")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let child = cmd
        .spawn()
        .map_err(|e| AppError::unavailable("nativeClientUnavailable", format!("Could not run ssh-add: {e}")))?;
    crate::job_object::assign_child_to_job(child.id());
    let out = tokio::time::timeout(Duration::from_secs(4), child.wait_with_output())
        .await
        .map_err(|_| AppError::unavailable("timeout", "ssh-add timed out."))?
        .map_err(|e| AppError::unavailable("nativeClientUnavailable", format!("ssh-add failed: {e}")))?;
    if out.status.success() {
        return Ok(SshAddKeyResult {
            status: "loaded".into(),
            detail: format!("Loaded {} into Windows ssh-agent.", trimmed),
        });
    }
    let err_txt = String::from_utf8_lossy(&out.stderr);
    if err_txt.to_ascii_lowercase().contains("unable to connect")
        || err_txt.to_ascii_lowercase().contains("cannot find the file")
    {
        return Err(AppError::unavailable(
            "sshAgentUnavailable",
            "Windows OpenSSH Authentication Agent service is not running. Start the 'ssh-agent' service first.",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        let mut interactive = std::process::Command::new(&ssh_add);
        interactive
            .arg(&expanded)
            .creation_flags(CREATE_NEW_CONSOLE);
        interactive.spawn().map_err(|e| {
            AppError::unavailable("nativeClientUnavailable", format!("Could not open native ssh-add console: {e}"))
        })?;
        Ok(SshAddKeyResult {
            status: "promptOpened".into(),
            detail: "Opened native Windows ssh-add console to unlock your passphrase directly with OpenSSH.".into(),
        })
    }
    #[cfg(not(windows))]
    {
        Err(AppError::unavailable(
            "passphraseRequired",
            "Key requires a passphrase; run ssh-add in your terminal to unlock it directly.",
        ))
    }
}

pub async fn browse_ssh_key_file() -> AppResult<Option<String>> {
    tokio::task::spawn_blocking(browse_ssh_key_file_blocking)
        .await
        .map_err(|e| AppError::internal(format!("File dialog task failed: {e}")))?
}

#[cfg(windows)]
fn browse_ssh_key_file_blocking() -> AppResult<Option<String>> {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    #[repr(C)]
    #[allow(non_snake_case)]
    struct OpenFileNameW {
        lStructSize: u32,
        hwndOwner: isize,
        hInstance: isize,
        lpstrFilter: *const u16,
        lpstrCustomFilter: *mut u16,
        nMaxCustFilter: u32,
        nFilterIndex: u32,
        lpstrFile: *mut u16,
        nMaxFile: u32,
        lpstrFileTitle: *mut u16,
        nMaxFileTitle: u32,
        lpstrInitialDir: *const u16,
        lpstrTitle: *const u16,
        Flags: u32,
        nFileOffset: u16,
        nFileExtension: u16,
        lpstrDefExt: *const u16,
        lCustData: isize,
        lpfnHook: isize,
        lpTemplateName: *const u16,
        pvReserved: *mut core::ffi::c_void,
        dwReserved: u32,
        FlagsEx: u32,
    }

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
    }

    let filter: Vec<u16> = "All files (*.*)\0*.*\0SSH keys (*.pem;*.key)\0*.pem;*.key\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Select SSH private key file (path only, never copied)\0"
        .encode_utf16()
        .collect();
    let initial_dir: Vec<u16> = dirs::home_dir()
        .map(|h| h.join(".ssh"))
        .filter(|p| p.is_dir())
        .map(|p| p.as_os_str().encode_wide().chain(std::iter::once(0)).collect())
        .unwrap_or_default();
    let mut file_buf = vec![0u16; 1024];

    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_EXPLORER: u32 = 0x0008_0000;
    const OFN_DONTADDTORECENT: u32 = 0x0200_0000;

    let mut ofn = OpenFileNameW {
        lStructSize: std::mem::size_of::<OpenFileNameW>() as u32,
        hwndOwner: 0,
        hInstance: 0,
        lpstrFilter: filter.as_ptr(),
        lpstrCustomFilter: std::ptr::null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file_buf.as_mut_ptr(),
        nMaxFile: file_buf.len() as u32,
        lpstrFileTitle: std::ptr::null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: if initial_dir.is_empty() { std::ptr::null() } else { initial_dir.as_ptr() },
        lpstrTitle: title.as_ptr(),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_DONTADDTORECENT,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: std::ptr::null(),
        lCustData: 0,
        lpfnHook: 0,
        lpTemplateName: std::ptr::null(),
        pvReserved: std::ptr::null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    };

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return Ok(None);
    }
    let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    let selected = OsString::from_wide(&file_buf[..end]).to_string_lossy().into_owned();
    let normalized = normalize_home_prefix(&selected);
    if !is_safe_local_ssh_path(&normalized) {
        return Err(AppError::bad_request(
            "invalidIdentityFile",
            "Selected path is not a safe local key file path.",
        ));
    }
    Ok(Some(normalized))
}

#[cfg(not(windows))]
fn browse_ssh_key_file_blocking() -> AppResult<Option<String>> {
    Ok(None)
}

fn normalize_home_prefix(raw: &str) -> String {
    if let Some(home) = dirs::home_dir() {
        let p = Path::new(raw);
        if let Ok(rel) = p.strip_prefix(&home) {
            return format!("~/{}", rel.to_string_lossy().replace('\\', "/"));
        }
    }
    raw.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_keygen_sha256_output_and_skips_non_key_files() {
        let (kt, fp) = parse_ssh_keygen_fingerprint_line(
            "256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ops@workstation (ED25519)",
        );
        assert_eq!(kt.as_deref(), Some("ED25519"));
        assert_eq!(fp.as_deref(), Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        assert!(is_non_key_filename("known_hosts"));
        assert!(is_non_key_filename("config"));
        assert!(is_non_key_filename("id_ed25519.pub"));
        assert!(is_non_key_filename("legacy.ppk"));
        assert!(!is_non_key_filename("id_ed25519"));
    }
}
