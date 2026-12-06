//! Shared types, streaming SSH spawner, and hex-dump formatter for SSHBay Commander.

use crate::collector_scripts::wrap_python_timeout;
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{resolve_binding, ssh_executable, PinnedKnownHostsLease, SshAliasBinding, REQUIRED_OPTIONS};
use crate::storage::VerifiedTarget;
use serde::{Deserialize, Serialize};
use std::path::{Component, PathBuf};
use std::process::Stdio;
use tokio::process::{Child, Command};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalRootInfo {
    pub label: String,
    pub path: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommanderEntry {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode_octal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub modified_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalDirListing {
    pub path: String,
    pub parent: Option<String>,
    pub roots: Vec<LocalRootInfo>,
    pub truncated: bool,
    pub entries: Vec<CommanderEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommanderFilePreview {
    pub path: String,
    pub size: u64,
    pub truncated: bool,
    pub binary: bool,
    pub content: String,
    pub hex_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommanderFileStat {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub mode: String,
    pub mode_octal: Option<String>,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub modified_at: Option<String>,
    pub symlink_target: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferInfo {
    pub transfer_id: String,
    pub server_id: String,
    pub direction: String,
    pub source_path: String,
    pub dest_path: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_used: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eta_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_completed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlinks_skipped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_skipped: Option<u64>,
    #[serde(default)]
    pub resumable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

impl TransferInfo {
    pub fn new_queued(
        transfer_id: String,
        server_id: &str,
        direction: &str,
        source_path: String,
        dest_path: String,
        total_bytes: u64,
        protocol_used: &str,
    ) -> Self {
        Self {
            transfer_id,
            server_id: server_id.into(),
            direction: direction.into(),
            source_path,
            dest_path,
            bytes_transferred: 0,
            total_bytes,
            status: "queued".into(),
            sha256: None,
            error: None,
            error_code: None,
            protocol_used: Some(protocol_used.into()),
            speed_bytes_per_sec: None,
            eta_seconds: None,
            files_completed: Some(0),
            files_total: Some(1),
            symlinks_skipped: None,
            files_skipped: None,
            resumable: false,
            partial_path: None,
            started_at: None,
            finished_at: None,
        }
    }
}

pub fn format_hex_dump(bytes: &[u8]) -> String {
    let mut out = String::new();
    let cap = bytes.len().min(16 * 1024);
    for (row, chunk) in bytes[..cap].chunks(16).enumerate() {
        let offset = row * 16;
        out.push_str(&format!("{offset:08x}  "));
        for i in 0..16 {
            if i == 8 {
                out.push(' ');
            }
            if let Some(b) = chunk.get(i) {
                out.push_str(&format!("{b:02x} "));
            } else {
                out.push_str("   ");
            }
        }
        out.push_str(" |");
        for b in chunk {
            let ch = if (0x20..=0x7e).contains(b) { *b as char } else { '.' };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    if bytes.len() > cap {
        out.push_str(&format!("... (hex view capped at {cap} bytes)\n"));
    }
    out
}

pub const REMOTE_UPLOAD_PY: &str = r#"import hashlib, json, os, secrets, signal, sys
signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
hdr_raw = sys.stdin.buffer.readline()
if not hdr_raw:
    print(json.dumps({'ok': False, 'code': 'invalidStream', 'message': 'Missing upload header.'}))
    sys.exit(0)
hdr = json.loads(hdr_raw.decode('utf-8'))
dest_dir = hdr['destDir']
name = hdr['name']
expected = int(hdr['size'])
overwrite = bool(hdr.get('overwrite', False))
if not dest_dir.startswith('/') or '..' in dest_dir.split('/') or '/' in name or name in ('', '.', '..'):
    print(json.dumps({'ok': False, 'code': 'invalidPath', 'message': 'Invalid destination path.'}))
    sys.exit(0)
real_dir = os.path.realpath(dest_dir)
if not os.path.isdir(real_dir):
    print(json.dumps({'ok': False, 'code': 'notADirectory', 'message': 'Destination directory does not exist.'}))
    sys.exit(0)
PROTECTED_ROOTS = {'/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib64', '/opt', '/proc', '/root', '/run', '/sbin', '/srv', '/sys', '/tmp', '/usr', '/var'}
final_path = os.path.join(real_dir, name)
norm_final = os.path.normpath(final_path)
if norm_final in PROTECTED_ROOTS or (os.path.lexists(final_path) and os.path.realpath(final_path) in PROTECTED_ROOTS):
    print(json.dumps({'ok': False, 'code': 'protectedPath', 'message': 'Refusing to overwrite a protected root or system path.'}))
    sys.exit(0)
if os.path.lexists(final_path):
    if not overwrite:
        print(json.dumps({'ok': False, 'code': 'fileExists', 'message': 'Destination file already exists.'}))
        sys.exit(0)
    if os.path.isdir(final_path) and not os.path.islink(final_path):
        print(json.dumps({'ok': False, 'code': 'fileExists', 'message': 'Cannot overwrite an existing directory.'}))
        sys.exit(0)
tmp_path = os.path.join(real_dir, f'.sshbay-up-{os.getpid()}-{secrets.token_hex(6)}.tmp')
h = hashlib.sha256()
written = 0
moved = False
try:
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        while written < expected:
            chunk = sys.stdin.buffer.read(min(65536, expected - written))
            if not chunk:
                break
            f.write(chunk)
            h.update(chunk)
            written += len(chunk)
    if written != expected:
        raise IOError(f'Incomplete upload: {written}/{expected} bytes.')
    if os.path.lexists(final_path) and not overwrite:
        raise FileExistsError('Destination file already exists.')
    if os.path.lexists(final_path) and os.path.isdir(final_path) and not os.path.islink(final_path):
        raise FileExistsError('Cannot overwrite an existing directory.')
    os.replace(tmp_path, final_path)
    moved = True
    print(json.dumps({'ok': True, 'path': final_path, 'size': written, 'sha256': h.hexdigest()}, separators=(',', ':')))
except Exception as e:
    code = 'fileExists' if isinstance(e, FileExistsError) else 'uploadFailed'
    print(json.dumps({'ok': False, 'code': code, 'message': str(e)}, separators=(',', ':')))
finally:
    if not moved:
        try:
            if os.path.exists(tmp_path): os.unlink(tmp_path)
        except OSError:
            pass
"#;

pub const REMOTE_DOWNLOAD_PY: &str = r#"import hashlib, json, os, stat, sys
hdr_raw = sys.stdin.buffer.readline()
hdr = json.loads(hdr_raw.decode('utf-8'))
p = hdr['path']
if not isinstance(p, str) or not p.startswith('/') or '..' in p.split('/'):
    sys.stdout.buffer.write((json.dumps({'ok': False, 'code': 'invalidPath', 'message': 'Invalid remote path.'}) + '\n').encode())
    sys.stdout.buffer.flush()
    sys.exit(0)
try:
    target = os.path.realpath(p)
    st = os.stat(target)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError('Not a regular file.')
    size = int(st.st_size)
    if size > 536870912:
        raise ValueError('File exceeds 512 MiB streaming cap.')
    sys.stdout.buffer.write((json.dumps({'ok': True, 'path': target, 'size': size}, separators=(',', ':')) + '\n').encode())
    sys.stdout.buffer.flush()
    h = hashlib.sha256()
    rem = size
    with open(target, 'rb') as f:
        while rem > 0:
            chunk = f.read(min(65536, rem))
            if not chunk:
                break
            h.update(chunk)
            sys.stdout.buffer.write(chunk)
            rem -= len(chunk)
    sys.stdout.buffer.write(('\n' + json.dumps({'sha256': h.hexdigest()}, separators=(',', ':')) + '\n').encode())
    sys.stdout.buffer.flush()
except Exception as e:
    sys.stdout.buffer.write((json.dumps({'ok': False, 'code': 'downloadFailed', 'message': str(e)}) + '\n').encode())
    sys.stdout.buffer.flush()
"#;

pub fn spawn_streaming_ssh(binding: &SshAliasBinding, lease: &PinnedKnownHostsLease, py_script: &str) -> AppResult<Child> {
    let ssh = ssh_executable()?;
    let mut args = Vec::new();
    for opt in REQUIRED_OPTIONS {
        let effective = if *opt == "StdinNull=yes" { "StdinNull=no" } else { *opt };
        args.push("-o".into());
        args.push(effective.into());
    }
    let kh = lease.path.to_string_lossy().replace('\\', "/");
    args.extend([
        "-o".into(), "GlobalKnownHostsFile=none".into(),
        "-o".into(), format!("UserKnownHostsFile=\"{kh}\""),
        "-o".into(), "ServerAliveInterval=15".into(),
        "-o".into(), "ServerAliveCountMax=2".into(),
        "-v".into(), "-o".into(), "LogLevel=DEBUG1".into(),
    ]);
    binding.push_target_args_with_lease(&mut args, Some(&lease.path))?;
    args.push(wrap_python_timeout(py_script, 3600));

    let mut cmd = Command::new(ssh);
    cmd.args(&args)
        .stdin(Stdio::piped())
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
    let child = cmd
        .spawn()
        .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not start native OpenSSH streaming process."))?;
    crate::job_object::assign_child_to_job(child.id());
    Ok(child)
}

pub fn validate_local_disk_path(raw: &str) -> AppResult<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(|c| c.is_control() || c == '\0') {
        return Err(AppError::bad_request("invalidPath", "Enter a valid local path."));
    }
    let p = PathBuf::from(trimmed);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AppError::bad_request("invalidPath", "Local path must be absolute and without '..'."));
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        match p.components().next() {
            Some(Component::Prefix(pref)) if matches!(pref.kind(), Prefix::Disk(_)) => {}
            Some(Component::Prefix(pref)) => match pref.kind() {
                Prefix::UNC(server, share)
                    if server.to_string_lossy().eq_ignore_ascii_case("wsl.localhost")
                        && is_valid_wsl_distro(&share.to_string_lossy()) => {}
                _ => {
                    return Err(AppError::bad_request(
                        "invalidPath",
                        "Only local drive paths and \\\\wsl.localhost\\<distro> paths are allowed (SMB/UNC, verbatim, and device paths are blocked).",
                    ));
                }
            },
            _ => {
                return Err(AppError::bad_request(
                    "invalidPath",
                    "Only local drive paths and \\\\wsl.localhost\\<distro> paths are allowed (SMB/UNC, verbatim, and device paths are blocked).",
                ));
            }
        }
        for comp in p.components() {
            if let Component::Normal(seg) = comp {
                let s = seg.to_string_lossy();
                if s.is_empty()
                    || s == "."
                    || s == ".."
                    || s.ends_with('.')
                    || s.ends_with(' ')
                    || s.chars().any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
                {
                    return Err(AppError::bad_request("invalidPath", "Local path contains an unsafe Windows segment."));
                }
                let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
                if matches!(
                    stem.as_str(),
                    "CON" | "PRN" | "AUX" | "NUL"
                        | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
                        | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
                ) {
                    return Err(AppError::bad_request("invalidPath", "Reserved Windows device names are not allowed."));
                }
            }
        }
    }
    Ok(p)
}

#[cfg(windows)]
pub fn is_valid_wsl_distro(distro: &str) -> bool {
    !distro.is_empty()
        && distro.len() <= 64
        && distro != "."
        && distro != ".."
        && distro
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn validate_local_transfer_path(raw: &str) -> AppResult<PathBuf> {
    validate_local_disk_path(raw)
}

/// Re-resolves a live session's binding for a platform-agnostic SSH transfer call (SFTP/SCP).
pub async fn verified_fresh_transfer_binding(
    observations: &ObservationManager,
    server_id: &str,
) -> AppResult<(SshAliasBinding, VerifiedTarget)> {
    let (binding, target, _) = observations.verified_binding(server_id)?;
    let fresh = resolve_binding(&binding).await?;
    if fresh.account != target.account || fresh.endpoint() != target.endpoint {
        return Err(AppError::conflict(
            "configurationDrift",
            "OpenSSH alias configuration changed.",
        ));
    }
    crate::asset_query::require_ssh_transfer_server(observations.store.db_path(), server_id, "SSH file transfer")?;
    Ok((fresh, target))
}

/// Re-resolves a live session's binding for a Linux-only remote call. The platform is checked
/// again once the binding has resolved, right before the caller dispatches, so an asset
/// relabelled while OpenSSH resolved the alias never receives a Linux command.
pub async fn verified_fresh_binding(
    observations: &ObservationManager,
    server_id: &str,
) -> AppResult<(SshAliasBinding, VerifiedTarget)> {
    let (binding, target, _) = observations.verified_binding(server_id)?;
    let fresh = resolve_binding(&binding).await?;
    if fresh.account != target.account || fresh.endpoint() != target.endpoint {
        return Err(AppError::conflict(
            "configurationDrift",
            "OpenSSH alias configuration changed.",
        ));
    }
    crate::asset_query::require_linux_server(observations.store.db_path(), server_id, "This remote operation")?;
    Ok((fresh, target))
}

pub fn verify_sha256_match(remote_sha: &str, local_sha: &str, context: &str) -> AppResult<()> {
    use subtle::ConstantTimeEq;
    if remote_sha.len() != local_sha.len()
        || !bool::from(remote_sha.to_ascii_lowercase().as_bytes().ct_eq(local_sha.as_bytes()))
    {
        return Err(AppError::conflict("checksumMismatch", format!("{context} SHA-256 verification failed.")));
    }
    Ok(())
}

pub fn enumerate_local_roots() -> Vec<LocalRootInfo> {
    let mut roots = Vec::new();
    if let Some(home) = dirs::home_dir() {
        roots.push(LocalRootInfo {
            label: "Home".into(),
            path: home.to_string_lossy().into_owned(),
            kind: "home".into(),
        });
    }
    if let Some(dl) = dirs::download_dir() {
        roots.push(LocalRootInfo {
            label: "Downloads".into(),
            path: dl.to_string_lossy().into_owned(),
            kind: "downloads".into(),
        });
    }
    #[cfg(windows)]
    {
        // Use GetLogicalDrives bitmask so disconnected mapped network drives never block on Path::exists().
        let mask = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
        for idx in 0..26u32 {
            if (mask & (1u32 << idx)) != 0 {
                let letter = (b'A' + idx as u8) as char;
                roots.push(LocalRootInfo {
                    label: format!("{letter}:"),
                    path: format!("{letter}:\\"),
                    kind: "drive".into(),
                });
            }
        }
    }
    #[cfg(not(windows))]
    {
        roots.push(LocalRootInfo { label: "/".into(), path: "/".into(), kind: "drive".into() });
    }
    roots
}
