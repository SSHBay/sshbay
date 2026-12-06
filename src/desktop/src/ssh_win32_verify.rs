//! Hardened OpenSSH client binary resolution and Windows Authenticode / ACL verification (`ADR-006`, `ADR-010`).
//! Allows ONLY two root-protected directories on Windows:
//! - Default / fallback: `%SystemRoot%\System32\OpenSSH\`
//! - Opt-in (when verified): `%ProgramFiles%\OpenSSH\` (official Microsoft Win32-OpenSSH MSI)
//!
//! Never searches arbitrary `PATH` and never accepts user-supplied custom binary paths.

use crate::error::{AppError, AppResult};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

static PREFER_PROGRAM_FILES_OPENSSH: AtomicBool = AtomicBool::new(false);

pub const REQUIRED_OPENSSH_BINARIES: &[&str] = &[
    "ssh.exe",
    "scp.exe",
    "sftp.exe",
    "ssh-keygen.exe",
    "ssh-add.exe",
];

pub fn set_prefer_program_files_openssh(enabled: bool) {
    PREFER_PROGRAM_FILES_OPENSSH.store(enabled, Ordering::SeqCst);
}

pub fn prefer_program_files_openssh() -> bool {
    PREFER_PROGRAM_FILES_OPENSSH.load(Ordering::SeqCst)
}

#[derive(Debug, Clone)]
pub struct OpenSshSourceStatus {
    pub active_source: String,
    pub active_ssh_path: String,
    pub prefer_program_files: bool,
    pub program_files_verified: bool,
    pub verification_detail: String,
}

pub fn open_ssh_source_status() -> OpenSshSourceStatus {
    let prefer = prefer_program_files_openssh();
    #[cfg(windows)]
    {
        match verify_program_files_openssh_dir() {
            Ok((dir, signer)) => {
                let active_source = if prefer { "programFiles" } else { "system32" };
                let active_ssh_path = ssh_executable()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                OpenSshSourceStatus {
                    active_source: active_source.into(),
                    active_ssh_path,
                    prefer_program_files: prefer,
                    program_files_verified: true,
                    verification_detail: format!(
                        "Verified Microsoft-signed Win32-OpenSSH in {} ({signer}).",
                        dir.display()
                    ),
                }
            }
            Err(reason) => {
                let active_ssh_path = ssh_executable()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                OpenSshSourceStatus {
                    active_source: "system32".into(),
                    active_ssh_path,
                    prefer_program_files: prefer,
                    program_files_verified: false,
                    verification_detail: reason,
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let active_ssh_path = ssh_executable()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        OpenSshSourceStatus {
            active_source: "system".into(),
            active_ssh_path,
            prefer_program_files: prefer,
            program_files_verified: false,
            verification_detail: "Using system OpenSSH client (/usr/bin).".into(),
        }
    }
}

pub fn ssh_executable() -> AppResult<PathBuf> {
    resolve_openssh_tool("ssh")
}

pub fn scp_executable() -> AppResult<PathBuf> {
    resolve_openssh_tool("scp")
}

pub fn sftp_executable() -> AppResult<PathBuf> {
    resolve_openssh_tool("sftp")
}

pub fn ssh_keygen_executable() -> AppResult<PathBuf> {
    resolve_openssh_tool("ssh-keygen")
}

pub fn ssh_add_executable() -> AppResult<PathBuf> {
    resolve_openssh_tool("ssh-add")
}

fn resolve_openssh_tool(tool: &str) -> AppResult<PathBuf> {
    #[cfg(windows)]
    {
        let exe_name = format!("{tool}.exe");
        if prefer_program_files_openssh() {
            if let Ok((dir, _)) = verify_program_files_openssh_dir() {
                let candidate = dir.join(&exe_name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let path = PathBuf::from(root)
            .join("System32")
            .join("OpenSSH")
            .join(&exe_name);
        if path.is_file() {
            return Ok(path);
        }
        Err(AppError::unavailable(
            "nativeClientUnavailable",
            format!("Windows native OpenSSH tool (System32\\OpenSSH\\{exe_name}) was not found."),
        ))
    }
    #[cfg(not(windows))]
    {
        let path = PathBuf::from("/usr/bin").join(tool);
        if path.is_file() {
            return Ok(path);
        }
        Err(AppError::unavailable(
            "nativeClientUnavailable",
            format!("OpenSSH tool (/usr/bin/{tool}) was not found."),
        ))
    }
}

#[cfg(windows)]
mod win_verify {
    use super::REQUIRED_OPENSSH_BINARIES;
    use crate::acl::check_regular_file;
    use crate::ssh_wintrust::{
        verify_admin_owned, verify_microsoft_authenticode, verify_non_reparse_dir,
    };
    use std::fs;
    use std::os::windows::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};
    use std::time::SystemTime;

    type FileStamp = Option<(SystemTime, u64, u32)>;
    type CacheSlot = Option<(PathBuf, Vec<FileStamp>, Result<(PathBuf, String), String>)>;
    static PF_VERIFY_CACHE: OnceLock<Mutex<CacheSlot>> = OnceLock::new();

    fn stamp_path(path: &Path) -> FileStamp {
        fs::symlink_metadata(path)
            .ok()
            .map(|m| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len(), m.file_attributes()))
    }

    pub fn verify_program_files_openssh_dir() -> Result<(PathBuf, String), String> {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        let bytes = pf.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || (bytes[2] != b'\\' && bytes[2] != b'/')
        {
            return Err("ProgramFiles environment path is invalid or non-local.".into());
        }
        let pf_root = PathBuf::from(&pf);
        let dir = pf_root.join("OpenSSH");
        let ssh_bin = dir.join("ssh.exe");
        if fs::symlink_metadata(&ssh_bin).is_err() {
            return Err(format!(
                "Win32-OpenSSH is not installed in {} (using System32\\OpenSSH).",
                dir.display()
            ));
        }

        let mut stamps = Vec::with_capacity(REQUIRED_OPENSSH_BINARIES.len() + 2);
        stamps.push(stamp_path(&pf_root));
        stamps.push(stamp_path(&dir));
        for exe in REQUIRED_OPENSSH_BINARIES {
            stamps.push(stamp_path(&dir.join(exe)));
        }

        let cache = PF_VERIFY_CACHE.get_or_init(|| Mutex::new(None));
        if let Some((cached_dir, cached_stamps, cached_res)) =
            cache.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        {
            if *cached_dir == dir && *cached_stamps == stamps {
                return cached_res.clone();
            }
        }

        let result = verify_openssh_bundle_uncached(&pf_root, &dir);
        *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((dir, stamps, result.clone()));
        result
    }

    pub(crate) fn verify_openssh_bundle_uncached(pf_root: &Path, dir: &Path) -> Result<(PathBuf, String), String> {
        verify_non_reparse_dir(pf_root)?;
        verify_non_reparse_dir(dir)?;
        verify_admin_owned(dir)?;
        let mut leaf_signer = String::new();
        for exe in REQUIRED_OPENSSH_BINARIES {
            let p = dir.join(exe);
            if fs::symlink_metadata(&p).is_err() {
                return Err(format!("Missing companion binary {} in {}.", exe, dir.display()));
            }
            check_regular_file(&p)
                .map_err(|e| format!("{exe} failed regular-file check: {}", e.message))?;
            verify_admin_owned(&p)?;
            let signer = verify_microsoft_authenticode(&p)?;
            if *exe == "ssh.exe" {
                leaf_signer = signer;
            }
        }
        Ok((dir.to_path_buf(), leaf_signer))
    }
}

#[cfg(windows)]
pub use win_verify::verify_program_files_openssh_dir;

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::ssh_wintrust::{
        is_trusted_owner_sid, read_file_owner_sid, verify_admin_owned, verify_microsoft_authenticode,
    };

    #[test]
    fn rejects_unsigned_and_user_owned_binaries() {
        assert!(!is_trusted_owner_sid("S-1-5-21-1000-2000-3000-1001"));
        assert!(!is_trusted_owner_sid("S-1-5-11"));
        assert!(!is_trusted_owner_sid(""));
        assert!(is_trusted_owner_sid("S-1-5-18"));
        assert!(is_trusted_owner_sid("S-1-5-32-544"));

        let dir = tempfile::tempdir().unwrap();
        let fake_exe = dir.path().join("ssh.exe");
        std::fs::write(&fake_exe, b"MZfake-unsigned-binary").unwrap();
        assert!(verify_microsoft_authenticode(&fake_exe).is_err());
        let owner = read_file_owner_sid(&fake_exe).unwrap();
        if is_trusted_owner_sid(&owner) {
            assert!(verify_admin_owned(&fake_exe).is_ok());
            assert!(verify_admin_owned(&dir.path().join("missing.exe")).is_err());
        } else {
            assert!(verify_admin_owned(&fake_exe).is_err());
        }
    }

    #[test]
    fn resolves_all_five_companion_openssh_executables_from_same_dir() {
        let ssh = ssh_executable().expect("ssh.exe must resolve on Windows");
        let scp = scp_executable().expect("scp.exe must resolve on Windows");
        let sftp = sftp_executable().expect("sftp.exe must resolve on Windows");
        let keygen = ssh_keygen_executable().expect("ssh-keygen.exe must resolve on Windows");
        let add = ssh_add_executable().expect("ssh-add.exe must resolve on Windows");

        assert_eq!(ssh.parent(), scp.parent());
        assert_eq!(ssh.parent(), sftp.parent());
        assert_eq!(ssh.parent(), keygen.parent());
        assert_eq!(ssh.parent(), add.parent());
    }

    #[test]
    fn bundle_verification_rejects_missing_companion_or_untrusted_dir() {
        let root = tempfile::tempdir().unwrap();
        let sub = root.path().join("OpenSSH");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("ssh.exe"), b"MZfake").unwrap();
        let err = win_verify::verify_openssh_bundle_uncached(root.path(), &sub).unwrap_err();
        assert!(
            err.contains("non-admin SID") || err.contains("Missing companion") || err.contains("Authenticode"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn validates_real_windows_openssh_ownership_and_authenticode_if_embedded() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let sys_ssh = PathBuf::from(root).join("System32").join("OpenSSH").join("ssh.exe");
        if sys_ssh.is_file() {
            assert!(verify_admin_owned(&sys_ssh).is_ok());
            let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
            let pf_ssh = PathBuf::from(pf).join("OpenSSH").join("ssh.exe");
            if pf_ssh.is_file() {
                let signer = verify_microsoft_authenticode(&pf_ssh)
                    .expect("Program Files OpenSSH should be Microsoft-signed");
                assert!(signer.starts_with("Microsoft"));
                assert!(verify_program_files_openssh_dir().is_ok());
            }
        }
    }
}
