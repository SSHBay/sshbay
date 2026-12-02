//! Hardened OpenSSH client binary resolution and Windows Authenticode / ACL verification (OS-15 Phase 2).
//! Allows ONLY two root-protected directories on Windows:
//! - Default / fallback: `%SystemRoot%\System32\OpenSSH\`
//! - Opt-in (when verified): `%ProgramFiles%\OpenSSH\` (official Microsoft Win32-OpenSSH MSI)
//!
//! Never searches arbitrary `PATH` and never accepts user-supplied custom binary paths.

use crate::error::{AppError, AppResult};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

static PREFER_PROGRAM_FILES_OPENSSH: AtomicBool = AtomicBool::new(false);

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
    use crate::acl::check_regular_file;
    use std::ffi::c_void;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};
    use std::time::SystemTime;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSID};

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const TRUSTED_OWNER_SIDS: &[&str] = &[
        "S-1-5-18", // NT AUTHORITY\SYSTEM
        "S-1-5-32-544", // BUILTIN\Administrators
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
    ];

    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_NONE: u32 = 0;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_REVOCATION_CHECK_NONE: u32 = 0x0000_0010;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;
    const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid {
        data1: 0x00aa_c56b,
        data2: 0xcd44,
        data3: 0x11d0,
        data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
    };

    #[repr(C)]
    struct WintrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut c_void,
        pg_known_subject: *mut Guid,
    }

    #[repr(C)]
    struct WintrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WintrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut c_void,
        pwsz_url_reference: *mut u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    #[repr(C)]
    struct CryptProviderCertHead {
        cb_struct: u32,
        p_cert: *const c_void,
    }

    #[link(name = "wintrust")]
    extern "system" {
        fn WinVerifyTrust(hwnd: *mut c_void, pg_action_id: *mut Guid, p_wvt_data: *mut c_void) -> i32;
        fn WTHelperProvDataFromStateData(h_state_data: *mut c_void) -> *mut c_void;
        fn WTHelperGetProvSignerFromChain(
            p_prov_data: *mut c_void,
            idx_signer: u32,
            f_counter_signer: i32,
            idx_counter_signer: u32,
        ) -> *mut c_void;
        fn WTHelperGetProvCertFromChain(p_sgnr: *mut c_void, idx_cert: u32) -> *const CryptProviderCertHead;
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CertGetNameStringW(
            p_cert_context: *const c_void,
            dw_type: u32,
            dw_flags: u32,
            pv_type_para: *const c_void,
            psz_name_string: *mut u16,
            cch_name_string: u32,
        ) -> u32;
    }

    struct WvtCloseGuard {
        guid: Guid,
        data: WintrustData,
    }

    impl Drop for WvtCloseGuard {
        fn drop(&mut self) {
            if !self.data.h_wvt_state_data.is_null() {
                self.data.dw_state_action = WTD_STATEACTION_CLOSE;
                unsafe {
                    let _ = WinVerifyTrust(
                        INVALID_HANDLE_VALUE,
                        &mut self.guid,
                        (&mut self.data as *mut WintrustData).cast(),
                    );
                }
            }
        }
    }

    type CacheSlot = Option<(PathBuf, SystemTime, u64, Result<(PathBuf, String), String>)>;
    static PF_VERIFY_CACHE: OnceLock<Mutex<CacheSlot>> = OnceLock::new();

    pub fn verify_program_files_openssh_dir() -> Result<(PathBuf, String), String> {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        let bytes = pf.as_bytes();
        if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
            return Err("ProgramFiles environment path is invalid or non-local.".into());
        }
        let pf_root = PathBuf::from(&pf);
        let dir = pf_root.join("OpenSSH");
        let ssh_bin = dir.join("ssh.exe");
        let Ok(meta) = fs::symlink_metadata(&ssh_bin) else {
            return Err("Win32-OpenSSH is not installed in C:\\Program Files\\OpenSSH (using System32\\OpenSSH).".into());
        };
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let len = meta.len();

        let cache = PF_VERIFY_CACHE.get_or_init(|| Mutex::new(None));
        if let Some((cached_path, cached_mod, cached_len, cached_res)) = cache.lock().unwrap().as_ref() {
            if *cached_path == ssh_bin && *cached_mod == modified && *cached_len == len {
                return cached_res.clone();
            }
        }

        let result = verify_openssh_bundle_uncached(&pf_root, &dir);
        *cache.lock().unwrap() = Some((ssh_bin, modified, len, result.clone()));
        result
    }

    fn verify_openssh_bundle_uncached(pf_root: &Path, dir: &Path) -> Result<(PathBuf, String), String> {
        verify_non_reparse_dir(pf_root)?;
        verify_non_reparse_dir(dir)?;
        verify_admin_owned(dir)?;
        let mut leaf_signer = String::new();
        for exe in ["ssh.exe", "ssh-keygen.exe", "ssh-add.exe"] {
            let p = dir.join(exe);
            if !p.exists() {
                return Err(format!("Missing companion binary {} in {}.", exe, dir.display()));
            }
            check_regular_file(&p).map_err(|e| format!("{exe} failed regular-file check: {}", e.message))?;
            verify_admin_owned(&p)?;
            let signer = verify_microsoft_authenticode(&p)?;
            if exe == "ssh.exe" {
                leaf_signer = signer;
            }
        }
        Ok((dir.to_path_buf(), leaf_signer))
    }

    fn verify_non_reparse_dir(path: &Path) -> Result<(), String> {
        let meta = fs::symlink_metadata(path).map_err(|_| format!("Directory {} is not accessible.", path.display()))?;
        if !meta.is_dir() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
            return Err(format!("Directory {} must be a regular non-reparse directory.", path.display()));
        }
        Ok(())
    }

    pub fn is_trusted_owner_sid(sid_str: &str) -> bool {
        TRUSTED_OWNER_SIDS.iter().any(|allowed| sid_str.eq_ignore_ascii_case(allowed))
    }

    pub fn read_file_owner_sid(path: &Path) -> Result<String, String> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let mut owner_sid: PSID = std::ptr::null_mut();
        let mut sec_desc = std::ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner_sid,
                std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sec_desc,
            )
        };
        if status != ERROR_SUCCESS || owner_sid.is_null() {
            if !sec_desc.is_null() { unsafe { LocalFree(sec_desc) }; }
            return Err(format!("Could not verify Windows owner SID for {}.", path.display()));
        }
        let mut sid_str_ptr: *mut u16 = std::ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(owner_sid, &mut sid_str_ptr) };
        let sid_str = if ok != 0 && !sid_str_ptr.is_null() {
            let mut len = 0usize;
            unsafe {
                while *sid_str_ptr.add(len) != 0 { len += 1; }
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str_ptr, len));
                LocalFree(sid_str_ptr.cast());
                s
            }
        } else { String::new() };
        if !sec_desc.is_null() { unsafe { LocalFree(sec_desc) }; }
        Ok(sid_str)
    }

    pub fn verify_admin_owned(path: &Path) -> Result<(), String> {
        let sid_str = read_file_owner_sid(path)?;
        if is_trusted_owner_sid(&sid_str) { Ok(()) }
        else { Err(format!("{} is owned by non-admin SID ({sid_str}); refusing to execute.", path.display())) }
    }

    pub fn verify_microsoft_authenticode(path: &Path) -> Result<String, String> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let mut file_info = WintrustFileInfo {
            cb_struct: std::mem::size_of::<WintrustFileInfo>() as u32,
            pcwsz_file_path: wide.as_ptr(),
            h_file: std::ptr::null_mut(),
            pg_known_subject: std::ptr::null_mut(),
        };
        let mut guard = WvtCloseGuard {
            guid: WINTRUST_ACTION_GENERIC_VERIFY_V2,
            data: WintrustData {
                cb_struct: std::mem::size_of::<WintrustData>() as u32,
                p_policy_callback_data: std::ptr::null_mut(),
                p_sip_client_data: std::ptr::null_mut(),
                dw_ui_choice: WTD_UI_NONE,
                fdw_revocation_checks: WTD_REVOKE_NONE,
                dw_union_choice: WTD_CHOICE_FILE,
                p_file: &mut file_info,
                dw_state_action: WTD_STATEACTION_VERIFY,
                h_wvt_state_data: std::ptr::null_mut(),
                pwsz_url_reference: std::ptr::null_mut(),
                dw_prov_flags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
                dw_ui_context: 0,
                p_signature_settings: std::ptr::null_mut(),
            },
        };

        let status = unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &mut guard.guid,
                (&mut guard.data as *mut WintrustData).cast(),
            )
        };
        if status != 0 {
            return Err(format!(
                "Authenticode verification failed for {} (status 0x{:08X}).",
                path.display(),
                status as u32
            ));
        }

        let prov_data = unsafe { WTHelperProvDataFromStateData(guard.data.h_wvt_state_data) };
        if prov_data.is_null() {
            return Err("Authenticode provider data unavailable.".into());
        }
        let signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0) };
        if signer.is_null() {
            return Err("Authenticode signer chain unavailable.".into());
        }
        let mut chain_names = Vec::new();
        for idx in 0..16u32 {
            let cert_head = unsafe { WTHelperGetProvCertFromChain(signer, idx) };
            if cert_head.is_null() {
                break;
            }
            let p_cert = unsafe { (*cert_head).p_cert };
            if p_cert.is_null() {
                break;
            }
            let mut buf = [0u16; 256];
            let written = unsafe {
                CertGetNameStringW(
                    p_cert,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    0,
                    std::ptr::null(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                )
            };
            if written > 1 {
                chain_names.push(String::from_utf16_lossy(&buf[..(written as usize - 1)]));
            }
        }
        let leaf = chain_names.first().cloned().unwrap_or_default();
        let root = chain_names.last().cloned().unwrap_or_default();
        let valid_leaf = leaf.starts_with("Microsoft Corporation") || leaf.starts_with("Microsoft Windows");
        let valid_root = root.contains("Microsoft Root Certificate Authority")
            || root.contains("Microsoft Identity Verification Root");
        if !valid_leaf || !valid_root {
            return Err(format!(
                "Signer '{leaf}' (root '{root}') is not a trusted Microsoft Authenticode certificate."
            ));
        }
        Ok(leaf)
    }
}

#[cfg(windows)]
pub use win_verify::verify_program_files_openssh_dir;

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use super::win_verify::{is_trusted_owner_sid, read_file_owner_sid, verify_admin_owned, verify_microsoft_authenticode};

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
    fn validates_real_windows_openssh_ownership_and_authenticode_if_embedded() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let sys_ssh = PathBuf::from(root).join("System32").join("OpenSSH").join("ssh.exe");
        if sys_ssh.is_file() {
            assert!(verify_admin_owned(&sys_ssh).is_ok());
            // System32 inbox ssh.exe is OS catalog-signed (not embedded); verify Program Files if installed.
            let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
            let pf_ssh = PathBuf::from(pf).join("OpenSSH").join("ssh.exe");
            if pf_ssh.is_file() {
                let signer = verify_microsoft_authenticode(&pf_ssh).expect("Program Files OpenSSH should be Microsoft-signed");
                assert!(signer.starts_with("Microsoft"));
                assert!(verify_program_files_openssh_dir().is_ok());
            }
        }
    }
}
