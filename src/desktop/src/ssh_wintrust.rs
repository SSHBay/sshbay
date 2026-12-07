//! Windows WinTrust Authenticode signature and owner-SID verification FFI helpers.
//! Extracted from `ssh_win32_verify.rs` to keep modules concise and under the 500-line CI gate.

use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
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

pub(crate) fn verify_non_reparse_dir(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|_| format!("Directory {} is not accessible.", path.display()))?;
    if !meta.is_dir() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
        return Err(format!("Directory {} must be a regular non-reparse directory.", path.display()));
    }
    Ok(())
}

pub(crate) fn is_trusted_owner_sid(sid_str: &str) -> bool {
    TRUSTED_OWNER_SIDS.iter().any(|allowed| sid_str.eq_ignore_ascii_case(allowed))
}

pub(crate) fn read_file_owner_sid(path: &Path) -> Result<String, String> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut sec_desc = std::ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sec_desc,
        )
    };
    if status != ERROR_SUCCESS || owner_sid.is_null() {
        if !sec_desc.is_null() {
            unsafe { LocalFree(sec_desc) };
        }
        return Err(format!("Could not verify Windows owner SID for {}.", path.display()));
    }
    let mut sid_str_ptr: *mut u16 = std::ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(owner_sid, &mut sid_str_ptr) };
    if ok == 0 || sid_str_ptr.is_null() {
        if !sec_desc.is_null() {
            unsafe { LocalFree(sec_desc) };
        }
        return Err(format!("Could not format Windows owner SID for {}.", path.display()));
    }
    let mut len = 0usize;
    let sid_str = unsafe {
        while *sid_str_ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str_ptr, len));
        LocalFree(sid_str_ptr.cast());
        s
    };
    if !sec_desc.is_null() {
        unsafe { LocalFree(sec_desc) };
    }
    Ok(sid_str)
}

pub(crate) fn verify_admin_owned(path: &Path) -> Result<(), String> {
    let sid_str = read_file_owner_sid(path)?;
    if is_trusted_owner_sid(&sid_str) {
        Ok(())
    } else {
        Err(format!("{} is owned by non-admin SID ({sid_str}); refusing to execute.", path.display()))
    }
}

pub(crate) fn verify_microsoft_authenticode(path: &Path) -> Result<String, String> {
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

#[repr(C)]
struct CertContextHead {
    dw_cert_encoding_type: u32,
    pb_cert_encoded: *const u8,
    cb_cert_encoded: u32,
}

const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;

/// Verifies Authenticode signature for `path`, returning `Ok(Some(sha256_hex))` for the verified
/// leaf certificate, `Ok(None)` if the binary has no embedded Authenticode signature, or `Err`
/// if a signature is present but invalid or untrusted.
pub(crate) fn authenticode_leaf_sha256(path: &Path) -> Result<Option<String>, String> {
    use sha2::{Digest, Sha256};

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
    if status as u32 == TRUST_E_NOSIGNATURE {
        let last_err = unsafe { GetLastError() };
        if last_err == TRUST_E_NOSIGNATURE {
            return Ok(None);
        }
        return Err(format!(
            "Authenticode verification failed for {} (status 0x{:08X}, last_error 0x{:08X}).",
            path.display(),
            status as u32,
            last_err
        ));
    }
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
    let cert_head = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
    if cert_head.is_null() {
        return Err("Authenticode leaf certificate unavailable.".into());
    }
    let p_cert = unsafe { (*cert_head).p_cert as *const CertContextHead };
    if p_cert.is_null() {
        return Err("Authenticode leaf certificate context missing.".into());
    }
    let (der_ptr, der_len) = unsafe { ((*p_cert).pb_cert_encoded, (*p_cert).cb_cert_encoded as usize) };
    if der_ptr.is_null() || der_len == 0 || der_len > 1024 * 1024 {
        return Err("Authenticode leaf certificate DER payload invalid.".into());
    }
    let der = unsafe { std::slice::from_raw_parts(der_ptr, der_len) };
    Ok(Some(hex::encode(Sha256::digest(der))))
}

#[cfg(test)]
mod tests {
    use super::authenticode_leaf_sha256;
    use std::fs;
    use std::path::PathBuf;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sshbay-wintrust-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn inject_malformed_security_directory(pe_bytes: &mut Vec<u8>) {
        assert!(pe_bytes.len() > 0x40, "PE too small");
        let e_lfanew = u32::from_le_bytes(pe_bytes[0x3C..0x40].try_into().unwrap()) as usize;
        assert_eq!(&pe_bytes[e_lfanew..e_lfanew + 4], b"PE\0\0");
        let opt_off = e_lfanew + 24;
        let magic = u16::from_le_bytes(pe_bytes[opt_off..opt_off + 2].try_into().unwrap());
        let data_dir_off = match magic {
            0x010B => opt_off + 96,
            0x020B => opt_off + 112,
            other => panic!("unexpected PE optional header magic 0x{other:04X}"),
        };
        let sec_dir_off = data_dir_off + 4 * 8;
        while !pe_bytes.len().is_multiple_of(8) {
            pe_bytes.push(0);
        }
        let cert_off = pe_bytes.len() as u32;
        let cert_len = 32u32;
        // WIN_CERTIFICATE header (dwLength=32, wRevision=0x0200, wCertificateType=PKCS_SIGNED_DATA)
        // followed by invalid DER garbage.
        pe_bytes.extend_from_slice(&cert_len.to_le_bytes());
        pe_bytes.extend_from_slice(&0x0200u16.to_le_bytes());
        pe_bytes.extend_from_slice(&0x0002u16.to_le_bytes());
        pe_bytes.extend_from_slice(&[0xAA; 24]);
        pe_bytes[sec_dir_off..sec_dir_off + 4].copy_from_slice(&cert_off.to_le_bytes());
        pe_bytes[sec_dir_off + 4..sec_dir_off + 8].copy_from_slice(&cert_len.to_le_bytes());
    }

    #[test]
    fn unsigned_pe_returns_none_while_missing_non_pe_and_malformed_signature_fail_closed() {
        let exe = std::env::current_exe().expect("current_exe");
        assert_eq!(
            authenticode_leaf_sha256(&exe).expect("unsigned test PE should verify as Ok(None)"),
            None
        );

        let dir = unique_temp_dir("fail-closed");

        let missing = dir.join("does-not-exist.exe");
        assert!(
            authenticode_leaf_sha256(&missing).is_err(),
            "missing path must fail closed rather than Ok(None)"
        );

        let non_pe = dir.join("not-a-pe.exe");
        fs::write(&non_pe, b"not a valid PE binary").expect("write non-PE");
        assert!(
            authenticode_leaf_sha256(&non_pe).is_err(),
            "non-PE file must fail closed rather than Ok(None)"
        );

        let mut tampered_bytes = fs::read(&exe).expect("read current_exe");
        inject_malformed_security_directory(&mut tampered_bytes);
        let tampered_pe = dir.join("malformed-sig.exe");
        fs::write(&tampered_pe, &tampered_bytes).expect("write malformed-sig PE");
        assert!(
            authenticode_leaf_sha256(&tampered_pe).is_err(),
            "PE with malformed embedded security directory must fail closed rather than Ok(None)"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
