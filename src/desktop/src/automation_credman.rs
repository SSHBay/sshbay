//! Windows Credential Manager storage for paired SSHBay automation client keys.
//! Targets are strictly formatted as `SSHBay/<cli|mcp>/<pipe_tag>/<slug>` with
//! `CRED_TYPE_GENERIC` and `CRED_PERSIST_LOCAL_MACHINE` (local user vault, never roamed).

use crate::automation_types::{validate_client_slug, ClientKind};
use crate::error::{AppError, AppResult};

pub fn format_credman_target(kind: ClientKind, pipe_tag: &str, slug: &str) -> AppResult<String> {
    let clean_slug = validate_client_slug(slug)?;
    let clean_tag = pipe_tag.trim().to_ascii_lowercase();
    if clean_tag.len() != 16 || !clean_tag.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::bad_request(
            "invalidPipeTag",
            "Credential Manager pipe tag must be 16 lowercase hexadecimal characters.",
        ));
    }
    Ok(format!("SSHBay/{}/{}/{}", kind.as_str(), clean_tag, clean_slug))
}

#[cfg(windows)]
mod imp {
    use super::format_credman_target;
    use crate::automation_types::ClientKind;
    use crate::error::{AppError, AppResult};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };
    use zeroize::Zeroizing;

    struct CredGuard(*mut CREDENTIALW);

    impl Drop for CredGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let blob = (*self.0).CredentialBlob;
                    let len = (*self.0).CredentialBlobSize as usize;
                    if !blob.is_null() && len <= 4096 {
                        for idx in 0..len {
                            std::ptr::write_volatile(blob.add(idx), 0);
                        }
                    }
                    CredFree(self.0.cast());
                }
            }
        }
    }

    pub fn store_credential(
        kind: ClientKind,
        pipe_tag: &str,
        slug: &str,
        token: &str,
    ) -> AppResult<String> {
        let clean_slug = crate::automation_types::validate_client_slug(slug)?;
        let target = format_credman_target(kind, pipe_tag, &clean_slug)?;
        let mut target_w: Vec<u16> = OsStr::new(&target).encode_wide().chain(Some(0)).collect();
        let mut user_w: Vec<u16> = OsStr::new(&clean_slug).encode_wide().chain(Some(0)).collect();
        let mut blob = Zeroizing::new(token.as_bytes().to_vec());
        if blob.is_empty() || blob.len() > 2048 {
            return Err(AppError::bad_request(
                "invalidToken",
                "Credential token size is outside the supported range.",
            ));
        }
        let mut cred: CREDENTIALW = unsafe { std::mem::zeroed() };
        cred.Type = CRED_TYPE_GENERIC;
        cred.TargetName = target_w.as_mut_ptr();
        cred.CredentialBlobSize = blob.len() as u32;
        cred.CredentialBlob = blob.as_mut_ptr();
        cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
        cred.UserName = user_w.as_mut_ptr();

        // SAFETY: All pointers in `cred` remain valid for the duration of `CredWriteW`.
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            return Err(AppError::internal(
                "Could not store automation credential in Windows Credential Manager.",
            ));
        }
        Ok(target)
    }

    pub fn read_credential(
        kind: ClientKind,
        pipe_tag: &str,
        slug: &str,
    ) -> AppResult<Option<Zeroizing<String>>> {
        let target = format_credman_target(kind, pipe_tag, slug)?;
        let target_w: Vec<u16> = OsStr::new(&target).encode_wide().chain(Some(0)).collect();
        let mut ptr: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: `target_w` is null-terminated UTF-16; `ptr` is freed via `CredGuard`.
        let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) };
        if ok == 0 || ptr.is_null() {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(None);
            }
            return Err(AppError::forbidden(
                "credmanReadFailed",
                "Could not read automation credential from Windows Credential Manager.",
            ));
        }
        let guard = CredGuard(ptr);
        let (blob_ptr, blob_len) = unsafe { ((*guard.0).CredentialBlob, (*guard.0).CredentialBlobSize as usize) };
        if blob_ptr.is_null() || blob_len == 0 || blob_len > 2048 {
            return Ok(None);
        }
        let slice = unsafe { std::slice::from_raw_parts(blob_ptr, blob_len) };
        let text = std::str::from_utf8(slice).map_err(|_| {
            AppError::forbidden(
                "credmanCorrupt",
                "Stored automation credential in Windows Credential Manager is not valid UTF-8.",
            )
        })?;
        Ok(Some(Zeroizing::new(text.to_string())))
    }

    pub fn delete_credential(kind: ClientKind, pipe_tag: &str, slug: &str) -> AppResult<bool> {
        let target = format_credman_target(kind, pipe_tag, slug)?;
        let target_w: Vec<u16> = OsStr::new(&target).encode_wide().chain(Some(0)).collect();
        // SAFETY: `target_w` is null-terminated UTF-16.
        let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(false);
            }
            return Err(AppError::internal(
                "Could not remove automation credential from Windows Credential Manager.",
            ));
        }
        Ok(true)
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::automation_types::ClientKind;
    use crate::error::{AppError, AppResult};
    use zeroize::Zeroizing;

    pub fn store_credential(_kind: ClientKind, _pipe_tag: &str, _slug: &str, _token: &str) -> AppResult<String> {
        Err(AppError::unavailable("credmanUnavailable", "Windows Credential Manager is only available on Windows."))
    }

    pub fn read_credential(_kind: ClientKind, _pipe_tag: &str, _slug: &str) -> AppResult<Option<Zeroizing<String>>> {
        Ok(None)
    }

    pub fn delete_credential(_kind: ClientKind, _pipe_tag: &str, _slug: &str) -> AppResult<bool> {
        Ok(false)
    }
}

pub use imp::{delete_credential, read_credential, store_credential};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_formatting_enforces_strict_namespace() {
        assert_eq!(
            format_credman_target(ClientKind::Cli, "0123456789ABCDEF", "My-Cli_1").unwrap(),
            "SSHBay/cli/0123456789abcdef/my-cli_1"
        );
        assert_eq!(
            format_credman_target(ClientKind::Mcp, "0123456789abcdef", "claude").unwrap(),
            "SSHBay/mcp/0123456789abcdef/claude"
        );
        assert!(format_credman_target(ClientKind::Cli, "short", "default").is_err());
        assert!(format_credman_target(ClientKind::Cli, "0123456789abcdef", "../bad").is_err());
    }
}
