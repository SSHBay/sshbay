//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) helper for encrypting local
//! automation client keys at rest, bound to the current Windows user and explicit domain entropy.

use crate::error::{AppError, AppResult};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use zeroize::Zeroizing;

/// Encrypts `plaintext` with Windows DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`) and domain-separated `context`,
/// returning a standard base64 string.
pub fn protect_bytes_b64(plaintext: &[u8], context: &str) -> AppResult<String> {
    let raw = protect_bytes_with_context(plaintext, context)?;
    Ok(BASE64_STD.encode(raw))
}

/// Decrypts a base64 DPAPI blob previously produced by [`protect_bytes_b64`] with the matching `context`.
pub fn unprotect_bytes_b64(encoded: &str, context: &str) -> AppResult<Zeroizing<Vec<u8>>> {
    let blob = BASE64_STD
        .decode(encoded.trim())
        .map_err(|_| AppError::forbidden("dpapiCorrupt", "Stored automation credential is malformed."))?;
    unprotect_bytes_with_context(&blob, context)
}

#[cfg(windows)]
struct DpapiBlobGuard {
    ptr: *mut u8,
    len: usize,
    wipe: bool,
}

#[cfg(windows)]
impl Drop for DpapiBlobGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                if self.wipe {
                    for idx in 0..self.len {
                        std::ptr::write_volatile(self.ptr.add(idx), 0);
                    }
                }
                windows_sys::Win32::Foundation::LocalFree(self.ptr.cast());
            }
        }
    }
}

#[cfg(windows)]
pub fn protect_bytes_with_context(plaintext: &[u8], context: &str) -> AppResult<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if plaintext.is_empty() || plaintext.len() > 64 * 1024 {
        return Err(AppError::bad_request(
            "dpapiInvalidSize",
            "Secret size for DPAPI protection must be between 1 and 65536 bytes.",
        ));
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut entropy_bytes = context.as_bytes().to_vec();
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: entropy_bytes.len() as u32,
        pbData: entropy_bytes.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    // SAFETY: All pointers reference valid buffers for the duration of the FFI call; `output.pbData`
    // is allocated by DPAPI and freed below via `LocalFree`.
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            if entropy_bytes.is_empty() {
                std::ptr::null()
            } else {
                &entropy
            },
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    let _guard = DpapiBlobGuard {
        ptr: output.pbData,
        len: output.cbData as usize,
        wipe: false,
    };
    if ok == 0 || output.pbData.is_null() || output.cbData == 0 {
        return Err(AppError::internal(
            "Could not protect automation credential with Windows DPAPI.",
        ));
    }
    Ok(unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() })
}

#[cfg(windows)]
pub fn unprotect_bytes_with_context(ciphertext: &[u8], context: &str) -> AppResult<Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if ciphertext.is_empty() || ciphertext.len() > 256 * 1024 {
        return Err(AppError::forbidden(
            "dpapiInvalidSize",
            "Stored automation credential has an invalid encrypted length.",
        ));
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut entropy_bytes = context.as_bytes().to_vec();
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: entropy_bytes.len() as u32,
        pbData: entropy_bytes.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    // SAFETY: All pointers reference valid slices for the duration of the call; `output.pbData`
    // is volatile-wiped and freed via `LocalFree`.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            if entropy_bytes.is_empty() {
                std::ptr::null()
            } else {
                &entropy
            },
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    let _guard = DpapiBlobGuard {
        ptr: output.pbData,
        len: output.cbData as usize,
        wipe: true,
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(AppError::forbidden(
            "dpapiDecryptFailed",
            "Could not decrypt local automation credential with Windows DPAPI.",
        ));
    }
    let len = output.cbData as usize;
    Ok(Zeroizing::new(unsafe { std::slice::from_raw_parts(output.pbData, len).to_vec() }))
}

#[cfg(not(windows))]
pub fn protect_bytes_with_context(_plaintext: &[u8], _context: &str) -> AppResult<Vec<u8>> {
    Err(AppError::unavailable(
        "dpapiUnavailable",
        "Windows DPAPI protection is only available on Windows.",
    ))
}

#[cfg(not(windows))]
pub fn unprotect_bytes_with_context(_ciphertext: &[u8], _context: &str) -> AppResult<Zeroizing<Vec<u8>>> {
    Err(AppError::unavailable(
        "dpapiUnavailable",
        "Windows DPAPI protection is only available on Windows.",
    ))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip_and_context_binding() {
        let secret = [0xA5u8; 32];
        let ctx = "sshbay:automation-client:v1:test-client-1";
        let enc = protect_bytes_b64(&secret, ctx).unwrap();
        assert_ne!(enc.as_bytes(), &secret);

        let dec = unprotect_bytes_b64(&enc, ctx).unwrap();
        assert_eq!(dec.as_slice(), &secret);

        assert!(unprotect_bytes_b64(&enc, "sshbay:automation-client:v1:wrong-client").is_err());
        assert!(unprotect_bytes_b64("not-base64!!!", ctx).is_err());
    }
}
