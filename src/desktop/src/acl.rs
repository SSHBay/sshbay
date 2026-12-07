//! Private local data directory & file security checks.
//! Ensures VPS Control data lives only in a non-reparse-point directory owned by the
//! current Windows user without broad read/write ACLs.

use crate::error::{AppError, AppResult};
use std::fs;
use std::path::{Path, PathBuf};

/// Resolves and secures `%LOCALAPPDATA%\SSHBay`, migrating legacy `%LOCALAPPDATA%\Hostward` or `VpsControl` data once.
pub fn prepare_data_dir() -> AppResult<PathBuf> {
    #[cfg(any(test, debug_assertions, feature = "test-hooks"))]
    if let Some(override_dir) = std::env::var_os("SSHBAY_DEV_DATA_DIR").filter(|v| !v.is_empty()) {
        return prepare_isolated_data_dir(&PathBuf::from(override_dir));
    }
    let base = dirs::data_local_dir()
        .ok_or_else(|| AppError::forbidden("dataDirUnavailable", "Could not resolve local application data directory."))?;
    let path = base.join("SSHBay");
    ensure_private_dir(&path)?;
    let target_db = path.join("control.sqlite3");
    if !target_db.exists() {
        for legacy in ["Hostward", "VpsControl"] {
            let legacy_dir = base.join(legacy);
            let legacy_db = legacy_dir.join("control.sqlite3");
            if check_regular_file(&legacy_db).is_ok() && legacy_db.is_file() {
                let _ = fs::copy(&legacy_db, &target_db);
                for side in ["control.sqlite3-wal", "control.sqlite3-shm", "web-server.json"] {
                    let src = legacy_dir.join(side);
                    if check_regular_file(&src).is_ok() && src.is_file() {
                        let _ = fs::copy(&src, path.join(side));
                    }
                }
                break;
            }
        }
    }
    for name in [
        "control.sqlite3", "control.sqlite3-wal", "control.sqlite3-shm", "web-server.json",
        "automation-config.json", "automation-clients.json", "automation-audit.json",
    ] {
        ensure_private_file(&path.join(name))?;
    }
    Ok(path)
}

#[cfg(any(test, debug_assertions, feature = "test-hooks"))]
fn prepare_isolated_data_dir(path: &Path) -> AppResult<PathBuf> {
    if !path.is_absolute() {
        return Err(AppError::forbidden(
            "unsafeDataDir",
            "Isolated data directory override must be an absolute path.",
        ));
    }
    ensure_private_dir(path)?;
    for name in [
        "control.sqlite3", "control.sqlite3-wal", "control.sqlite3-shm", "web-server.json",
        "automation-config.json", "automation-clients.json", "automation-audit.json",
    ] {
        ensure_private_file(&path.join(name))?;
    }
    Ok(path.to_path_buf())
}

/// Ensures an existing data file is a regular non-reparse file and carries a private user ACL.
pub fn ensure_private_file(path: &Path) -> AppResult<()> {
    check_regular_file(path)?;
    if path.exists() {
        #[cfg(windows)]
        apply_windows_private_acl(path, false)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

/// Ensures `dir` exists, is not a reparse point / symlink, and is restricted to the current user.
pub fn ensure_private_dir(dir: &Path) -> AppResult<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || is_reparse_point(&meta) {
        return Err(AppError::forbidden(
            "unsafeDataDir",
            "Application data directory must be a regular non-reparse directory.",
        ));
    }
    #[cfg(windows)]
    apply_windows_private_acl(dir, true)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Rejects symlinks, reparse points, and directories for data files.
pub fn check_regular_file(path: &Path) -> AppResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() || is_reparse_point(&meta) {
                return Err(AppError::forbidden(
                    "unsafeDataFile",
                    "Application data file must be a regular non-reparse file.",
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Writes a file atomically in the same directory using a unique temp file + rename.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> AppResult<()> {
    write_atomic_inner(path, bytes, true)
}

/// Writes a user-owned file (e.g. `~/.ssh/known_hosts`) atomically with a private file ACL
/// while creating the parent directory privately only if missing (without mutating an existing
/// parent directory's ACL, while still rejecting reparse points/symlinks).
pub fn write_atomic_preserving_parent_acl(path: &Path, bytes: &[u8]) -> AppResult<()> {
    write_atomic_inner(path, bytes, false)
}

fn write_atomic_inner(path: &Path, bytes: &[u8], enforce_parent_acl: bool) -> AppResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| AppError::internal("Target file has no parent directory."))?;
    if enforce_parent_acl || !parent.exists() {
        ensure_private_dir(parent)?;
    } else {
        let meta = fs::symlink_metadata(parent)?;
        if !meta.is_dir() || is_reparse_point(&meta) {
            return Err(AppError::forbidden(
                "unsafeDataDir",
                "Target directory must be a regular non-reparse directory.",
            ));
        }
    }
    check_regular_file(path)?;
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("vps"),
        uuid::Uuid::new_v4().simple()
    ));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    #[cfg(windows)]
    {
        if let Err(err) = apply_windows_private_acl(&tmp, false) {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
    }
    let mut last_err = None;
    for attempt in 0..4 {
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < 3 {
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic rename failed")).into())
}

pub fn is_reparse_point_meta(meta: &fs::Metadata) -> bool {
    is_reparse_point(meta)
}

/// Returns the current Windows user SID string (e.g. `S-1-5-21-...`) or POSIX UID string.
pub fn current_user_sid_string() -> AppResult<String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(AppError::forbidden("aclError", "Could not query current Windows user token."));
            }
            let mut needed: u32 = 0;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
                CloseHandle(token);
                return Err(AppError::forbidden("aclError", "Could not read current Windows user SID."));
            }
            let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
            let mut buf = vec![0usize; words];
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), needed, &mut needed);
            CloseHandle(token);
            if ok == 0 || (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
                return Err(AppError::forbidden("aclError", "Could not read current Windows user SID."));
            }
            let sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;
            let mut sid_ptr: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut sid_ptr) == 0 || sid_ptr.is_null() {
                return Err(AppError::forbidden("aclError", "Could not format current Windows user SID."));
            }
            let mut len = 0usize;
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len));
            LocalFree(sid_ptr.cast());
            Ok(text)
        }
    }
    #[cfg(not(windows))]
    {
        Ok(std::env::var("USER").unwrap_or_else(|_| "local-user".into()))
    }
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(windows)]
fn apply_windows_private_acl(path: &Path, is_dir: bool) -> AppResult<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, GRANT_ACCESS,
        SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetTokenInformation, TokenUser, WinBuiltinAdministratorsSid,
        WinLocalSystemSid, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, NO_INHERITANCE,
        OBJECT_INHERIT_ACE, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_MAX_SID_SIZE,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(AppError::forbidden("aclError", "Could not query current Windows user token."));
        }
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            CloseHandle(token);
            return Err(AppError::forbidden("aclError", "Could not read current Windows user SID."));
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buf = vec![0usize; words];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), needed, &mut needed);
        CloseHandle(token);
        if ok == 0 || (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(AppError::forbidden("aclError", "Could not read current Windows user SID."));
        }
        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        let sid = token_user.User.Sid;

        let mut sys_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut sys_sid_len = SECURITY_MAX_SID_SIZE;
        if CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            sys_sid.as_mut_ptr().cast(),
            &mut sys_sid_len,
        ) == 0
        {
            return Err(AppError::forbidden("aclError", "Could not construct LocalSystem SID."));
        }

        let mut adm_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut adm_sid_len = SECURITY_MAX_SID_SIZE;
        if CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            adm_sid.as_mut_ptr().cast(),
            &mut adm_sid_len,
        ) == 0
        {
            return Err(AppError::forbidden("aclError", "Could not construct Administrators SID."));
        }

        let inheritance = if is_dir {
            CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
        } else {
            NO_INHERITANCE
        };
        let make_ea = |trustee_sid: *mut std::ffi::c_void, trustee_type: i32| EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: trustee_type,
                ptstrName: trustee_sid.cast(),
            },
        };

        let mut eas = Vec::with_capacity(3);
        eas.push(make_ea(sid, TRUSTEE_IS_USER));
        if EqualSid(sid, sys_sid.as_mut_ptr().cast()) == 0 {
            eas.push(make_ea(
                sys_sid.as_mut_ptr().cast(),
                TRUSTEE_IS_WELL_KNOWN_GROUP,
            ));
        }
        if EqualSid(sid, adm_sid.as_mut_ptr().cast()) == 0 {
            eas.push(make_ea(
                adm_sid.as_mut_ptr().cast(),
                TRUSTEE_IS_WELL_KNOWN_GROUP,
            ));
        }

        let mut dacl: *mut ACL = std::ptr::null_mut();
        let status = SetEntriesInAclW(eas.len() as u32, eas.as_ptr(), std::ptr::null_mut(), &mut dacl);
        if status != ERROR_SUCCESS {
            return Err(AppError::forbidden("aclError", "Could not construct private Windows ACL."));
        }
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let set_status = SetNamedSecurityInfoW(
            wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        );
        LocalFree(dacl.cast());
        if set_status != ERROR_SUCCESS {
            return Err(AppError::forbidden("aclError", "Could not apply private Windows ACL."));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_and_private_dir_succeed() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("private");
        ensure_private_dir(&target_dir).unwrap();
        let file = target_dir.join("sample.json");
        write_atomic(&file, br#"{"ok":true}"#).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), r#"{"ok":true}"#);
        check_regular_file(&file).unwrap();
    }

    #[cfg(windows)]
    fn read_dacl_sddl(path: &Path) -> String {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let status = GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            );
            assert_eq!(status, ERROR_SUCCESS, "GetNamedSecurityInfoW failed");
            let mut sddl_ptr: *mut u16 = std::ptr::null_mut();
            let mut sddl_len: u32 = 0;
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_ptr,
                &mut sddl_len,
            );
            LocalFree(sd.cast());
            assert_ne!(ok, 0, "ConvertSecurityDescriptorToStringSecurityDescriptorW failed");
            let slice = std::slice::from_raw_parts(sddl_ptr, sddl_len as usize);
            let text = String::from_utf16_lossy(slice)
                .trim_end_matches('\0')
                .to_string();
            LocalFree(sddl_ptr.cast());
            text
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_private_acl_allows_user_system_and_admins_only() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("SSHBay");
        ensure_private_dir(&target_dir).unwrap();
        let file = target_dir.join("control.sqlite3");
        write_atomic(&file, b"sqlite-placeholder").unwrap();

        let dir_sddl = read_dacl_sddl(&target_dir);
        assert!(dir_sddl.starts_with("D:P"), "dir DACL must be protected: {dir_sddl}");
        assert!(dir_sddl.contains(";FA;;;SY)"), "dir DACL must grant SYSTEM: {dir_sddl}");
        assert!(dir_sddl.contains(";FA;;;BA)"), "dir DACL must grant Administrators: {dir_sddl}");
        assert!(!dir_sddl.contains(";;;BU)"), "dir DACL must block Users: {dir_sddl}");
        assert!(!dir_sddl.contains(";;;WD)"), "dir DACL must block Everyone: {dir_sddl}");
        assert!(!dir_sddl.contains(";;;AU)"), "dir DACL must block Authenticated Users: {dir_sddl}");

        let file_sddl = read_dacl_sddl(&file);
        assert!(file_sddl.starts_with("D:P"), "file DACL must be protected: {file_sddl}");
        assert!(file_sddl.contains(";FA;;;SY)"), "file DACL must grant SYSTEM: {file_sddl}");
        assert!(file_sddl.contains(";FA;;;BA)"), "file DACL must grant Administrators: {file_sddl}");
        assert!(!file_sddl.contains(";;;BU)"), "file DACL must block Users: {file_sddl}");
        assert!(!file_sddl.contains(";;;WD)"), "file DACL must block Everyone: {file_sddl}");
    }

    #[test]
    fn dev_data_dir_override_is_excluded_from_production_release_builds() {
        let source = include_str!("acl.rs").replace("\r\n", "\n");
        let needle = "#[cfg(any(test, debug_assertions, feature = \"test-hooks\"))]\n    if let Some(override_dir) = std::env::var_os(\"SSHBAY_DEV_DATA_DIR\")";
        assert!(
            source.contains(needle),
            "SSHBAY_DEV_DATA_DIR must stay gated out of production release builds"
        );
        let manifest = include_str!("../Cargo.toml").replace("\r\n", "\n");
        let default_line = manifest
            .lines()
            .find(|l| l.trim_start().starts_with("default ="))
            .expect("Cargo.toml must declare default features");
        assert!(
            !default_line.contains("test-hooks"),
            "default features must never enable test-hooks: {default_line}"
        );
        assert_eq!(
            prepare_isolated_data_dir(Path::new("relative-dir")).unwrap_err().code,
            "unsafeDataDir"
        );
        let dir = tempfile::tempdir().unwrap();
        let iso = dir.path().join("isolated-data");
        let resolved = prepare_isolated_data_dir(&iso).unwrap();
        assert_eq!(resolved, iso);
        assert!(iso.is_dir());
    }
}
