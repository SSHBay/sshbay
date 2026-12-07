//! Windows Named Pipe security layer for local SSHBay automation:
//! - Server side: `CreateNamedPipeW` with `FILE_FLAG_FIRST_PIPE_INSTANCE` (first instance),
//!   `PIPE_REJECT_REMOTE_CLIENTS`, and a protected `TokenUser`-only DACL (`FILE_GENERIC_READ | FILE_GENERIC_WRITE`).
//! - Client side: `GetNamedPipeServerProcessId` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` +
//!   `EqualSid` + `QueryFullProcessImageNameW` + non-reparse co-location + matching Authenticode leaf
//!   certificate check BEFORE sending a single byte over the pipe.

use std::path::PathBuf;

pub const DEFAULT_SERVER_EXES: &[&str] = &["sshbay.exe", "sshbay-pro-desktop.exe"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerExePolicy {
    /// Strict production check: server must be a co-located, non-reparse `sshbay.exe` or
    /// `sshbay-pro-desktop.exe` (with matching Authenticode leaf signer when client is signed).
    ProductionStrict,
    /// Development/test check: allows same-directory or Cargo `target/` co-located test harness binaries,
    /// while still enforcing same Windows `TokenUser` SID, non-reparse executable, and Authenticode consistency.
    #[cfg(any(test, debug_assertions, feature = "test-hooks"))]
    DevOrTest,
}

impl ServerExePolicy {
    pub fn default_for_build() -> Self {
        #[cfg(any(test, debug_assertions, feature = "test-hooks"))]
        {
            if std::env::var_os("SSHBAY_ENFORCE_STRICT_SERVER_EXE").is_some() {
                Self::ProductionStrict
            } else {
                Self::DevOrTest
            }
        }
        #[cfg(not(any(test, debug_assertions, feature = "test-hooks")))]
        {
            Self::ProductionStrict
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedPipeServer {
    pub server_pid: u32,
    pub server_exe: PathBuf,
    pub authenticode_thumbprint: Option<String>,
}

#[cfg(windows)]
mod imp {
    use super::{ServerExePolicy, VerifiedPipeServer, DEFAULT_SERVER_EXES};
    use crate::error::{AppError, AppResult};
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SetEntriesInAclW,
        EXPLICIT_ACCESS_W, GRANT_ACCESS, SDDL_REVISION_1, SE_KERNEL_OBJECT, TRUSTEE_IS_SID,
        TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, InitializeSecurityDescriptor, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl, TokenUser, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE,
        SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, GetNamedPipeServerProcessId, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalFreeGuard(*mut c_void);
    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    fn query_process_token_user_buf(proc_handle: HANDLE) -> AppResult<Vec<usize>> {
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) } == 0 {
            return Err(AppError::forbidden(
                "pipeAclError",
                "Could not open Windows process token for Named Pipe identity check.",
            ));
        }
        let _tok_guard = HandleGuard(token);
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(AppError::forbidden(
                "pipeAclError",
                "Could not determine Windows TokenUser buffer size.",
            ));
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buf = vec![0usize; words];
        let ok = unsafe {
            GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), needed, &mut needed)
        };
        if ok == 0 || (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(AppError::forbidden(
                "pipeAclError",
                "Could not read Windows TokenUser SID.",
            ));
        }
        Ok(buf)
    }

    /// Creates a hardened Named Pipe server instance bound exclusively to the current user's SID.
    pub fn create_private_named_pipe_server(
        pipe_name: &str,
        first_instance: bool,
    ) -> AppResult<NamedPipeServer> {
        let user_buf = query_process_token_user_buf(unsafe { GetCurrentProcess() })?;
        let user_sid = unsafe { (*(user_buf.as_ptr() as *const TOKEN_USER)).User.Sid };

        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: user_sid.cast(),
            },
        };

        let mut dacl: *mut ACL = std::ptr::null_mut();
        let status = unsafe { SetEntriesInAclW(1, &ea, std::ptr::null(), &mut dacl) };
        if status != ERROR_SUCCESS || dacl.is_null() {
            return Err(AppError::forbidden(
                "pipeAclError",
                "Could not build current-user DACL for local automation Named Pipe.",
            ));
        }
        let _dacl_guard = LocalFreeGuard(dacl.cast());

        let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
        if unsafe { InitializeSecurityDescriptor((&mut sd as *mut SECURITY_DESCRIPTOR).cast(), SECURITY_DESCRIPTOR_REVISION) } == 0 {
            return Err(AppError::forbidden("pipeAclError", "Could not initialize pipe security descriptor."));
        }
        if unsafe { SetSecurityDescriptorDacl((&mut sd as *mut SECURITY_DESCRIPTOR).cast(), 1, dacl, 0) } == 0 {
            return Err(AppError::forbidden("pipeAclError", "Could not attach DACL to pipe security descriptor."));
        }
        if unsafe {
            SetSecurityDescriptorControl(
                (&mut sd as *mut SECURITY_DESCRIPTOR).cast(),
                SE_DACL_PROTECTED,
                SE_DACL_PROTECTED,
            )
        } == 0
        {
            return Err(AppError::forbidden("pipeAclError", "Could not mark pipe DACL as protected."));
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&mut sd as *mut SECURITY_DESCRIPTOR).cast(),
            bInheritHandle: 0,
        };

        let wide: Vec<u16> = OsStr::new(pipe_name).encode_wide().chain(Some(0)).collect();
        let open_mode = PIPE_ACCESS_DUPLEX
            | FILE_FLAG_OVERLAPPED
            | if first_instance {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                open_mode,
                pipe_mode,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                &sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            let err = unsafe { GetLastError() };
            return Err(AppError::unavailable(
                "pipeUnavailable",
                format!("Could not create local automation Named Pipe (Win32 error {err})."),
            ));
        }
        // SAFETY: `handle` is an overlapped Named Pipe server handle owned exclusively by this call.
        let server = unsafe { NamedPipeServer::from_raw_handle(handle.cast()) }.map_err(|e| {
            unsafe { CloseHandle(handle) };
            AppError::unavailable("pipeUnavailable", format!("Could not register pipe with async runtime: {e}"))
        })?;
        Ok(server)
    }

    /// Reads the live kernel SDDL DACL string for a Named Pipe handle (for security verification).
    pub fn read_pipe_dacl_sddl(server: &NamedPipeServer) -> AppResult<String> {
        let handle = server.as_raw_handle() as HANDLE;
        let mut sd: *mut c_void = std::ptr::null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS || sd.is_null() {
            return Err(AppError::internal("Could not inspect Named Pipe kernel security descriptor."));
        }
        let _sd_guard = LocalFreeGuard(sd);
        let mut sddl_ptr: *mut u16 = std::ptr::null_mut();
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_ptr,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sddl_ptr.is_null() {
            return Err(AppError::internal("Could not format Named Pipe SDDL DACL."));
        }
        let _sddl_guard = LocalFreeGuard(sddl_ptr.cast());
        let mut len = 0usize;
        unsafe {
            while *sddl_ptr.add(len) != 0 {
                len += 1;
            }
            Ok(String::from_utf16_lossy(std::slice::from_raw_parts(sddl_ptr, len)))
        }
    }

    fn query_process_image_path(proc_handle: HANDLE) -> AppResult<PathBuf> {
        let mut buf = vec![0u16; 4096];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) };
        if ok == 0 || len == 0 {
            return Err(AppError::forbidden(
                "pipeServerIdentityMismatch",
                "Could not query executable path of the Named Pipe server process.",
            ));
        }
        Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
    }

    fn verify_non_reparse_regular_file(path: &Path) -> AppResult<PathBuf> {
        let meta = std::fs::symlink_metadata(path).map_err(|_| {
            AppError::forbidden(
                "pipeServerIdentityMismatch",
                "Named Pipe server executable could not be inspected on disk.",
            )
        })?;
        if !meta.is_file() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
            return Err(AppError::forbidden(
                "pipeServerIdentityMismatch",
                "Named Pipe server executable must be a regular non-reparse file.",
            ));
        }
        for anc in path.ancestors().skip(1) {
            if anc.parent().is_none() {
                break;
            }
            let ameta = std::fs::symlink_metadata(anc).map_err(|_| {
                AppError::forbidden(
                    "pipeServerIdentityMismatch",
                    "Named Pipe server executable ancestor directory could not be inspected.",
                )
            })?;
            if ameta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(AppError::forbidden(
                    "pipeServerIdentityMismatch",
                    "Named Pipe server executable path must not traverse symlinks or junctions.",
                ));
            }
        }
        std::fs::canonicalize(path).map_err(|_| {
            AppError::forbidden(
                "pipeServerIdentityMismatch",
                "Could not canonicalize Named Pipe server executable path.",
            )
        })
    }

    #[cfg(any(test, debug_assertions, feature = "test-hooks"))]
    fn same_cargo_target_tree(a: &Path, b: &Path) -> bool {
        let find_target = |p: &Path| -> Option<PathBuf> {
            p.ancestors()
                .find(|anc| {
                    anc.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case("target"))
                })
                .map(Path::to_path_buf)
        };
        matches!((find_target(a), find_target(b)), (Some(ta), Some(tb)) if ta == tb)
    }

    /// Layer 1 server authentication: verifies the remote Named Pipe server PID, owner SID,
    /// non-reparse executable path co-location, and Authenticode leaf certificate consistency
    /// BEFORE transmitting a single byte over the pipe.
    pub fn verify_pipe_server_process(
        client: &NamedPipeClient,
        policy: ServerExePolicy,
    ) -> AppResult<VerifiedPipeServer> {
        let handle = client.as_raw_handle() as HANDLE;
        let mut server_pid: u32 = 0;
        if unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) } == 0 || server_pid == 0 {
            return Err(AppError::forbidden(
                "pipeServerIdentityMismatch",
                "Could not verify the Windows process ID hosting the SSHBay Named Pipe.",
            ));
        }
        let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, server_pid) };
        if proc_handle.is_null() {
            return Err(AppError::forbidden(
                "pipeServerIdentityMismatch",
                "Could not inspect the process hosting the SSHBay Named Pipe (possibly another user or privilege boundary).",
            ));
        }
        let _proc_guard = HandleGuard(proc_handle);

        let my_user_buf = query_process_token_user_buf(unsafe { GetCurrentProcess() })?;
        let srv_user_buf = query_process_token_user_buf(proc_handle)?;
        let my_sid = unsafe { (*(my_user_buf.as_ptr() as *const TOKEN_USER)).User.Sid };
        let srv_sid = unsafe { (*(srv_user_buf.as_ptr() as *const TOKEN_USER)).User.Sid };
        if unsafe { EqualSid(my_sid, srv_sid) } == 0 {
            return Err(AppError::forbidden(
                "pipeServerIdentityMismatch",
                "Named Pipe server runs under a different Windows user account; refusing connection.",
            ));
        }

        let server_exe_raw = query_process_image_path(proc_handle)?;
        let server_exe = verify_non_reparse_regular_file(&server_exe_raw)?;
        let client_exe_raw = std::env::current_exe().map_err(|_| {
            AppError::forbidden("pipeServerIdentityMismatch", "Could not resolve current executable path.")
        })?;
        let client_exe = verify_non_reparse_regular_file(&client_exe_raw)?;

        let server_name = server_exe
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let same_dir = server_exe.parent().is_some() && server_exe.parent() == client_exe.parent();
        let allowed_exe_name = DEFAULT_SERVER_EXES.iter().any(|allowed| *allowed == server_name);

        match policy {
            ServerExePolicy::ProductionStrict => {
                if !same_dir || !allowed_exe_name {
                    return Err(AppError::forbidden(
                        "pipeServerIdentityMismatch",
                        format!(
                            "Named Pipe server executable '{}' is not a co-located SSHBay Desktop binary; refusing connection.",
                            server_exe.display()
                        ),
                    ));
                }
            }
            #[cfg(any(test, debug_assertions, feature = "test-hooks"))]
            ServerExePolicy::DevOrTest => {
                let allowed_dev = (same_dir && allowed_exe_name)
                    || server_exe == client_exe
                    || same_cargo_target_tree(&server_exe, &client_exe);
                if !allowed_dev {
                    return Err(AppError::forbidden(
                        "pipeServerIdentityMismatch",
                        format!(
                            "Named Pipe server executable '{}' failed dev/test co-location verification.",
                            server_exe.display()
                        ),
                    ));
                }
            }
        }

        let client_thumb = crate::ssh_wintrust::authenticode_leaf_sha256(&client_exe).map_err(|e| {
            AppError::forbidden("pipeServerIdentityMismatch", format!("Client signature error: {e}"))
        })?;
        let server_thumb = crate::ssh_wintrust::authenticode_leaf_sha256(&server_exe).map_err(|e| {
            AppError::forbidden(
                "pipeServerIdentityMismatch",
                format!("Named Pipe server binary has an invalid Authenticode signature: {e}"),
            )
        })?;
        let signature_mismatch = match policy {
            ServerExePolicy::ProductionStrict => server_thumb != client_thumb,
            #[cfg(any(test, debug_assertions, feature = "test-hooks"))]
            ServerExePolicy::DevOrTest => client_thumb.is_some() && server_thumb != client_thumb,
        };
        if signature_mismatch {
            return Err(AppError::forbidden(
                "pipeServerIdentityMismatch",
                "Named Pipe server Authenticode signer does not match this SSHBay binary; refusing connection.",
            ));
        }

        Ok(VerifiedPipeServer {
            server_pid,
            server_exe,
            authenticode_thumbprint: server_thumb,
        })
    }
}

#[cfg(windows)]
pub use imp::{create_private_named_pipe_server, read_pipe_dacl_sddl, verify_pipe_server_process};
