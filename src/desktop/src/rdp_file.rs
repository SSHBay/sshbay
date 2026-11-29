//! Hardened `.rdp` file generation, user-DACL ephemeral file lifecycle, safe `mstsc.exe` resolution,
//! and Windows process-window focusing for OS-13.

use crate::acl::{check_regular_file, ensure_private_dir, write_atomic};
use crate::error::{AppError, AppResult};
use crate::rdp_store::RdpProfile;
use std::path::{Path, PathBuf};

pub fn build_hardened_rdp_content(
    profile: &RdpProfile,
    connect_host: &str,
    connect_port: u16,
) -> AppResult<String> {
    let host_trim = connect_host.trim();
    if host_trim.is_empty() || host_trim.chars().any(|c| c.is_control()) {
        return Err(AppError::bad_request("invalidHost", "Invalid RDP target address."));
    }
    let host_fmt = if host_trim.contains(':') && !host_trim.starts_with('[') {
        format!("[{host_trim}]")
    } else {
        host_trim.to_string()
    };
    let screen_mode_id = if profile.screen_mode == "fullscreen" { 2 } else { 1 };
    let mut lines = vec![
        format!("full address:s:{host_fmt}:{connect_port}"),
        format!("screen mode id:i:{screen_mode_id}"),
        format!("desktopwidth:i:{}", profile.width),
        format!("desktopheight:i:{}", profile.height),
        "smart sizing:i:1".to_string(),
        "enablecredsspsupport:i:1".to_string(),
        "authentication level:i:2".to_string(),
        "negotiate security layer:i:1".to_string(),
        "prompt for credentials:i:0".to_string(),
        "promptcredentialonce:i:1".to_string(),
        format!("administrative session:i:{}", i32::from(profile.admin_session)),
        format!("redirectclipboard:i:{}", i32::from(profile.clipboard)),
        "redirectdrives:i:0".to_string(),
        "drivestoredirect:s:".to_string(),
        "redirectprinters:i:0".to_string(),
        "redirectcomports:i:0".to_string(),
        "redirectsmartcards:i:0".to_string(),
        "redirectposdevices:i:0".to_string(),
        "usbdevicestoredirect:s:".to_string(),
        "audiocapturemode:i:0".to_string(),
        "audiomode:i:2".to_string(),
        "autoreconnection enabled:i:0".to_string(),
    ];
    if let Some(ref user) = profile.username {
        let u = user.trim();
        if !u.is_empty() {
            lines.push(format!("username:s:{u}"));
        }
    }
    if let Some(ref dom) = profile.domain {
        let d = dom.trim();
        if !d.is_empty() {
            lines.push(format!("domain:s:{d}"));
        }
    }
    for line in &lines {
        if line.contains('\r') || line.contains('\n') || line.contains('\0') {
            return Err(AppError::bad_request("invalidRdpField", "Disallowed newline in RDP directive."));
        }
    }
    Ok(format!("{}\r\n", lines.join("\r\n")))
}

pub fn write_ephemeral_rdp_file(data_dir: &Path, session_id: &str, content: &str) -> AppResult<PathBuf> {
    let dir = data_dir.join("rdp-ephemeral");
    ensure_private_dir(&dir)?;
    let path = dir.join(format!("session-{session_id}.rdp"));
    let mut payload = Vec::with_capacity(content.len() + 3);
    payload.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    payload.extend_from_slice(content.as_bytes());
    write_atomic(&path, &payload)?;
    Ok(path)
}

pub fn sweep_ephemeral_rdp_dir(data_dir: &Path) {
    let dir = data_dir.join("rdp-ephemeral");
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

pub fn resolve_mstsc_executable() -> AppResult<PathBuf> {
    #[cfg(windows)]
    {
        let sys_root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let path = PathBuf::from(sys_root).join("System32").join("mstsc.exe");
        check_regular_file(&path)?;
        if !path.is_file() {
            return Err(AppError::unavailable(
                "rdpClientUnavailable",
                "Windows Remote Desktop client (%SystemRoot%\\System32\\mstsc.exe) was not found.",
            ));
        }
        Ok(path)
    }
    #[cfg(not(windows))]
    {
        Err(AppError::unavailable(
            "rdpClientUnavailable",
            "Native Windows Remote Desktop (mstsc.exe) is only available on Windows.",
        ))
    }
}

#[cfg(windows)]
pub fn focus_process_window(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsIconic, IsWindowVisible, SetForegroundWindow,
        ShowWindow, SW_RESTORE,
    };

    struct Ctx {
        target_pid: u32,
        focused: bool,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam as *mut Ctx);
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let mut wpid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut wpid);
        if wpid == ctx.target_pid {
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            }
            SetForegroundWindow(hwnd);
            ctx.focused = true;
            return 0;
        }
        1
    }

    let mut ctx = Ctx { target_pid: pid, focused: false };
    unsafe {
        EnumWindows(Some(enum_cb), (&mut ctx as *mut Ctx) as LPARAM);
    }
    ctx.focused
}

#[cfg(not(windows))]
pub fn focus_process_window(_pid: u32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile() -> RdpProfile {
        RdpProfile {
            id: "p1".into(),
            name: "Win-SQL-01".into(),
            bastion_server_id: Some("srv-1".into()),
            target_host: "10.0.1.25".into(),
            target_port: 3389,
            local_port: 13389,
            username: Some("opsadmin".into()),
            domain: Some("CORP".into()),
            screen_mode: "windowed".into(),
            width: 1920,
            height: 1080,
            admin_session: true,
            clipboard: false,
            created_at: "2026-11-29T00:00:00Z".into(),
            updated_at: "2026-11-29T00:00:00Z".into(),
        }
    }

    #[test]
    fn rdp_file_enforces_strict_nla_tls_blocks_drive_redirection_and_stores_no_passwords() {
        let p = sample_profile();
        let content = build_hardened_rdp_content(&p, "127.0.0.1", 13389).unwrap();
        assert!(content.contains("full address:s:127.0.0.1:13389\r\n"));
        assert!(content.contains("enablecredsspsupport:i:1\r\n"));
        assert!(content.contains("authentication level:i:2\r\n"));
        assert!(content.contains("redirectdrives:i:0\r\n"));
        assert!(content.contains("drivestoredirect:s:\r\n"));
        assert!(content.contains("redirectsmartcards:i:0\r\n"));
        assert!(content.contains("usbdevicestoredirect:s:\r\n"));
        assert!(content.contains("audiocapturemode:i:0\r\n"));
        assert!(content.contains("autoreconnection enabled:i:0\r\n"));
        assert!(content.contains("administrative session:i:1\r\n"));
        assert!(content.contains("redirectclipboard:i:0\r\n"));
        assert!(content.contains("username:s:opsadmin\r\n"));
        assert!(content.contains("domain:s:CORP\r\n"));
        assert!(!content.to_ascii_lowercase().contains("password"));

        let ipv6 = build_hardened_rdp_content(&p, "::1", 3389).unwrap();
        assert!(ipv6.contains("full address:s:[::1]:3389\r\n"));
    }

    #[test]
    fn ephemeral_rdp_file_writes_with_bom_and_sweeps_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let content = build_hardened_rdp_content(&sample_profile(), "127.0.0.1", 13389).unwrap();
        let path = write_ephemeral_rdp_file(dir.path(), "test-sess-1", &content).unwrap();
        assert!(path.is_file());
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..3], &[0xEF, 0xBB, 0xBF]);
        sweep_ephemeral_rdp_dir(dir.path());
        assert!(!path.exists());
    }
}
