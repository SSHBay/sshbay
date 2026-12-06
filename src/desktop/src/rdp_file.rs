//! Hardened `.rdp` file generation (v2 display, security, redirection, experience),
//! ephemeral user-DACL file lifecycle, safe `mstsc.exe` resolution, Credential Manager launcher,
//! and Windows process-window focusing.

use crate::acl::{check_regular_file, ensure_private_dir, write_atomic};
use crate::error::{AppError, AppResult};
use crate::rdp_store::RdpProfile;
use std::path::{Path, PathBuf};

const ALLOWED_EXTRA_PREFIXES: &[&str] = &[
    "gatewayhostname:s:",
    "gatewayusagemethod:i:",
    "gatewaycredentialssource:i:",
    "gatewayprofileusagemethod:i:",
    "gatewaybrokeringtype:i:",
];

pub fn build_hardened_rdp_content(
    profile: &RdpProfile,
    connect_host: &str,
    connect_port: u16,
) -> AppResult<String> {
    build_hardened_rdp_content_with_extra(profile, connect_host, connect_port, &[])
}

pub fn build_hardened_rdp_content_with_extra(
    profile: &RdpProfile,
    connect_host: &str,
    connect_port: u16,
    extra_directives: &[String],
) -> AppResult<String> {
    let host_trim = connect_host.trim();
    if host_trim.is_empty() || host_trim.chars().any(|c| c.is_control()) {
        return Err(AppError::bad_request("invalidHost", "Invalid RDP target address."));
    }
    if !matches!(profile.auth_level, 1 | 2) {
        return Err(AppError::bad_request("invalidRdpSecurity", "RDP authentication level 0 is forbidden."));
    }
    let host_fmt = if host_trim.contains(':') && !host_trim.starts_with('[') {
        format!("[{host_trim}]")
    } else {
        host_trim.to_string()
    };
    let (screen_mode_id, use_multimon) = match profile.screen_mode.as_str() {
        "fullscreen" => (2, 0),
        "multimon" => (2, 1),
        _ => (1, 0),
    };
    let (dyn_res, smart_sizing) = match profile.resize_mode.as_str() {
        "smartSizing" => (0, 1),
        "scrollbars" => (0, 0),
        _ => (1, 0),
    };
    let audio_mode = match profile.audio_playback.as_str() {
        "local" => 0,
        "remote" => 1,
        _ => 2,
    };
    let keyboard_hook = match profile.keyboard_hook.as_str() {
        "local" => 0,
        "remote" => 1,
        _ => 2,
    };
    let mut lines = vec![
        format!("full address:s:{host_fmt}:{connect_port}"),
        format!("screen mode id:i:{screen_mode_id}"),
        format!("use multimon:i:{use_multimon}"),
        format!("desktopwidth:i:{}", profile.width),
        format!("desktopheight:i:{}", profile.height),
        format!("session bpp:i:{}", profile.color_depth),
        format!("dynamic resolution:i:{dyn_res}"),
        format!("smart sizing:i:{smart_sizing}"),
        "enablecredsspsupport:i:1".to_string(),
        format!("authentication level:i:{}", profile.auth_level),
        "negotiate security layer:i:1".to_string(),
        "prompt for credentials:i:0".to_string(),
        "promptcredentialonce:i:1".to_string(),
        format!("restricted admin mode:i:{}", i32::from(profile.restricted_admin)),
        format!("administrative session:i:{}", i32::from(profile.admin_session)),
        format!("redirectclipboard:i:{}", i32::from(profile.clipboard)),
        format!("redirectdrives:i:{}", i32::from(profile.drive_redirection)),
        if profile.drive_redirection { "drivestoredirect:s:*".to_string() } else { "drivestoredirect:s:".to_string() },
        format!("redirectprinters:i:{}", i32::from(profile.printers)),
        "redirectcomports:i:0".to_string(),
        format!("redirectsmartcards:i:{}", i32::from(profile.smartcards)),
        format!("redirectwebauthn:i:{}", i32::from(profile.smartcards)),
        "redirectposdevices:i:0".to_string(),
        "usbdevicestoredirect:s:".to_string(),
        format!("audiocapturemode:i:{}", i32::from(profile.microphone)),
        format!("audiomode:i:{audio_mode}"),
        format!("keyboardhook:i:{keyboard_hook}"),
        format!("autoreconnection enabled:i:{}", i32::from(profile.auto_reconnect)),
    ];
    if profile.scale_factor > 0 {
        lines.push(format!("desktopscalefactor:i:{}", profile.scale_factor));
    }
    match profile.experience_profile.as_str() {
        "broadband" => {
            lines.extend([
                "connection type:i:4".to_string(),
                "networkautodetect:i:0".to_string(),
                "bandwidthautodetect:i:0".to_string(),
                "disable wallpaper:i:1".to_string(),
                "allow font smoothing:i:1".to_string(),
                "disable full window drag:i:1".to_string(),
            ]);
        }
        "lowBandwidth" => {
            lines.extend([
                "connection type:i:2".to_string(),
                "networkautodetect:i:0".to_string(),
                "bandwidthautodetect:i:0".to_string(),
                "disable wallpaper:i:1".to_string(),
                "disable full window drag:i:1".to_string(),
                "disable menu anims:i:1".to_string(),
                "disable themes:i:1".to_string(),
                "compression:i:1".to_string(),
            ]);
        }
        _ => {
            lines.extend([
                "connection type:i:7".to_string(),
                "networkautodetect:i:1".to_string(),
                "bandwidthautodetect:i:1".to_string(),
            ]);
        }
    }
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
    for extra in extra_directives {
        let trimmed = extra.trim();
        let lower = trimmed.to_ascii_lowercase();
        let allowed = ALLOWED_EXTRA_PREFIXES.iter().any(|p| lower.starts_with(p));
        if !allowed || lower.contains("password") || trimmed.chars().any(|c| c.is_control()) {
            return Err(AppError::bad_request("invalidRdpField", "Disallowed extra RDP directive."));
        }
        lines.push(trimmed.to_string());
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

/// Opens the native Windows Credential Manager UI so operators can save TERMSRV credentials directly in Windows.
pub fn open_windows_credential_manager() -> AppResult<()> {
    #[cfg(windows)]
    {
        let sys_root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let control = PathBuf::from(sys_root).join("System32").join("control.exe");
        check_regular_file(&control)?;
        std::process::Command::new(&control)
            .args(["/name", "Microsoft.CredentialManager"])
            .spawn()
            .map_err(|e| AppError::unavailable("credmanUnavailable", format!("Could not open Windows Credential Manager: {e}")))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(AppError::unavailable("credmanUnavailable", "Windows Credential Manager is only available on Windows."))
    }
}

#[cfg(windows)]
pub fn focus_process_window(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsIconic, IsWindowVisible, SetForegroundWindow,
        ShowWindow, SW_RESTORE,
    };
    struct Ctx { target_pid: u32, focused: bool }
    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam as *mut Ctx);
        if IsWindowVisible(hwnd) == 0 { return 1; }
        let mut wpid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut wpid);
        if wpid == ctx.target_pid {
            if IsIconic(hwnd) != 0 { ShowWindow(hwnd, SW_RESTORE); }
            SetForegroundWindow(hwnd);
            ctx.focused = true;
            return 0;
        }
        1
    }
    let mut ctx = Ctx { target_pid: pid, focused: false };
    unsafe { EnumWindows(Some(enum_cb), (&mut ctx as *mut Ctx) as LPARAM); }
    ctx.focused
}

#[cfg(not(windows))]
pub fn focus_process_window(_pid: u32) -> bool { false }

pub(crate) fn pick_free_loopback_port_on(bind_ip: &str) -> AppResult<u16> {
    let bind = if crate::rdp_credman::is_allowed_tunnel_loopback(bind_ip) {
        bind_ip.trim()
    } else {
        "127.0.0.1"
    };
    for _ in 0..8 {
        let listener = std::net::TcpListener::bind((bind, 0))
            .map_err(|e| AppError::unavailable("portBusy", format!("Could not allocate free local port on {bind}: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| AppError::unavailable("portBusy", format!("Could not read local port: {e}")))?
            .port();
        drop(listener);
        if port >= 1024 {
            return Ok(port);
        }
    }
    Err(AppError::unavailable("portBusy", "Could not find a free local port >= 1024."))
}

pub(crate) fn describe_end_reason(reason: &str) -> &'static str {
    match reason {
        "window-closed" => "RDP window closed by operator",
        "disconnected" => "Disconnected from SSHBay",
        "tunnel-closed" => "Underlying SSH -L tunnel closed",
        "server-disconnected" => "SSH bastion server disconnected",
        "system-suspend" => "Windows suspended",
        "app-exit" => "SSHBay closed",
        "app-update" => "SSHBay updating",
        "power-locked" => "Windows session locked",
        "schema-recovery" => "Schema recovery shutdown",
        _ => "Session ended",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile() -> RdpProfile {
        RdpProfile {
            id: "p1".into(), name: "Win-SQL-01".into(), bastion_server_id: Some("srv-1".into()),
            target_host: "10.0.1.25".into(), target_port: 3389, local_port: 13389,
            use_dedicated_loopback: false, dedicated_loopback_ip: None,
            username: Some("opsadmin".into()), domain: Some("CORP".into()),
            screen_mode: "windowed".into(), width: 1920, height: 1080,
            resize_mode: "dynamic".into(), color_depth: 32, scale_factor: 0,
            auth_level: 2, restricted_admin: false, admin_session: true, clipboard: false,
            audio_playback: "off".into(), microphone: false, printers: false, smartcards: false,
            keyboard_hook: "fullscreen".into(), drive_redirection: false,
            experience_profile: "auto".into(), auto_reconnect: false,
            notes: None, identity_profile_id: None,
            created_at: "2026-11-29T00:00:00Z".into(), updated_at: "2026-11-29T00:00:00Z".into(),
        }
    }

    #[test]
    fn rdp_file_defaults_enforce_strict_nla_tls_dynamic_res_and_no_drives() {
        let p = sample_profile();
        let content = build_hardened_rdp_content(&p, "127.0.0.1", 13389).unwrap();
        assert!(content.contains("full address:s:127.0.0.1:13389\r\n"));
        assert!(content.contains("dynamic resolution:i:1\r\n"));
        assert!(content.contains("smart sizing:i:0\r\n"));
        assert!(content.contains("session bpp:i:32\r\n"));
        assert!(!content.contains("desktopscalefactor:i:"));
        assert!(content.contains("enablecredsspsupport:i:1\r\n"));
        assert!(content.contains("authentication level:i:2\r\n"));
        assert!(content.contains("redirectdrives:i:0\r\n"));
        assert!(content.contains("drivestoredirect:s:\r\n"));
        assert!(content.contains("usbdevicestoredirect:s:\r\n"));
        assert!(content.contains("redirectcomports:i:0\r\n"));
        assert!(content.contains("redirectposdevices:i:0\r\n"));
        assert!(!content.to_ascii_lowercase().contains("password"));

        let ipv6 = build_hardened_rdp_content(&p, "::1", 3389).unwrap();
        assert!(ipv6.contains("full address:s:[::1]:3389\r\n"));
    }

    #[test]
    fn rdp_file_supports_opt_in_drives_multimon_level1_gateway_and_blocks_level0() {
        let mut p = sample_profile();
        p.screen_mode = "multimon".into();
        p.scale_factor = 150;
        p.auth_level = 1;
        p.restricted_admin = true;
        p.drive_redirection = true;
        p.smartcards = true;
        p.experience_profile = "lowBandwidth".into();
        p.auto_reconnect = true;
        let gw = vec!["gatewayhostname:s:gw.example.com".into(), "gatewayusagemethod:i:2".into()];
        let content = build_hardened_rdp_content_with_extra(&p, "10.0.1.25", 3389, &gw).unwrap();
        assert!(content.contains("screen mode id:i:2\r\n"));
        assert!(content.contains("use multimon:i:1\r\n"));
        assert!(content.contains("desktopscalefactor:i:150\r\n"));
        assert!(content.contains("authentication level:i:1\r\n"));
        assert!(content.contains("restricted admin mode:i:1\r\n"));
        assert!(content.contains("redirectdrives:i:1\r\n"));
        assert!(content.contains("drivestoredirect:s:*\r\n"));
        assert!(content.contains("usbdevicestoredirect:s:\r\n"));
        assert!(content.contains("redirectsmartcards:i:1\r\n"));
        assert!(content.contains("redirectwebauthn:i:1\r\n"));
        assert!(content.contains("compression:i:1\r\n"));
        assert!(content.contains("gatewayhostname:s:gw.example.com\r\n"));

        assert!(build_hardened_rdp_content_with_extra(&p, "10.0.1.25", 3389, &["alternate shell:s:cmd".into()]).is_err());
        p.auth_level = 0;
        assert!(build_hardened_rdp_content(&p, "10.0.1.25", 3389).is_err());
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
