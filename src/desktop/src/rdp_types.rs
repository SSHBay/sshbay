//! Data models and strict validation for native RDP host profiles (v2).
//! Stores zero passwords or credentials; forbids Level 0 auth and blocks .rdp directive injection.

use crate::error::{AppError, AppResult};
use crate::ssh::is_valid_host;
use crate::storage_v3::validate_server_notes;
use serde::{Deserialize, Serialize};

fn default_rdp_port() -> u16 { 3389 }
fn default_screen_mode() -> String { "windowed".into() }
fn default_width() -> u16 { 1600 }
fn default_height() -> u16 { 900 }
fn default_resize_mode() -> String { "dynamic".into() }
fn default_color_depth() -> u8 { 32 }
fn default_auth_level() -> u8 { 2 }
fn default_true() -> bool { true }
fn default_audio_playback() -> String { "off".into() }
fn default_keyboard_hook() -> String { "fullscreen".into() }
fn default_experience_profile() -> String { "auto".into() }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RdpProfile {
    pub id: String,
    pub name: String,
    pub bastion_server_id: Option<String>,
    pub target_host: String,
    pub target_port: u16,
    pub local_port: u16,
    #[serde(default)]
    pub use_dedicated_loopback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedicated_loopback_ip: Option<String>,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub screen_mode: String,
    pub width: u16,
    pub height: u16,
    #[serde(default = "default_resize_mode")]
    pub resize_mode: String,
    #[serde(default = "default_color_depth")]
    pub color_depth: u8,
    #[serde(default)]
    pub scale_factor: u16,
    #[serde(default = "default_auth_level")]
    pub auth_level: u8,
    #[serde(default)]
    pub restricted_admin: bool,
    pub admin_session: bool,
    pub clipboard: bool,
    #[serde(default = "default_audio_playback")]
    pub audio_playback: String,
    #[serde(default)]
    pub microphone: bool,
    #[serde(default)]
    pub printers: bool,
    #[serde(default)]
    pub smartcards: bool,
    #[serde(default = "default_keyboard_hook")]
    pub keyboard_hook: String,
    #[serde(default)]
    pub drive_redirection: bool,
    #[serde(default = "default_experience_profile")]
    pub experience_profile: String,
    #[serde(default)]
    pub auto_reconnect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_profile_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpProfileInput {
    pub name: String,
    #[serde(default)]
    pub bastion_server_id: Option<String>,
    pub target_host: String,
    #[serde(default = "default_rdp_port")]
    pub target_port: u16,
    #[serde(default)]
    pub local_port: u16,
    #[serde(default)]
    pub use_dedicated_loopback: bool,
    #[serde(default)]
    pub preferred_loopback_ip: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default = "default_screen_mode")]
    pub screen_mode: String,
    #[serde(default = "default_width")]
    pub width: u16,
    #[serde(default = "default_height")]
    pub height: u16,
    #[serde(default = "default_resize_mode")]
    pub resize_mode: String,
    #[serde(default = "default_color_depth")]
    pub color_depth: u8,
    #[serde(default)]
    pub scale_factor: u16,
    #[serde(default = "default_auth_level")]
    pub auth_level: u8,
    #[serde(default)]
    pub restricted_admin: bool,
    #[serde(default)]
    pub admin_session: bool,
    #[serde(default = "default_true")]
    pub clipboard: bool,
    #[serde(default = "default_audio_playback")]
    pub audio_playback: String,
    #[serde(default)]
    pub microphone: bool,
    #[serde(default)]
    pub printers: bool,
    #[serde(default)]
    pub smartcards: bool,
    #[serde(default = "default_keyboard_hook")]
    pub keyboard_hook: String,
    #[serde(default)]
    pub drive_redirection: bool,
    #[serde(default = "default_experience_profile")]
    pub experience_profile: String,
    #[serde(default)]
    pub auto_reconnect: bool,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub identity_profile_id: Option<String>,
}

impl Default for RdpProfileInput {
    fn default() -> Self {
        Self {
            name: String::new(),
            bastion_server_id: None,
            target_host: String::new(),
            target_port: default_rdp_port(),
            local_port: 0,
            use_dedicated_loopback: false,
            preferred_loopback_ip: None,
            username: None,
            domain: None,
            screen_mode: default_screen_mode(),
            width: default_width(),
            height: default_height(),
            resize_mode: default_resize_mode(),
            color_depth: default_color_depth(),
            scale_factor: 0,
            auth_level: default_auth_level(),
            restricted_admin: false,
            admin_session: false,
            clipboard: true,
            audio_playback: default_audio_playback(),
            microphone: false,
            printers: false,
            smartcards: false,
            keyboard_hook: default_keyboard_hook(),
            drive_redirection: false,
            experience_profile: default_experience_profile(),
            auto_reconnect: false,
            notes: None,
            identity_profile_id: None,
        }
    }
}

pub(crate) struct ValidatedRdp {
    pub name: String,
    pub bastion_server_id: Option<String>,
    pub target_host: String,
    pub target_port: u16,
    pub local_port: u16,
    pub use_dedicated_loopback: bool,
    pub preferred_loopback_ip: Option<String>,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub screen_mode: String,
    pub width: u16,
    pub height: u16,
    pub resize_mode: String,
    pub color_depth: u8,
    pub scale_factor: u16,
    pub auth_level: u8,
    pub restricted_admin: bool,
    pub admin_session: bool,
    pub clipboard: bool,
    pub audio_playback: String,
    pub microphone: bool,
    pub printers: bool,
    pub smartcards: bool,
    pub keyboard_hook: String,
    pub drive_redirection: bool,
    pub experience_profile: String,
    pub auto_reconnect: bool,
    pub notes: Option<String>,
    pub identity_profile_id: Option<String>,
}

pub(crate) fn has_disallowed_rdp_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

fn validate_rdp_text(raw: &str, code: &'static str, label: &str, max_chars: usize) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_chars {
        return Err(AppError::bad_request(code, format!("{label} must be between 1 and {max_chars} characters.")));
    }
    if trimmed.chars().any(has_disallowed_rdp_char) {
        return Err(AppError::bad_request(code, format!("{label} contains disallowed control or directional characters.")));
    }
    Ok(trimmed.to_string())
}

fn validate_opt(raw: Option<&str>, label: &str, max_chars: usize) -> AppResult<Option<String>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) => validate_rdp_text(v, "invalidRdpField", label, max_chars).map(Some),
    }
}

pub(crate) fn validate_rdp_input(input: RdpProfileInput) -> AppResult<ValidatedRdp> {
    let name = validate_rdp_text(&input.name, "invalidRdpName", "Profile name", 80)?;
    let bastion_server_id = input.bastion_server_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let target_host = input.target_host.trim().to_string();
    if target_host.is_empty() || target_host.chars().any(has_disallowed_rdp_char) || !is_valid_host(&target_host) {
        return Err(AppError::bad_request("invalidHost", "Enter a valid target RDP hostname or IP address."));
    }
    if input.target_port == 0 {
        return Err(AppError::bad_request("invalidPort", "Target RDP port must be between 1 and 65535."));
    }
    let local_port = if bastion_server_id.is_none() {
        0
    } else if input.local_port != 0 && input.local_port < 1024 {
        return Err(AppError::bad_request("invalidPort", "Local SSH tunnel port must be 0 (auto) or between 1024 and 65535."));
    } else {
        input.local_port
    };
    let use_dedicated_loopback = bastion_server_id.is_some() && input.use_dedicated_loopback;
    let preferred_loopback_ip = if use_dedicated_loopback {
        input
            .preferred_loopback_ip
            .as_deref()
            .map(str::trim)
            .filter(|ip| crate::rdp_credman::is_dedicated_loopback_ip(ip))
            .map(str::to_string)
    } else {
        None
    };
    let username = validate_opt(input.username.as_deref(), "Username", 104)?;
    let domain = validate_opt(input.domain.as_deref(), "Domain", 128)?;
    let screen_mode = match input.screen_mode.trim().to_ascii_lowercase().as_str() {
        "" | "windowed" => "windowed".to_string(),
        "fullscreen" => "fullscreen".to_string(),
        "multimon" => "multimon".to_string(),
        _ => return Err(AppError::bad_request("invalidRdpDisplay", "Screen mode must be windowed, fullscreen, or multimon.")),
    };
    if !(640..=7680).contains(&input.width) || !(480..=4320).contains(&input.height) {
        return Err(AppError::bad_request("invalidRdpDisplay", "Display resolution must be between 640x480 and 7680x4320."));
    }
    let resize_mode = match input.resize_mode.trim() {
        "" | "dynamic" => "dynamic".to_string(),
        "smartSizing" => "smartSizing".to_string(),
        "scrollbars" => "scrollbars".to_string(),
        _ => return Err(AppError::bad_request("invalidRdpDisplay", "Resize mode must be dynamic, smartSizing, or scrollbars.")),
    };
    if !matches!(input.color_depth, 15 | 16 | 24 | 32) {
        return Err(AppError::bad_request("invalidRdpDisplay", "Color depth must be 32, 24, 16, or 15 bit."));
    }
    if !matches!(input.scale_factor, 0 | 100 | 125 | 150 | 175 | 200) {
        return Err(AppError::bad_request("invalidRdpDisplay", "Scale factor must be Automatic (0) or 100% to 200%."));
    }
    if !matches!(input.auth_level, 1 | 2) {
        return Err(AppError::bad_request("invalidRdpSecurity", "Authentication level must be 2 (Strict NLA/TLS) or 1 (Warn). Level 0 is forbidden."));
    }
    let audio_playback = match input.audio_playback.trim().to_ascii_lowercase().as_str() {
        "" | "off" => "off".to_string(),
        "local" => "local".to_string(),
        "remote" => "remote".to_string(),
        _ => return Err(AppError::bad_request("invalidRdpField", "Audio playback must be off, local, or remote.")),
    };
    let keyboard_hook = match input.keyboard_hook.trim().to_ascii_lowercase().as_str() {
        "" | "fullscreen" => "fullscreen".to_string(),
        "local" => "local".to_string(),
        "remote" => "remote".to_string(),
        _ => return Err(AppError::bad_request("invalidRdpField", "Keyboard hook must be fullscreen, local, or remote.")),
    };
    let experience_profile = match input.experience_profile.trim() {
        "" | "auto" => "auto".to_string(),
        "broadband" => "broadband".to_string(),
        "lowBandwidth" => "lowBandwidth".to_string(),
        _ => return Err(AppError::bad_request("invalidRdpField", "Experience profile must be auto, broadband, or lowBandwidth.")),
    };
    let notes = match input.notes.as_deref() {
        None => None,
        Some(raw) => {
            let clean = validate_server_notes(raw)?;
            if clean.is_empty() { None } else { Some(clean) }
        }
    };
    let identity_profile_id = validate_opt(input.identity_profile_id.as_deref(), "Identity profile", 80)?;
    Ok(ValidatedRdp {
        name, bastion_server_id, target_host, target_port: input.target_port, local_port,
        use_dedicated_loopback,
        preferred_loopback_ip,
        username, domain, screen_mode, width: input.width, height: input.height,
        resize_mode, color_depth: input.color_depth, scale_factor: input.scale_factor,
        auth_level: input.auth_level, restricted_admin: input.restricted_admin,
        admin_session: input.admin_session, clipboard: input.clipboard, audio_playback,
        microphone: input.microphone, printers: input.printers, smartcards: input.smartcards,
        keyboard_hook, drive_redirection: input.drive_redirection, experience_profile,
        auto_reconnect: input.auto_reconnect, notes, identity_profile_id,
    })
}
