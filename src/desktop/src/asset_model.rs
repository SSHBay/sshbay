//! Unified Asset data types, canonical `bound_target_hash` calculation, validation,
//! and `ManagementState` derivation (ADR-008).

pub use crate::asset_sync::{
    apply_probed_os_to_asset_on, bind_or_check_target_fenced_on, create_asset_for_new_ssh_on,
    ensure_primary_transport_on, handle_dependent_rdp_on_server_delete,
    invalidate_servers_for_identity_on, sync_rdp_transport_on, sync_ssh_transport_after_change_on,
};
use crate::error::{AppError, AppResult};
use crate::storage_schema::ServerProfile;
use crate::storage_v3::validate_server_notes;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ManagementState {
    ManagementAvailable,
    ConnectionOnly,
    InsufficientPermissions,
    UnsupportedPlatform,
    PartialInventory,
    StaleInventory,
    UnknownSecurityStatus,
}

impl ManagementState {
    pub fn label(self) -> &'static str {
        match self {
            Self::ManagementAvailable => "Management Available",
            Self::ConnectionOnly => "Connection Only (Inventory Unavailable)",
            Self::InsufficientPermissions => "Insufficient Permissions",
            Self::UnsupportedPlatform => "Unsupported Platform",
            Self::PartialInventory => "Partial Inventory",
            Self::StaleInventory => "Stale Inventory",
            Self::UnknownSecurityStatus => "Unknown Security Status",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DependentRdpStrategy {
    BlockIfDependent,
    DetachBastion,
    DeleteDependentRdp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AssetProfileDeleteMode {
    DeleteProfiles,
    DetachProfiles,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbedOsMetadata {
    pub os_family: String,
    pub os_distro: Option<String>,
    pub os_version: Option<String>,
    pub os_build: Option<String>,
    pub arch: Option<String>,
    pub machine_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetTransport {
    pub id: String,
    pub asset_id: String,
    pub transport_kind: String,
    pub ssh_server_id: Option<String>,
    pub rdp_profile_id: Option<String>,
    pub profile_label: String,
    pub profile_endpoint: Option<String>,
    pub is_primary: bool,
    pub bound_generation: Option<i64>,
    pub bound_target_hash: String,
    pub capabilities: Value,
    pub capabilities_checked_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedAsset {
    pub id: String,
    pub display_name: String,
    pub os_family: String,
    pub os_distro: Option<String>,
    pub os_version: Option<String>,
    pub os_build: Option<String>,
    pub arch: Option<String>,
    pub os_source: String,
    pub os_verified_at: Option<String>,
    pub identity_epoch: i64,
    pub notes: Option<String>,
    pub management_state: ManagementState,
    pub management_state_label: String,
    pub created_at: String,
    pub updated_at: String,
    pub transports: Vec<AssetTransport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetDuplicateSuggestion {
    pub shared_host: String,
    pub asset_ids: Vec<String>,
    pub display_names: Vec<String>,
}

/// Rejects controls, line and paragraph separators, bidi and other format characters, and the
/// rest of Unicode's default-ignorable set (soft hyphen, fillers, variation selectors, tags),
/// so a name always renders as the single visible line it claims to be.
pub fn is_unsafe_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

pub fn validate_asset_display_name(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > 80
        || trimmed.chars().any(is_unsafe_display_char)
    {
        return Err(AppError::bad_request(
            "invalidAssetName",
            "Asset display name must be 1 to 80 safe single-line characters.",
        ));
    }
    Ok(trimmed.to_string())
}

pub fn sanitize_legacy_display_name(raw: &str, fallback: &str) -> String {
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| !is_unsafe_display_char(*c))
            .collect::<String>()
            .trim()
            .chars()
            .take(80)
            .collect()
    };
    let primary = clean(raw);
    if !primary.is_empty() {
        return primary;
    }
    let fb = clean(fallback);
    if !fb.is_empty() {
        return fb;
    }
    "Unnamed Asset".into()
}

pub fn validate_os_family(raw: &str) -> AppResult<String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "linux" | "windows" | "macos" | "other" | "unknown" => Ok(norm),
        _ => Err(AppError::bad_request(
            "invalidOsFamily",
            "OS family must be linux, windows, macos, other, or unknown.",
        )),
    }
}

pub fn validate_arch(raw: Option<&str>) -> AppResult<Option<String>> {
    let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let norm = v.to_ascii_lowercase();
    match norm.as_str() {
        "x86_64" | "amd64" => Ok(Some("x86_64".into())),
        "arm64" | "aarch64" => Ok(Some("arm64".into())),
        "riscv64" => Ok(Some("riscv64".into())),
        "other" | "unknown" => Ok(Some(norm)),
        _ => Err(AppError::bad_request(
            "invalidArch",
            "Architecture must be x86_64, arm64, riscv64, other, or unknown.",
        )),
    }
}

pub fn validate_optional_os_text(raw: Option<&str>, max_len: usize) -> AppResult<Option<String>> {
    let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if v.chars().count() > max_len || v.chars().any(is_unsafe_display_char) {
        return Err(AppError::bad_request(
            "invalidAssetMetadata",
            format!("OS metadata field must be 1 to {max_len} safe single-line characters."),
        ));
    }
    Ok(Some(v.to_string()))
}

pub fn validate_asset_notes_opt(notes: Option<&str>) -> AppResult<Option<String>> {
    match notes {
        None => Ok(None),
        Some(raw) => {
            let clean = validate_server_notes(raw)?;
            Ok(if clean.is_empty() { None } else { Some(clean) })
        }
    }
}

pub fn normalize_target_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    // Windows connects the loose IPv4 forms and IPv4-mapped IPv6 addresses to the plain IPv4
    // host, so they share its canonical form.
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => v6.to_ipv4_mapped().map_or_else(|| v6.to_string(), |v4| v4.to_string()),
        Ok(ip) => ip.to_string(),
        Err(_) => parse_loose_ipv4(bare).map_or_else(|| bare.to_ascii_lowercase(), |v4| v4.to_string()),
    }
}

pub fn extract_endpoint_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return (!host.is_empty()).then(|| host.to_string());
        }
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Some(trimmed.to_string());
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) {
            return (!host.is_empty()).then(|| host.to_string());
        }
    }
    Some(trimmed.to_string())
}

pub fn is_loopback_target_host(raw: &str) -> bool {
    let norm = normalize_target_host(raw);
    if norm == "localhost"
        || norm == "localhost."
        || norm.ends_with(".localhost")
        || norm.ends_with(".localhost.")
    {
        return true;
    }
    // Windows also connects an address with one trailing dot, or with an IPv6 zone id (`::1%1`).
    let bare = norm.strip_suffix('.').unwrap_or(&norm);
    let addr = normalize_target_host(bare.split_once('%').map_or(bare, |(addr, _)| addr));
    let local_v4 = |v4: Ipv4Addr| v4.is_loopback() || v4.is_unspecified();
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => local_v4(v4),
        Ok(IpAddr::V6(v6)) => v6.is_loopback() || v6.is_unspecified() || v6.to_ipv4().is_some_and(local_v4),
        Err(_) => false,
    }
}

/// Parses the loose IPv4 forms WinSock also accepts (`127.1`, `2130706433`, `0x7f000001`,
/// `0177.0.0.1`): one to four parts, each decimal, octal (leading `0`) or hex (`0x`), where the
/// last part fills the remaining low-order bytes.
fn parse_loose_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut nums = Vec::with_capacity(parts.len());
    for part in parts {
        let (digits, radix) = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            (hex, 16)
        } else if let Some(oct) = part.strip_prefix('0').filter(|rest| !rest.is_empty()) {
            (oct, 8)
        } else {
            (part, 10)
        };
        if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
            return None;
        }
        nums.push(u32::from_str_radix(digits, radix).ok()?);
    }
    let (last, head) = nums.split_last()?;
    let last_bits = 32 - 8 * head.len() as u32;
    if head.iter().any(|n| *n > 0xff) || (last_bits < 32 && *last >= 1 << last_bits) {
        return None;
    }
    let high = head.iter().enumerate().fold(0u32, |acc, (i, n)| acc | n << (24 - 8 * i as u32));
    Some(Ipv4Addr::from(high | last))
}

/// Normalizes comma-separated SSH ProxyJump hops (`[user@]host[:port]`) while preserving
/// case-sensitive usernames verbatim and canonicalizing each hop's host/IPv6 representation.
pub fn normalize_proxy_jump(raw: &str) -> String {
    raw.split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(|hop| {
            // OpenSSH splits `[user@]host` at the last '@', so every earlier part is the user.
            let (user_opt, host_port) = match hop.rsplit_once('@') {
                Some((u, hp)) => (Some(u), hp),
                None => (None, hop),
            };
            let (host_raw, port_opt) = if let Some(rest) = host_port.strip_prefix('[') {
                if let Some((h, tail)) = rest.split_once(']') {
                    (h, tail.strip_prefix(':').filter(|p| !p.is_empty()))
                } else {
                    (host_port, None)
                }
            } else if host_port.parse::<IpAddr>().is_ok() {
                (host_port, None)
            } else if let Some((h, p)) = host_port.rsplit_once(':') {
                if !h.contains(':') && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                    (h, Some(p))
                } else {
                    (host_port, None)
                }
            } else {
                (host_port, None)
            };
            let norm_host = normalize_target_host(host_raw);
            let mut formatted = String::new();
            if let Some(u) = user_opt {
                formatted.push_str(u);
                formatted.push('@');
            }
            if norm_host.contains(':') {
                formatted.push('[');
                formatted.push_str(&norm_host);
                formatted.push(']');
            } else {
                formatted.push_str(&norm_host);
            }
            if let Some(p) = port_opt {
                formatted.push(':');
                formatted.push_str(p);
            }
            formatted
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn sha256_canonical_json(tuple: &Value) -> AppResult<String> {
    let bytes = serde_json::to_vec(tuple)
        .map_err(|e| AppError::internal(format!("Could not encode the target binding: {e}")))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

pub fn compute_ssh_target_hash_on(conn: &Connection, profile: &ServerProfile) -> AppResult<String> {
    let (ident_user, ident_file): (Option<String>, Option<String>) =
        if let Some(ref id_ref) = profile.ssh_options.identity_profile_id {
            conn.query_row(
                "SELECT username, identity_file FROM identity_profiles WHERE id = ?1 AND kind = 'ssh'",
                params![id_ref],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((None, None))
        } else {
            (None, None)
        };
    let tuple = if let Some(ref d) = profile.direct {
        let host_norm = normalize_target_host(&d.host);
        let pj_norm = d.proxy_jump.as_deref().map(normalize_proxy_jump);
        let eff_id_file = d.identity_file.clone().or(ident_file);
        json!([
            "ssh",
            "direct",
            host_norm,
            d.port,
            d.user,
            pj_norm,
            eff_id_file,
            profile.ssh_options.identity_profile_id
        ])
    } else {
        let alias_lower = profile.alias.trim().to_ascii_lowercase();
        let eff_user = ident_user.filter(|u| crate::ssh::is_valid_account(u));
        json!([
            "ssh",
            "alias",
            alias_lower,
            profile.ssh_options.identity_profile_id,
            eff_user,
            ident_file
        ])
    };
    sha256_canonical_json(&tuple)
}

pub fn compute_rdp_target_hash_on(
    conn: &Connection,
    target_host: &str,
    target_port: u16,
    bastion_server_id: Option<&str>,
) -> AppResult<String> {
    let host_norm = normalize_target_host(target_host);
    let bastion_gen: Option<i64> = if let Some(bid) = bastion_server_id {
        conn.query_row("SELECT generation FROM servers WHERE id = ?1", params![bid], |r| r.get(0))
            .optional()?
    } else {
        None
    };
    let tuple = json!(["rdp", host_norm, target_port, bastion_server_id, bastion_gen]);
    sha256_canonical_json(&tuple)
}

pub fn derive_management_state(
    os_family: &str,
    os_source: &str,
    transports: &[AssetTransport],
) -> ManagementState {
    if os_source == "conflicting" {
        return ManagementState::UnknownSecurityStatus;
    }
    let has_ssh = transports.iter().any(|t| t.transport_kind == "ssh");
    let has_rdp = transports.iter().any(|t| t.transport_kind == "rdp");
    if !has_ssh {
        return if has_rdp {
            ManagementState::ConnectionOnly
        } else {
            ManagementState::UnknownSecurityStatus
        };
    }
    match os_family {
        "linux" => {
            if os_source == "probe_verified" {
                ManagementState::ManagementAvailable
            } else {
                ManagementState::UnknownSecurityStatus
            }
        }
        "windows" | "macos" | "other" => ManagementState::UnsupportedPlatform,
        _ => ManagementState::UnknownSecurityStatus,
    }
}
