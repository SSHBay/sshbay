//! Guided RDP Credential Manager diagnostics & Decision 4A per-profile loopback IP allocation (`WP-B7`).
//! Strictly read-only on Windows Credential Manager: every `CredReadW` call strictly targets `TERMSRV/...`,
//! reads only existence and (for `CRED_TYPE_DOMAIN_PASSWORD`) non-secret `UserName`, and frees via RAII `Drop`
//! without ever reading `CredentialBlob` or `CredentialBlobSize`.

use crate::error::{AppError, AppResult};
use crate::rdp_types::RdpProfile;
use crate::ssh::is_valid_host;
use crate::storage_v3::open_hardened_connection;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;
use std::path::Path;

const RDP_LOOPBACK_META_KEY: &str = "rdp_loopback_ips_v1";
const OCTET3_MIN: u8 = 2;
const OCTET3_MAX: u8 = 254;
const OCTET4_MIN: u8 = 1;
const OCTET4_MAX: u8 = 254;
const POOL_SIZE: usize = ((OCTET3_MAX - OCTET3_MIN) as usize + 1) * ((OCTET4_MAX - OCTET4_MIN) as usize + 1);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CredmanInspectResult {
    pub target: String,
    pub exists: bool,
    pub username: Option<String>,
    pub wrong_credential_type_generic: bool,
    pub mistargeted_with_port: bool,
    pub port_target_checked: Option<String>,
    pub conflicting_profiles: Vec<String>,
    pub platform_supported: bool,
}

/// Validates that `ip` is a Decision 4A dedicated loopback IP (`127.0.2.1`..`127.0.254.254`, never `.0`/`.255`).
pub fn is_dedicated_loopback_ip(raw: &str) -> bool {
    let Ok(ip) = raw.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let [a, b, c, d] = ip.octets();
    a == 127 && b == 0 && (OCTET3_MIN..=OCTET3_MAX).contains(&c) && (OCTET4_MIN..=OCTET4_MAX).contains(&d)
}

/// Validates any loopback bind address permitted for SSHBay SSH `-L` tunnels (`127.0.0.1` or Decision 4A pool).
pub fn is_allowed_tunnel_loopback(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed == "127.0.0.1" || is_dedicated_loopback_ip(trimmed)
}

fn pool_index_to_ip(idx: usize) -> String {
    let width = (OCTET4_MAX - OCTET4_MIN) as usize + 1;
    let slot = idx % POOL_SIZE;
    let c = OCTET3_MIN + (slot / width) as u8;
    let d = OCTET4_MIN + (slot % width) as u8;
    format!("127.0.{c}.{d}")
}

fn deterministic_start_index(profile_id: &str) -> usize {
    let hash = Sha256::digest(profile_id.as_bytes());
    let seed = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) as usize;
    seed % POOL_SIZE
}

pub fn load_rdp_loopback_map_on(conn: &Connection, strict: bool) -> AppResult<BTreeMap<String, String>> {
    let raw: Option<String> = conn
        .query_row("SELECT value FROM app_meta WHERE key = ?1", params![RDP_LOOPBACK_META_KEY], |r| r.get(0))
        .optional()?;
    let Some(json_str) = raw.filter(|s| !s.trim().is_empty()) else {
        return Ok(BTreeMap::new());
    };
    let parsed: BTreeMap<String, String> = match serde_json::from_str(&json_str) {
        Ok(m) => m,
        Err(e) if strict => {
            return Err(AppError::internal(format!(
                "Stored RDP loopback allocation metadata is malformed and was preserved without overwriting: {e}"
            )));
        }
        Err(_) => return Ok(BTreeMap::new()),
    };
    Ok(parsed
        .into_iter()
        .filter(|(k, v)| !k.trim().is_empty() && is_dedicated_loopback_ip(v))
        .collect())
}

pub fn load_rdp_loopback_map(db_path: &Path) -> AppResult<BTreeMap<String, String>> {
    let conn = open_hardened_connection(db_path)?;
    load_rdp_loopback_map_on(&conn, false)
}

fn save_rdp_loopback_map_on(conn: &Connection, map: &BTreeMap<String, String>) -> AppResult<()> {
    let encoded = serde_json::to_string(map).map_err(|e| AppError::internal(e.to_string()))?;
    conn.execute(
        "INSERT INTO app_meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![RDP_LOOPBACK_META_KEY, encoded],
    )?;
    Ok(())
}

/// Allocates (or preserves existing/preferred) collision-free `127.0.x.y` loopback IP on an open transaction.
pub fn get_or_allocate_rdp_loopback_on(
    conn: &Connection,
    profile_id: &str,
    preferred_ip: Option<&str>,
) -> AppResult<String> {
    let clean_id = profile_id.trim();
    if clean_id.is_empty() {
        return Err(AppError::bad_request("invalidRdpId", "RDP profile ID is required."));
    }
    let mut map = load_rdp_loopback_map_on(conn, true)?;
    if let Some(existing) = map.get(clean_id) {
        if is_dedicated_loopback_ip(existing) {
            return Ok(existing.clone());
        }
    }
    let used: HashSet<String> = map
        .iter()
        .filter(|(k, _)| k.as_str() != clean_id)
        .map(|(_, v)| v.clone())
        .collect();
    if let Some(pref) = preferred_ip.map(str::trim).filter(|ip| is_dedicated_loopback_ip(ip)) {
        if !used.contains(pref) {
            map.insert(clean_id.to_string(), pref.to_string());
            save_rdp_loopback_map_on(conn, &map)?;
            return Ok(pref.to_string());
        }
    }
    let start = deterministic_start_index(clean_id);
    for offset in 0..POOL_SIZE {
        let candidate = pool_index_to_ip(start + offset);
        if !used.contains(&candidate) {
            map.insert(clean_id.to_string(), candidate.clone());
            save_rdp_loopback_map_on(conn, &map)?;
            return Ok(candidate);
        }
    }
    Err(AppError::conflict(
        "loopbackPoolExhausted",
        "No free dedicated loopback IP remains in 127.0.2.1 - 127.0.254.254.",
    ))
}

pub fn clear_rdp_loopback_on(conn: &Connection, profile_id: &str) -> AppResult<()> {
    let mut map = load_rdp_loopback_map_on(conn, true)?;
    if map.remove(profile_id.trim()).is_some() {
        save_rdp_loopback_map_on(conn, &map)?;
    }
    Ok(())
}

pub fn set_rdp_loopback_preference_on(
    conn: &Connection,
    profile_id: &str,
    enabled: bool,
    preferred_ip: Option<&str>,
) -> AppResult<Option<String>> {
    if enabled {
        get_or_allocate_rdp_loopback_on(conn, profile_id, preferred_ip).map(Some)
    } else {
        clear_rdp_loopback_on(conn, profile_id)?;
        Ok(None)
    }
}

pub fn get_or_allocate_rdp_loopback(db_path: &Path, profile_id: &str) -> AppResult<String> {
    let mut conn = open_hardened_connection(db_path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let ip = get_or_allocate_rdp_loopback_on(&tx, profile_id, None)?;
    tx.commit()?;
    Ok(ip)
}

pub fn clear_rdp_loopback(db_path: &Path, profile_id: &str) -> AppResult<()> {
    let mut conn = open_hardened_connection(db_path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    clear_rdp_loopback_on(&tx, profile_id)?;
    tx.commit()?;
    Ok(())
}

/// Detects other saved SSH-tunneled RDP profiles that bind the exact same `(bind_ip, local_port)`.
pub fn find_local_port_conflicts(
    profiles: &[RdpProfile],
    candidate_id: Option<&str>,
    bind_ip: &str,
    local_port: u16,
) -> Vec<String> {
    if local_port == 0 {
        return Vec::new();
    }
    let target_bind = bind_ip.trim();
    profiles
        .iter()
        .filter(|p| {
            p.bastion_server_id.is_some()
                && p.local_port == local_port
                && candidate_id.is_none_or(|cid| p.id != cid)
                && p.dedicated_loopback_ip.as_deref().unwrap_or("127.0.0.1") == target_bind
        })
        .map(|p| p.name.clone())
        .collect()
}

/// Strictly validates a host or bare IPv4 before constructing a `TERMSRV/<host>` lookup target in Rust.
pub fn validate_termsrv_host(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || trimmed.contains(':')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('[')
        || trimmed.contains(']')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || !trimmed.chars().any(|c| c.is_ascii_alphanumeric())
        || !is_valid_host(trimmed)
    {
        return Err(AppError::bad_request(
            "invalidCredmanTarget",
            "Enter a valid hostname or IPv4 address without a port or path for TERMSRV credential lookup.",
        ));
    }
    Ok(trimmed.to_string())
}

/// Read-only inspection of Windows Credential Manager for `TERMSRV/<host>`.
/// Strictly probes `TERMSRV/...` targets only, never reads `CredentialBlob`, and frees via RAII `Drop`.
pub fn inspect_termsrv_credential(
    host_or_ip: &str,
    port_hint: Option<u16>,
    conflicting_profiles: Vec<String>,
) -> AppResult<CredmanInspectResult> {
    let clean_host = validate_termsrv_host(host_or_ip)?;
    let target = format!("TERMSRV/{clean_host}");
    let port_target = port_hint
        .filter(|&p| p > 0)
        .map(|p| format!("TERMSRV/{clean_host}:{p}"));

    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Credentials::{CRED_TYPE_DOMAIN_PASSWORD, CRED_TYPE_GENERIC};
        let domain_hit = read_cred_metadata_only(&target, CRED_TYPE_DOMAIN_PASSWORD, true);
        let wrong_generic = read_cred_metadata_only(&target, CRED_TYPE_GENERIC, false).is_some();
        let mistargeted_port = port_target
            .as_deref()
            .is_some_and(|pt| read_cred_metadata_only(pt, CRED_TYPE_DOMAIN_PASSWORD, false).is_some());
        Ok(CredmanInspectResult {
            target,
            exists: domain_hit.is_some(),
            username: domain_hit.flatten(),
            wrong_credential_type_generic: wrong_generic,
            mistargeted_with_port: mistargeted_port,
            port_target_checked: port_target,
            conflicting_profiles,
            platform_supported: true,
        })
    }
    #[cfg(not(windows))]
    {
        Ok(CredmanInspectResult {
            target,
            exists: false,
            username: None,
            wrong_credential_type_generic: false,
            mistargeted_with_port: false,
            port_target_checked: port_target,
            conflicting_profiles,
            platform_supported: false,
        })
    }
}

#[cfg(windows)]
struct CredPtrGuard(*mut windows_sys::Win32::Security::Credentials::CREDENTIALW);

#[cfg(windows)]
impl Drop for CredPtrGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `CredReadW` and has not been freed yet.
            unsafe {
                windows_sys::Win32::Security::Credentials::CredFree(self.0 as *const core::ffi::c_void);
            }
        }
    }
}

/// Calls Win32 `CredReadW`, optionally reads only non-secret `UserName`, and frees via `CredPtrGuard`.
/// `CredentialBlob` and `CredentialBlobSize` are never accessed.
#[cfg(windows)]
fn read_cred_metadata_only(target_name: &str, cred_type: u32, read_username: bool) -> Option<Option<String>> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::Credentials::{CredReadW, CREDENTIALW, CRED_MAX_USERNAME_LENGTH};

    let wide: Vec<u16> = OsStr::new(target_name).encode_wide().chain(Some(0)).collect();
    let mut ptr: *mut CREDENTIALW = std::ptr::null_mut();
    // SAFETY: `wide` is null-terminated UTF-16 and `ptr` receives an OS-allocated `CREDENTIALW`.
    let ok = unsafe { CredReadW(wide.as_ptr(), cred_type, 0, &mut ptr) };
    if ok == 0 || ptr.is_null() {
        return None;
    }
    let guard = CredPtrGuard(ptr);
    if !read_username {
        return Some(None);
    }
    let max_len = CRED_MAX_USERNAME_LENGTH as usize;
    // SAFETY: `guard.0` stays valid until `guard` drops; we read only the null-terminated `UserName` PWSTR.
    let username = unsafe {
        let user_ptr = (*guard.0).UserName;
        if user_ptr.is_null() {
            None
        } else {
            let mut len = 0usize;
            while len < max_len && *user_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(user_ptr, len);
            let s = String::from_utf16_lossy(slice).trim().to_string();
            if s.is_empty() { None } else { Some(s) }
        }
    };
    Some(username)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Store;

    #[test]
    fn dedicated_loopback_validation_and_allocation_are_deterministic_and_unique() {
        assert!(!is_dedicated_loopback_ip("127.0.0.1"));
        assert!(!is_dedicated_loopback_ip("127.0.1.5"));
        assert!(!is_dedicated_loopback_ip("127.0.2.0"));
        assert!(!is_dedicated_loopback_ip("127.0.2.255"));
        assert!(!is_dedicated_loopback_ip("127.0.255.1"));
        assert!(!is_dedicated_loopback_ip("10.0.0.5"));
        assert!(is_dedicated_loopback_ip("127.0.2.1"));
        assert!(is_dedicated_loopback_ip("127.0.254.254"));
        assert!(is_allowed_tunnel_loopback("127.0.0.1"));
        assert!(is_allowed_tunnel_loopback("127.0.42.19"));
        assert!(!is_allowed_tunnel_loopback("0.0.0.0"));

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let _store = Store::open(&db).unwrap();

        let ip1 = get_or_allocate_rdp_loopback(&db, "prof-alpha").unwrap();
        assert!(is_dedicated_loopback_ip(&ip1));
        assert_eq!(get_or_allocate_rdp_loopback(&db, "prof-alpha").unwrap(), ip1);

        let ip2 = get_or_allocate_rdp_loopback(&db, "prof-beta").unwrap();
        assert!(is_dedicated_loopback_ip(&ip2));
        assert_ne!(ip1, ip2);

        clear_rdp_loopback(&db, "prof-alpha").unwrap();
        assert!(!load_rdp_loopback_map(&db).unwrap().contains_key("prof-alpha"));
    }

    #[test]
    fn termsrv_validator_blocks_ports_brackets_dots_slashes_and_injection() {
        assert_eq!(validate_termsrv_host("45.43.28.55").unwrap(), "45.43.28.55");
        assert_eq!(validate_termsrv_host("127.0.42.19").unwrap(), "127.0.42.19");
        assert_eq!(validate_termsrv_host("win-prod.example.com").unwrap(), "win-prod.example.com");
        assert!(validate_termsrv_host("127.0.0.1:13389").is_err());
        assert!(validate_termsrv_host("[127.0.0.1]").is_err());
        assert!(validate_termsrv_host(".").is_err());
        assert!(validate_termsrv_host("..").is_err());
        assert!(validate_termsrv_host(".example.com").is_err());
        assert!(validate_termsrv_host("example..com").is_err());
        assert!(validate_termsrv_host("TERMSRV/10.0.0.1").is_err());
        assert!(validate_termsrv_host("bad host").is_err());
        assert!(validate_termsrv_host("").is_err());
    }

    #[test]
    fn local_port_conflict_detector_distinguishes_loopback_ips() {
        let base = RdpProfile {
            id: "p1".into(), name: "Win-A".into(), bastion_server_id: Some("srv-1".into()),
            target_host: "127.0.0.1".into(), target_port: 3389, local_port: 13389,
            use_dedicated_loopback: false, dedicated_loopback_ip: None,
            username: None, domain: None, screen_mode: "windowed".into(), width: 1600, height: 900,
            resize_mode: "dynamic".into(), color_depth: 32, scale_factor: 0, auth_level: 2,
            restricted_admin: false, admin_session: false, clipboard: true,
            audio_playback: "off".into(), microphone: false, printers: false, smartcards: false,
            keyboard_hook: "fullscreen".into(), drive_redirection: false,
            experience_profile: "auto".into(), auto_reconnect: false, notes: None,
            identity_profile_id: None, created_at: "".into(), updated_at: "".into(),
        };
        let mut isolated = base.clone();
        isolated.id = "p2".into();
        isolated.name = "Win-B".into();
        isolated.use_dedicated_loopback = true;
        isolated.dedicated_loopback_ip = Some("127.0.12.34".into());

        let profiles = vec![base, isolated];
        assert_eq!(find_local_port_conflicts(&profiles, Some("p3"), "127.0.0.1", 13389), vec!["Win-A"]);
        assert!(find_local_port_conflicts(&profiles, Some("p3"), "127.0.99.1", 13389).is_empty());
        assert!(find_local_port_conflicts(&profiles, Some("p1"), "127.0.0.1", 13389).is_empty());
    }

    #[test]
    fn corrupt_meta_json_is_preserved_on_mutation_and_inspect_missing_is_clean() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let _store = Store::open(&db).unwrap();
        crate::storage_v3::set_meta_string(&db, RDP_LOOPBACK_META_KEY, "{not-valid-json").unwrap();
        assert!(get_or_allocate_rdp_loopback(&db, "prof-x").is_err());

        let res = inspect_termsrv_credential("127.0.254.253", Some(13389), vec![]).unwrap();
        assert_eq!(res.target, "TERMSRV/127.0.254.253");
        assert!(!res.exists);
        assert!(!res.wrong_credential_type_generic);
        assert!(!res.mistargeted_with_port);
        assert_eq!(res.port_target_checked.as_deref(), Some("TERMSRV/127.0.254.253:13389"));
    }
}
