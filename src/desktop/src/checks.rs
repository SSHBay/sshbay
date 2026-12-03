//! Operator-enrolled HTTPS health checks and declared recovery evidence.
//! Blocks private/loopback/link-local IP targets to prevent SSRF.

use crate::error::{AppError, AppResult};
use crate::storage::Store;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthEndpoint {
    pub id: String,
    pub name: String,
    pub url: String,
    pub workload_id: Option<String>,
    pub expected_status: u16,
    pub timeout_ms: u64,
    pub last_outcome: Option<String>,
    pub last_status_code: Option<u16>,
    pub last_duration_ms: Option<u64>,
    pub last_checked_at: Option<String>,
    pub last_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryAttestation {
    pub id: String,
    pub workload_id: String,
    pub coverage: String,
    pub artifact_reference: String,
    pub backup_at: String,
    pub restore_test_result: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerChecksDoc {
    pub revision: i64,
    pub endpoints: Vec<HealthEndpoint>,
    pub recovery: Vec<RecoveryAttestation>,
}

pub fn read_checks(store: &Store, server_id: &str) -> AppResult<ServerChecksDoc> {
    let _ = store.get_server(server_id)?;
    match store.read_checks_json(server_id)? {
        Some(raw) => serde_json::from_str(&raw).map_err(|_| AppError::internal("Invalid checks document.")),
        None => Ok(ServerChecksDoc::default()),
    }
}

pub fn add_endpoint(
    store: &Store,
    server_id: &str,
    name: &str,
    url: &str,
    workload_id: Option<String>,
    expected_status: u16,
    timeout_ms: u64,
) -> AppResult<ServerChecksDoc> {
    let name = name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(AppError::bad_request("invalidEndpoint", "Enter a check name between 1 and 80 characters."));
    }
    validate_public_https_url(url)?;
    if !(200..=299).contains(&expected_status) {
        return Err(AppError::bad_request("invalidEndpoint", "Expected HTTP status must be 200-299."));
    }
    let mut doc = read_checks(store, server_id)?;
    if doc.endpoints.len() >= 8 {
        return Err(AppError::conflict("endpointLimit", "Up to 8 health endpoints per server are allowed."));
    }
    doc.endpoints.push(HealthEndpoint {
        id: Uuid::new_v4().to_string(),
        name: name.to_string(),
        url: url.trim().to_string(),
        workload_id,
        expected_status,
        timeout_ms: timeout_ms.clamp(500, 5000),
        last_outcome: None,
        last_status_code: None,
        last_duration_ms: None,
        last_checked_at: None,
        last_detail: None,
    });
    doc.revision += 1;
    let payload = serde_json::to_string(&doc).map_err(|e| AppError::internal(e.to_string()))?;
    store.save_checks_json(server_id, &payload)?;
    Ok(doc)
}

pub fn remove_endpoint(store: &Store, server_id: &str, endpoint_id: &str) -> AppResult<ServerChecksDoc> {
    let mut doc = read_checks(store, server_id)?;
    doc.endpoints.retain(|e| e.id != endpoint_id);
    doc.revision += 1;
    let payload = serde_json::to_string(&doc).map_err(|e| AppError::internal(e.to_string()))?;
    store.save_checks_json(server_id, &payload)?;
    Ok(doc)
}

fn clean_field(value: &str, field: &str, max: usize) -> AppResult<String> {
    let v = value.trim();
    if v.is_empty() || v.chars().count() > max || v.chars().any(char::is_control) {
        return Err(AppError::bad_request(
            "invalidRecovery",
            format!("Enter {field} (1-{max} characters, no control characters)."),
        ));
    }
    Ok(v.to_string())
}

pub fn save_recovery(
    store: &Store,
    server_id: &str,
    recovery: Vec<RecoveryAttestation>,
) -> AppResult<ServerChecksDoc> {
    if recovery.len() > 8 {
        return Err(AppError::bad_request("invalidRecovery", "Up to 8 recovery entries are allowed."));
    }
    let mut cleaned = Vec::with_capacity(recovery.len());
    for entry in recovery {
        if !matches!(entry.restore_test_result.as_str(), "notTested" | "passed" | "failed") {
            return Err(AppError::bad_request(
                "invalidRecovery",
                "Restore drill result must be notTested, passed or failed.",
            ));
        }
        let backup_at: String = entry.backup_at.trim().chars().filter(|c| !c.is_control()).take(40).collect();
        cleaned.push(RecoveryAttestation {
            id: if entry.id.trim().is_empty() { Uuid::new_v4().to_string() } else { entry.id.trim().to_string() },
            workload_id: clean_field(&entry.workload_id, "a workload or scope", 120)?,
            coverage: clean_field(&entry.coverage, "the backup coverage", 160)?,
            artifact_reference: clean_field(&entry.artifact_reference, "an artifact reference", 200)?,
            backup_at: if backup_at.is_empty() { Utc::now().format("%Y-%m-%d").to_string() } else { backup_at },
            restore_test_result: entry.restore_test_result,
        });
    }
    let mut doc = read_checks(store, server_id)?;
    doc.recovery = cleaned;
    doc.revision += 1;
    let payload = serde_json::to_string(&doc).map_err(|e| AppError::internal(e.to_string()))?;
    store.save_checks_json(server_id, &payload)?;
    Ok(doc)
}

pub async fn run_all_checks(store: &Store, server_id: &str) -> AppResult<ServerChecksDoc> {
    run_all_checks_with(store, server_id, |url, timeout_ms| async move {
        let (host, resolved) = resolve_and_validate_public_https(&url).await?;
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());
        if let Some(addr) = resolved {
            builder = builder.resolve(&host, addr);
        }
        let client = builder
            .build()
            .map_err(|e| AppError::internal(format!("HTTP client error: {e}")))?;
        let resp = client
            .get(&url)
            .timeout(Duration::from_millis(timeout_ms))
            .send()
            .await
            .map_err(|e| AppError::unavailable("probeFailed", format!("Probe error: {}", e.without_url())))?;
        Ok(resp.status().as_u16())
    })
    .await
}

/// CollectorFence Site 4: captures `(asset_id, identity_epoch, server_generation, checks_revision)`
/// before probing and persists results atomically only when all four still match live storage.
pub async fn run_all_checks_with<F, Fut>(
    store: &Store,
    server_id: &str,
    mut probe_fn: F,
) -> AppResult<ServerChecksDoc>
where
    F: FnMut(String, u64) -> Fut,
    Fut: std::future::Future<Output = AppResult<u16>>,
{
    let fence = crate::collector_fence::capture_ssh_collector_fence(store.db_path(), server_id, 0)?;
    let mut doc = read_checks(store, server_id)?;
    let pre_checks_rev = doc.revision;

    for ep in &mut doc.endpoints {
        let started = Instant::now();
        let check_res = probe_fn(ep.url.clone(), ep.timeout_ms).await;
        let elapsed = started.elapsed().as_millis() as u64;
        ep.last_duration_ms = Some(elapsed);
        ep.last_checked_at = Some(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
        match check_res {
            Ok(code) => {
                ep.last_status_code = Some(code);
                if code == ep.expected_status {
                    ep.last_outcome = Some("passed".into());
                    ep.last_detail = Some(format!("HTTP {code} in {elapsed} ms"));
                } else {
                    ep.last_outcome = Some("failed".into());
                    ep.last_detail = Some(format!("Expected HTTP {}, got {code}", ep.expected_status));
                }
            }
            Err(err) => {
                ep.last_status_code = None;
                ep.last_outcome = Some("failed".into());
                ep.last_detail = Some(err.message);
            }
        }
    }
    let mut latest = read_checks(store, server_id)?;
    for ep in &mut latest.endpoints {
        if let Some(probed) = doc.endpoints.iter().find(|p| p.id == ep.id && p.url == ep.url) {
            ep.last_duration_ms = probed.last_duration_ms;
            ep.last_checked_at = probed.last_checked_at.clone();
            ep.last_status_code = probed.last_status_code;
            ep.last_outcome = probed.last_outcome.clone();
            ep.last_detail = probed.last_detail.clone();
        }
    }
    latest.revision += 1;
    let payload = serde_json::to_string(&latest).map_err(|e| AppError::internal(e.to_string()))?;
    let persisted = crate::collector_fence::save_checks_json_fenced(
        store.db_path(),
        server_id,
        &fence.asset_id,
        fence.identity_epoch,
        fence.profile_generation.unwrap_or(1),
        Some(pre_checks_rev),
        &payload,
    )?;
    if !persisted {
        return read_checks(store, server_id);
    }
    Ok(latest)
}

pub fn validate_public_https_url(raw: &str) -> AppResult<()> {
    let _ = parse_url_host_static(raw)?;
    Ok(())
}

pub async fn resolve_and_validate_public_https(raw: &str) -> AppResult<(String, Option<std::net::SocketAddr>)> {
    let (host, port, is_ip) = parse_url_host_static(raw)?;
    if is_ip {
        return Ok((host, None));
    }
    let addrs = tokio::time::timeout(
        Duration::from_millis(2500),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| AppError::unavailable("probeFailed", "DNS lookup timed out for endpoint hostname."))?
    .map_err(|_| AppError::unavailable("probeFailed", "Could not resolve endpoint hostname."))?;
    let list: Vec<std::net::SocketAddr> = addrs.collect();
    if list.is_empty() {
        return Err(AppError::unavailable("probeFailed", "Hostname did not resolve to any IP address."));
    }
    for addr in &list {
        if is_non_public_ip(addr.ip()) {
            return Err(AppError::forbidden("privateEndpointDenied", "Hostname resolves to a private or loopback IP."));
        }
    }
    Ok((host, Some(list[0])))
}

fn parse_url_host_static(raw: &str) -> AppResult<(String, u16, bool)> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|_| AppError::bad_request("invalidEndpointOrigin", "Enter a valid HTTPS URL."))?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return Err(AppError::bad_request(
            "invalidEndpointOrigin",
            "Only canonical public HTTPS URLs without embedded credentials are permitted.",
        ));
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let raw_host = url
        .host_str()
        .ok_or_else(|| AppError::bad_request("invalidEndpointHost", "Missing hostname."))?;
    if raw_host.ends_with('.') {
        return Err(AppError::bad_request(
            "invalidEndpointHost",
            "Trailing dots in URL hostnames are not supported.",
        ));
    }
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err(AppError::forbidden("privateEndpointDenied", "Private or loopback IP destinations are denied."));
        }
        return Ok((host.to_string(), port, true));
    }
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".local") || host.ends_with(".internal") {
        return Err(AppError::forbidden("privateEndpointDenied", "Private or loopback destinations are denied."));
    }
    Ok((host.to_string(), port, false))
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(mapped));
            }
            if let Some(compat) = v6.to_ipv4() {
                return is_non_public_ip(IpAddr::V4(compat));
            }
            let s = v6.segments();
            if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0 {
                let embedded = std::net::Ipv4Addr::from(((s[6] as u32) << 16) | (s[7] as u32));
                return is_non_public_ip(IpAddr::V4(embedded));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || s[0] == 0x2002
                || (s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0db8))
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || (s[0] == 0x0064 && s[1] == 0xff9b && (s[2] == 0 || s[2] == 1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_https_url_guard_blocks_ssrf() {
        assert!(validate_public_https_url("http://example.com").is_err());
        assert!(validate_public_https_url("https://127.0.0.1/health").is_err());
        assert!(validate_public_https_url("https://10.0.0.1/health").is_err());
        assert!(validate_public_https_url("https://169.254.169.254/latest").is_err());
        assert!(validate_public_https_url("https://[::1]/health").is_err());
        assert!(validate_public_https_url("https://[fd00::1]/health").is_err());
        assert!(validate_public_https_url("https://[fe80::1]/health").is_err());
        assert!(validate_public_https_url("https://[::ffff:127.0.0.1]/health").is_err());
        assert!(validate_public_https_url("https://[::ffff:0:127.0.0.1]/health").is_err());
        assert!(validate_public_https_url("https://[2001:db8::1]/health").is_err());
        assert!(validate_public_https_url("https://[100::1]/health").is_err());
        assert!(validate_public_https_url("https://example.com./health").is_err());
        assert!(validate_public_https_url("https://user:pass@example.com").is_err());
    }

    fn entry(id: &str, result: &str) -> RecoveryAttestation {
        RecoveryAttestation {
            id: id.into(),
            workload_id: " docker.service ".into(),
            coverage: "Daily snapshot".into(),
            artifact_reference: "s3://prod/2026-11-26".into(),
            backup_at: String::new(),
            restore_test_result: result.into(),
        }
    }

    #[test]
    fn save_recovery_validates_assigns_ids_and_limits_entries() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("control.sqlite3")).unwrap();
        let sid = store.add_server("Primary VPS", "prod-web-01").unwrap().id;

        let doc = save_recovery(&store, &sid, vec![entry("", "passed"), entry("keep-1", "notTested")]).unwrap();
        assert_eq!(doc.recovery.len(), 2);
        assert_eq!(doc.recovery[0].workload_id, "docker.service");
        assert_eq!(doc.recovery[0].id.len(), 36);
        assert_eq!(doc.recovery[1].id, "keep-1");
        assert_eq!(doc.recovery[0].backup_at.len(), 10);
        assert_eq!(read_checks(&store, &sid).unwrap().recovery.len(), 2);

        assert!(save_recovery(&store, &sid, vec![entry("", "great")]).is_err());
        let mut blank = entry("", "passed");
        blank.coverage = "  ".into();
        assert!(save_recovery(&store, &sid, vec![blank]).is_err());
        assert!(save_recovery(&store, &sid, (0..9).map(|_| entry("", "passed")).collect()).is_err());
        assert_eq!(read_checks(&store, &sid).unwrap().recovery.len(), 2);
    }
}
