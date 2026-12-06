//! Shared file-transfer types, protocol preferences, conflict policies, EMA speed/ETA,
//! and async token-bucket bandwidth throttling (`FUT-03` / `ADR-010`).

use crate::error::{AppError, AppResult};
use crate::ssh_auth::TransferProtocolPref;
use crate::storage_v3::open_hardened_connection;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

pub const META_TRANSFER_SETTINGS: &str = "transfer_settings_v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelReason {
    UserCancel,
    LockInterrupt,
}

#[derive(Debug, Clone)]
pub struct TransferRetrySpec {
    pub server_id: String,
    pub direction: String,
    pub local_path: String,
    pub remote_path: String,
    pub protocol: TransferProtocol,
    pub conflict_policy: ConflictPolicy,
    pub preserve_timestamps: bool,
    pub is_bytes_upload: bool,
}

#[derive(Debug, Default)]
pub struct FinishUpdate {
    pub bytes: Option<u64>,
    pub total: Option<u64>,
    pub sha256: Option<String>,
    pub error_code: Option<String>,
    pub error: Option<String>,
    pub dest_override: Option<String>,
    pub files_completed: Option<u64>,
    pub files_total: Option<u64>,
    pub symlinks_skipped: Option<u64>,
    pub files_skipped: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransferProtocol {
    #[default]
    AutoSftp,
    SftpOnly,
    ModernScp,
    LegacyScp,
}

impl TransferProtocol {
    pub fn from_pref(pref: TransferProtocolPref) -> Self {
        match pref {
            TransferProtocolPref::AutoSftp => Self::AutoSftp,
            TransferProtocolPref::SftpOnly => Self::SftpOnly,
            TransferProtocolPref::LegacyScp => Self::LegacyScp,
        }
    }

    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim() {
            "autoSftp" => Ok(Self::AutoSftp),
            "sftpOnly" => Ok(Self::SftpOnly),
            "modernScp" => Ok(Self::ModernScp),
            "legacyScp" => Ok(Self::LegacyScp),
            _ => Err(AppError::bad_request(
                "invalidTransferProtocol",
                "Transfer protocol must be autoSftp, sftpOnly, modernScp, or legacyScp.",
            )),
        }
    }

    pub fn effective_label(self) -> &'static str {
        match self {
            Self::AutoSftp | Self::SftpOnly => "sftp",
            Self::ModernScp => "modernScp",
            Self::LegacyScp => "legacyScp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConflictPolicy {
    #[default]
    Ask,
    Overwrite,
    Skip,
    Rename,
}

impl ConflictPolicy {
    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim() {
            "ask" => Ok(Self::Ask),
            "overwrite" => Ok(Self::Overwrite),
            "skip" => Ok(Self::Skip),
            "rename" => Ok(Self::Rename),
            _ => Err(AppError::bad_request(
                "invalidConflictPolicy",
                "Conflict policy must be ask, overwrite, skip, or rename.",
            )),
        }
    }

    pub fn from_flags(overwrite: bool, raw: Option<&str>) -> AppResult<Self> {
        if let Some(r) = raw.map(str::trim).filter(|s| !s.is_empty()) {
            Self::parse(r)
        } else if overwrite {
            Ok(Self::Overwrite)
        } else {
            Ok(Self::Ask)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TransferSettings {
    pub max_concurrent: usize,
    pub max_per_host: usize,
    pub bandwidth_limit_kbps: u64,
    #[serde(default)]
    pub preserve_timestamps: bool,
}

impl Default for TransferSettings {
    fn default() -> Self {
        Self {
            max_concurrent: 4,
            max_per_host: 2,
            bandwidth_limit_kbps: 0,
            preserve_timestamps: false,
        }
    }
}

impl TransferSettings {
    pub fn clamped(self) -> Self {
        let max_concurrent = self.max_concurrent.clamp(1, 8);
        let max_per_host = self.max_per_host.clamp(1, 4).min(max_concurrent);
        let bandwidth_limit_kbps = self.bandwidth_limit_kbps.min(10_000_000);
        Self {
            max_concurrent,
            max_per_host,
            bandwidth_limit_kbps,
            preserve_timestamps: self.preserve_timestamps,
        }
    }
}

pub fn load_transfer_settings(db_path: &Path) -> TransferSettings {
    let Ok(conn) = open_hardened_connection(db_path) else {
        return TransferSettings::default();
    };
    let raw: Option<String> = conn
        .query_row("SELECT value FROM app_meta WHERE key = ?1", params![META_TRANSFER_SETTINGS], |r| r.get(0))
        .optional()
        .ok()
        .flatten();
    raw.and_then(|s| serde_json::from_str::<TransferSettings>(&s).ok())
        .map(TransferSettings::clamped)
        .unwrap_or_default()
}

pub fn save_transfer_settings(db_path: &Path, settings: TransferSettings) -> AppResult<TransferSettings> {
    let clean = settings.clamped();
    let encoded = serde_json::to_string(&clean)
        .map_err(|e| AppError::internal(format!("Failed encoding transfer settings: {e}")))?;
    let conn = open_hardened_connection(db_path)?;
    conn.execute(
        "INSERT OR REPLACE INTO app_meta (key, value) VALUES (?1, ?2)",
        params![META_TRANSFER_SETTINGS, encoded],
    )?;
    Ok(clean)
}

#[derive(Debug, Clone, Default)]
pub struct TransferOptions {
    pub protocol_override: Option<TransferProtocol>,
    pub conflict_policy: ConflictPolicy,
    pub resume: bool,
    pub preserve_timestamps: bool,
}

/// Rolling 3-second exponential moving average speed & ETA estimator.
pub struct SpeedEma {
    started_at: Instant,
    last_sample: Instant,
    base_bytes: u64,
    last_bytes: u64,
    initialized: bool,
    ema_bps: f64,
}

impl SpeedEma {
    pub fn new() -> Self {
        let now = Instant::now();
        Self { started_at: now, last_sample: now, base_bytes: 0, last_bytes: 0, initialized: false, ema_bps: 0.0 }
    }

    pub fn update(&mut self, bytes: u64, total: u64) -> (Option<u64>, Option<u64>) {
        let now = Instant::now();
        if !self.initialized {
            self.initialized = true;
            self.base_bytes = bytes;
            self.last_bytes = bytes;
            self.started_at = now;
            self.last_sample = now;
            return (None, None);
        }
        let dt = now.duration_since(self.last_sample).as_secs_f64();
        if dt >= 0.2 {
            let delta = bytes.saturating_sub(self.last_bytes) as f64;
            let inst = delta / dt;
            let alpha = (dt / 3.0).clamp(0.1, 0.7);
            self.ema_bps = if self.ema_bps <= 0.0 { inst } else { alpha * inst + (1.0 - alpha) * self.ema_bps };
            self.last_sample = now;
            self.last_bytes = bytes;
        }
        let elapsed = now.duration_since(self.started_at).as_secs_f64();
        let moved = bytes.saturating_sub(self.base_bytes);
        if elapsed < 0.5 || moved < 64 * 1024 || self.ema_bps < 1.0 {
            return (None, None);
        }
        let speed = self.ema_bps.round() as u64;
        let eta = if total > bytes && speed > 0 {
            Some((total - bytes).div_ceil(speed))
        } else {
            Some(0)
        };
        (Some(speed), eta)
    }
}

impl Default for SpeedEma {
    fn default() -> Self {
        Self::new()
    }
}

/// Async token-bucket rate limiter shared across concurrent transfer workers.
#[derive(Clone)]
pub struct BandwidthLimiter {
    limit_kbps: Arc<AtomicU64>,
    state: Arc<Mutex<(f64, Instant)>>,
}

impl BandwidthLimiter {
    pub fn new(initial_kbps: u64) -> Self {
        Self {
            limit_kbps: Arc::new(AtomicU64::new(initial_kbps)),
            state: Arc::new(Mutex::new((0.0, Instant::now()))),
        }
    }

    pub fn set_limit_kbps(&self, kbps: u64) {
        self.limit_kbps.store(kbps, Ordering::SeqCst);
    }

    pub fn limit_kbps(&self) -> u64 {
        self.limit_kbps.load(Ordering::SeqCst)
    }

    pub async fn acquire(&self, bytes: usize) {
        let kbps = self.limit_kbps.load(Ordering::Relaxed);
        if kbps == 0 || bytes == 0 {
            return;
        }
        let rate_bps = (kbps as f64) * 1024.0;
        let sleep_dur = {
            let mut guard = self.state.lock().await;
            let now = Instant::now();
            let elapsed = now.duration_since(guard.1).as_secs_f64();
            let cap = rate_bps.max(65_536.0);
            guard.0 = (guard.0 + elapsed * rate_bps).min(cap);
            guard.1 = now;
            guard.0 -= bytes as f64;
            if guard.0 < 0.0 {
                Some(Duration::from_secs_f64((-guard.0 / rate_bps).min(2.0)))
            } else {
                None
            }
        };
        if let Some(d) = sleep_dur {
            tokio::time::sleep(d).await;
        }
    }
}

/// Computes deterministic 8-hex partial suffix from canonical source identity + size + mtime.
pub fn compute_part_suffix(source_id: &str, size: u64, mtime_secs: i64) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(source_id.as_bytes());
    h.update(b"\0");
    h.update(size.to_le_bytes());
    h.update(mtime_secs.to_le_bytes());
    hex::encode(h.finalize())[..8].to_string()
}

pub fn make_part_filename(base_name: &str, suffix: &str) -> String {
    format!(".{base_name}.sshbay-part.{suffix}")
}

/// Allocates a non-clobbering candidate filename like `report (1).txt`.
pub fn numbered_rename_candidate(file_name: &str, index: u32) -> String {
    if let Some((stem, ext)) = file_name.rsplit_once('.') {
        if !stem.is_empty() && !ext.is_empty() {
            return format!("{stem} ({index}).{ext}");
        }
    }
    format!("{file_name} ({index})")
}

/// Persists a valid `ChangeOperation` (`kind = "fileTransfer"`) into SQLite `operations`
/// and emits `"operation-changed"` so Activity views deserialize and render transfers accurately.
pub fn record_transfer_operation_history(
    store: &crate::storage::Store,
    events_tx: &tokio::sync::broadcast::Sender<(String, serde_json::Value)>,
    info: &crate::commander_types::TransferInfo,
) {
    use crate::action_types::{ChangeOperation, OperationEvent};
    let now = chrono::Utc::now().to_rfc3339();
    let op_status = match info.status.as_str() {
        "completed" => "succeeded",
        "cancelled" => "cancelled",
        _ => "failed",
    };
    let proto = info.protocol_used.as_deref().unwrap_or("sftp");
    let detail = if let Some(ref err) = info.error {
        format!("{} ({proto}): {err}", info.direction)
    } else if let Some(ref sha) = info.sha256 {
        format!(
            "{} ({proto}) {} bytes -> {} (SHA-256 {})",
            info.direction,
            info.bytes_transferred,
            info.dest_path,
            &sha[..sha.len().min(12)]
        )
    } else {
        format!("{} ({proto}) {} bytes -> {}", info.direction, info.bytes_transferred, info.dest_path)
    };
    let profile = store.get_server(&info.server_id).ok();
    let target = profile.as_ref().and_then(|p| p.target.as_ref());
    let op = ChangeOperation {
        id: format!("tr-{}", info.transfer_id),
        plan_id: format!("tr-{}", info.transfer_id),
        server_id: info.server_id.clone(),
        generation: profile.as_ref().map(|p| p.generation).unwrap_or(0),
        policy_revision: profile.as_ref().map(|p| p.policy_revision).unwrap_or(0),
        display_name: profile.as_ref().map(|p| p.display_name.clone()).unwrap_or_default(),
        alias: profile.as_ref().map(|p| p.alias.clone()).unwrap_or_default(),
        endpoint: target.map(|t| t.endpoint.clone()).unwrap_or_default(),
        account: target.map(|t| t.account.clone()).unwrap_or_default(),
        host_key: target.map(|t| t.host_key.clone()).unwrap_or_default(),
        kind: "fileTransfer".into(),
        targets: vec![info.dest_path.clone()],
        status: op_status.into(),
        updated_at: now.clone(),
        events: vec![OperationEvent { status: op_status.into(), occurred_at: now, detail }],
    };
    if let Ok(encoded) = serde_json::to_string(&op) {
        let _ = store.save_operation(&op.id, &op.plan_id, &op.server_id, &op.status, &encoded);
        let _ = events_tx.send(("operation-changed".into(), serde_json::json!({ "serverId": info.server_id })));
    }
}
