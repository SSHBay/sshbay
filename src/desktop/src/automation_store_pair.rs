//! Single-use 60-second pairing session state and attempt accounting for `AutomationStore`.
//! Enforces strict 5-attempt lockout across concurrent connections without slug enumeration oracles.

use crate::acl::{check_regular_file, ensure_private_file, write_atomic};
use crate::automation_types::{AutomationScope, ClientKind, PendingPairingView};
use crate::error::{AppError, AppResult};
use chrono::Utc;
use std::path::Path;
use std::time::Instant;
use zeroize::Zeroizing;

pub(crate) const PAIRING_TTL_SECS: u64 = 60;
pub(crate) const PAIRING_MAX_ATTEMPTS: u8 = 5;

fn backup_corrupt_file(path: &Path) {
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".corrupt-{ts}"));
    let _ = std::fs::rename(path, path.with_file_name(name));
}

pub(crate) fn load_json_or_quarantine<T: for<'de> serde::Deserialize<'de> + Default>(
    path: &Path,
    warnings: &mut Vec<String>,
) -> T {
    if check_regular_file(path).is_err() || !path.is_file() {
        return T::default();
    }
    if let Err(e) = ensure_private_file(path) {
        warnings.push(format!("Could not verify private ACL on {}: {}", path.display(), e.message));
        return T::default();
    }
    match std::fs::read_to_string(path) {
        Ok(raw) => match serde_json::from_str::<T>(&raw) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[automation] corrupt {}: {e}; backing up before reset", path.display());
                backup_corrupt_file(path);
                warnings.push(format!("Corrupt {} was backed up and reset.", path.file_name().unwrap_or_default().to_string_lossy()));
                T::default()
            }
        },
        Err(e) => {
            warnings.push(format!("Could not read {}: {e}", path.display()));
            T::default()
        }
    }
}

pub(crate) fn save_private_json<T: serde::Serialize>(path: &Path, val: &T) -> AppResult<()> {
    let bytes = serde_json::to_vec_pretty(val)
        .map_err(|e| AppError::internal(format!("Could not serialize automation state: {e}")))?;
    write_atomic(path, &bytes)?;
    ensure_private_file(path)?;
    Ok(())
}

#[derive(Clone)]
pub struct PendingPairing {
    pub pairing_id: String,
    pub client_kind: ClientKind,
    pub client_slug: String,
    pub label: String,
    pub scopes: Vec<AutomationScope>,
    pub allowed_asset_ids: Vec<String>,
    pub allowed_tags: Vec<String>,
    pub require_session_prompt: bool,
    pub rate_limit_per_min: u32,
    pub pairing_key: Zeroizing<[u8; 32]>,
    pub expires_at_instant: Instant,
    pub expires_at_rfc3339: String,
    /// Total pairing attempts started (including mismatches and in-flight challenges), capped at 5.
    pub attempts_used: u8,
}

impl PendingPairing {
    pub fn to_view(&self) -> PendingPairingView {
        PendingPairingView {
            pairing_id: self.pairing_id.clone(),
            client_kind: self.client_kind,
            client_slug: self.client_slug.clone(),
            label: self.label.clone(),
            scopes: self.scopes.clone(),
            require_session_prompt: self.require_session_prompt,
            expires_at: self.expires_at_rfc3339.clone(),
            remaining_attempts: PAIRING_MAX_ATTEMPTS.saturating_sub(self.attempts_used),
        }
    }
}
