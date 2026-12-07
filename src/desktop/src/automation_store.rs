//! Private-DACL persistence for local automation settings, DPAPI-encrypted clients,
//! 60-second single-use pairing state, and bounded audit log (`automation-*.json`).
//! Explicitly excluded from Workspace Backups; persists before mutating RAM to prevent divergence.

use crate::automation_crypto::{
    derive_pairing_key, encode_client_token, generate_client_key, generate_pairing_code,
    key_fingerprint,
};
use crate::automation_dpapi::{protect_bytes_b64, unprotect_bytes_b64};
pub(crate) use crate::automation_store_pair::save_private_json;
pub use crate::automation_store_pair::PendingPairing;
use crate::automation_store_pair::{
    load_json_or_quarantine, PAIRING_MAX_ATTEMPTS, PAIRING_TTL_SECS,
};
use crate::automation_types::{
    validate_allowlist, validate_client_label, validate_client_slug, validate_scope_list,
    AutomationAuditEntry, AutomationClientRecord, AutomationClientView, AutomationConfig,
    AutomationScope, ClientKind, IssuedScriptToken, PendingPairingView, StartedPairing,
    MAX_AUDIT_ENTRIES, MAX_AUTOMATION_CLIENTS,
};
use crate::error::{AppError, AppResult};
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

const CONFIG_FILE: &str = "automation-config.json";
const CLIENTS_FILE: &str = "automation-clients.json";
const AUDIT_FILE: &str = "automation-audit.json";
const MAX_TOTAL_CLIENT_RECORDS: usize = 256;
const LAST_USED_FLUSH_SECS: u64 = 60;

pub struct ClientUpdatePatch<'a> {
    pub label: Option<&'a str>,
    pub scopes: Option<&'a [AutomationScope]>,
    pub allowed_asset_ids: Option<&'a [String]>,
    pub allowed_tags: Option<&'a [String]>,
    pub require_session_prompt: Option<bool>,
    pub rate_limit_per_min: Option<u32>,
}

struct StoreInner {
    config: AutomationConfig,
    clients: Vec<AutomationClientRecord>,
    clients_rev: u64,
    persisted_clients_rev: u64,
    audit: Vec<AutomationAuditEntry>,
    audit_rev: u64,
    persisted_audit_rev: u64,
    pending_pairing: Option<PendingPairing>,
    last_clients_touch_flush: Option<Instant>,
    load_warning: Option<String>,
}

pub struct AutomationStore {
    data_dir: PathBuf,
    // Lock order: `clients_io_mu` / `audit_io_mu` always acquired before `inner`.
    clients_io_mu: Mutex<()>,
    audit_io_mu: Mutex<()>,
    inner: Mutex<StoreInner>,
}

fn dpapi_context(client_id: &str) -> String {
    format!("sshbay:automation-client:v1:{client_id}")
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

impl AutomationStore {
    pub fn load(data_dir: PathBuf) -> Self {
        let mut warnings = Vec::new();
        let cfg = load_json_or_quarantine::<AutomationConfig>(&data_dir.join(CONFIG_FILE), &mut warnings).clamped();
        let clients = load_json_or_quarantine(&data_dir.join(CLIENTS_FILE), &mut warnings);
        let audit = load_json_or_quarantine(&data_dir.join(AUDIT_FILE), &mut warnings);
        let load_warning = (!warnings.is_empty()).then(|| warnings.join(" "));
        Self {
            data_dir,
            clients_io_mu: Mutex::new(()),
            audit_io_mu: Mutex::new(()),
            inner: Mutex::new(StoreInner {
                config: cfg, clients, clients_rev: 0, persisted_clients_rev: 0,
                audit, audit_rev: 0, persisted_audit_rev: 0,
                pending_pairing: None, last_clients_touch_flush: None, load_warning,
            }),
        }
    }

    pub fn load_warning(&self) -> Option<String> {
        self.inner.lock().unwrap().load_warning.clone()
    }

    pub fn config(&self) -> AutomationConfig {
        self.inner.lock().unwrap().config.clone()
    }

    pub fn set_config(&self, mut next: AutomationConfig) -> AppResult<AutomationConfig> {
        next = next.clamped();
        next.updated_at = now_rfc3339();
        let mut guard = self.inner.lock().unwrap();
        save_private_json(&self.data_dir.join(CONFIG_FILE), &next)?;
        guard.config = next.clone();
        Ok(next)
    }

    pub fn list_clients(&self) -> Vec<AutomationClientView> {
        let now = now_rfc3339();
        self.inner.lock().unwrap().clients.iter().map(|c| c.to_view(&now)).collect()
    }

    pub fn active_client_count(&self) -> usize {
        let now = now_rfc3339();
        self.inner.lock().unwrap().clients.iter().filter(|c| c.is_active_at(&now)).count()
    }

    /// Searches active records first so an expired non-revoked record can never shadow a newer active slug.
    pub fn find_active_client_with_key(
        &self,
        kind: ClientKind,
        slug: &str,
    ) -> AppResult<(AutomationClientRecord, Zeroizing<[u8; 32]>)> {
        let clean_slug = validate_client_slug(slug)?;
        let now = now_rfc3339();
        let record = {
            let guard = self.inner.lock().unwrap();
            if let Some(active) = guard
                .clients
                .iter()
                .find(|c| c.kind == kind && c.slug == clean_slug && c.is_active_at(&now))
            {
                active.clone()
            } else if guard
                .clients
                .iter()
                .any(|c| c.kind == kind && c.slug == clean_slug && c.revoked_at.is_none())
            {
                return Err(AppError::new(
                    401,
                    "clientExpired",
                    "This automation client credential has expired.",
                ));
            } else {
                return Err(AppError::new(
                    401,
                    "authFailed",
                    "Unknown or revoked automation client.",
                ));
            }
        };
        let plain = unprotect_bytes_b64(&record.secret_dpapi_b64, &dpapi_context(&record.id))?;
        if plain.len() != 32 {
            return Err(AppError::forbidden("dpapiCorrupt", "Decrypted client key has invalid length."));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&plain);
        Ok((record, key))
    }

    pub fn get_client_by_id(&self, client_id: &str) -> Option<AutomationClientRecord> {
        self.inner.lock().unwrap().clients.iter().find(|c| c.id == client_id).cloned()
    }

    /// Updates `last_used_at` in memory; returns `true` when an async disk flush is due.
    pub fn touch_last_used(&self, client_id: &str) -> bool {
        let now_str = now_rfc3339();
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap();
        let Some(c) = guard.clients.iter_mut().find(|c| c.id == client_id) else { return false; };
        c.last_used_at = Some(now_str);
        guard.clients_rev += 1;
        if guard.last_clients_touch_flush.is_none_or(|p| now.duration_since(p) >= Duration::from_secs(LAST_USED_FLUSH_SECS)) {
            guard.last_clients_touch_flush = Some(now);
            true
        } else {
            false
        }
    }

    pub fn persist_clients_if_dirty(&self) -> AppResult<()> {
        let _io = self.clients_io_mu.lock().unwrap();
        let (rev, snap) = {
            let guard = self.inner.lock().unwrap();
            if guard.clients_rev <= guard.persisted_clients_rev { return Ok(()); }
            (guard.clients_rev, guard.clients.clone())
        };
        save_private_json(&self.data_dir.join(CLIENTS_FILE), &snap)?;
        let mut guard = self.inner.lock().unwrap();
        if rev > guard.persisted_clients_rev { guard.persisted_clients_rev = rev; }
        Ok(())
    }

    pub fn pending_pairing_view(&self) -> Option<PendingPairingView> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(ref p) = guard.pending_pairing {
            if Instant::now() >= p.expires_at_instant || p.attempts_used >= PAIRING_MAX_ATTEMPTS {
                guard.pending_pairing = None;
                return None;
            }
            return Some(p.to_view());
        }
        None
    }

    fn check_client_capacity_and_slug(clients: &[AutomationClientRecord], kind: ClientKind, slug: &str, now: &str) -> AppResult<()> {
        if clients.iter().filter(|c| c.is_active_at(now)).count() >= MAX_AUTOMATION_CLIENTS {
            return Err(AppError::conflict("clientLimit", format!("Up to {MAX_AUTOMATION_CLIENTS} active automation clients are allowed.")));
        }
        if clients.iter().any(|c| c.kind == kind && c.slug == slug && c.is_active_at(now)) {
            return Err(AppError::conflict("duplicateClientSlug", format!("An active {} client named '{slug}' already exists. Revoke it first.", kind.as_str())));
        }
        Ok(())
    }

    fn prune_old_inactive_records(clients: &mut Vec<AutomationClientRecord>, now: &str) {
        while clients.len() >= MAX_TOTAL_CLIENT_RECORDS {
            if let Some(pos) = clients.iter().position(|c| !c.is_active_at(now)) {
                clients.remove(pos);
            } else {
                break;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_pairing(
        &self,
        kind: ClientKind,
        slug: &str,
        label: &str,
        scopes: &[AutomationScope],
        allowed_asset_ids: &[String],
        allowed_tags: &[String],
        require_session_prompt: Option<bool>,
        rate_limit_per_min: Option<u32>,
    ) -> AppResult<StartedPairing> {
        let clean_slug = validate_client_slug(slug)?;
        let clean_label = validate_client_label(label)?;
        let clean_scopes = validate_scope_list(kind, scopes)?;
        let clean_assets = validate_allowlist(allowed_asset_ids, "asset ID")?;
        let clean_tags = validate_allowlist(allowed_tags, "tag")?;
        let mut guard = self.inner.lock().unwrap();
        let now = now_rfc3339();
        Self::check_client_capacity_and_slug(&guard.clients, kind, &clean_slug, &now)?;
        let code = generate_pairing_code();
        let pairing_key = derive_pairing_key(&code);
        let rate_limit = rate_limit_per_min.unwrap_or(guard.config.default_rate_limit_per_min).clamp(5, 300);
        let prompt = kind == ClientKind::Mcp && require_session_prompt.unwrap_or(true);
        let expires_at_rfc3339 = (Utc::now() + ChronoDuration::seconds(PAIRING_TTL_SECS as i64)).to_rfc3339_opts(SecondsFormat::Secs, true);
        let pending = PendingPairing {
            pairing_id: Uuid::new_v4().to_string(),
            client_kind: kind,
            client_slug: clean_slug,
            label: clean_label,
            scopes: clean_scopes,
            allowed_asset_ids: clean_assets,
            allowed_tags: clean_tags,
            require_session_prompt: prompt,
            rate_limit_per_min: rate_limit,
            pairing_key,
            expires_at_instant: Instant::now() + Duration::from_secs(PAIRING_TTL_SECS),
            expires_at_rfc3339,
            attempts_used: 0,
        };
        let view = pending.to_view();
        guard.pending_pairing = Some(pending);
        Ok(StartedPairing { pairing: view, pairing_code: code.to_string() })
    }

    pub fn cancel_pairing(&self) { self.inner.lock().unwrap().pending_pairing = None; }

    /// Atomically reserves a pairing attempt (counting mismatches too, with unified error code so
    /// unauthenticated callers cannot enumerate active pairing slugs or bypass the 5-attempt cap).
    pub fn begin_pairing_attempt(&self, kind: ClientKind, slug: &str) -> AppResult<PendingPairing> {
        let clean_slug = validate_client_slug(slug)?;
        let mut guard = self.inner.lock().unwrap();
        let generic_err = || AppError::new(401, "pairingInvalid", "No matching active pairing session in SSHBay Desktop.");
        let Some(ref mut pending) = guard.pending_pairing else {
            return Err(generic_err());
        };
        if Instant::now() >= pending.expires_at_instant {
            guard.pending_pairing = None;
            return Err(AppError::new(401, "pairingExpired", "The 60-second pairing code has expired."));
        }
        if pending.attempts_used >= PAIRING_MAX_ATTEMPTS {
            guard.pending_pairing = None;
            return Err(AppError::new(401, "pairingLocked", "Pairing was locked after too many attempts."));
        }
        pending.attempts_used = pending.attempts_used.saturating_add(1);
        let matched = pending.client_kind == kind && pending.client_slug == clean_slug;
        let out = pending.clone();
        if !matched {
            if pending.attempts_used >= PAIRING_MAX_ATTEMPTS {
                guard.pending_pairing = None;
            }
            return Err(generic_err());
        }
        Ok(out)
    }

    pub fn expire_pairing_if_exhausted(&self, pairing_id: &str) {
        let mut guard = self.inner.lock().unwrap();
        if let Some(ref pending) = guard.pending_pairing {
            if pending.pairing_id == pairing_id && pending.attempts_used >= PAIRING_MAX_ATTEMPTS {
                guard.pending_pairing = None;
            }
        }
    }

    fn commit_clients(&self, guard: &mut StoreInner, next: Vec<AutomationClientRecord>) -> AppResult<()> {
        save_private_json(&self.data_dir.join(CLIENTS_FILE), &next)?;
        guard.clients = next;
        guard.clients_rev += 1;
        guard.persisted_clients_rev = guard.clients_rev;
        Ok(())
    }

    pub fn commit_paired_client(&self, pairing_id: &str, derived_key: &[u8; 32]) -> AppResult<AutomationClientRecord> {
        let _io = self.clients_io_mu.lock().unwrap();
        let mut guard = self.inner.lock().unwrap();
        let valid = match guard.pending_pairing {
            Some(ref p) if p.pairing_id == pairing_id && Instant::now() < p.expires_at_instant => true,
            Some(ref p) if p.pairing_id == pairing_id => {
                guard.pending_pairing = None;
                return Err(AppError::new(401, "pairingExpired", "Pairing session expired before confirmation."));
            }
            _ => false,
        };
        if !valid {
            return Err(AppError::new(401, "pairingInvalid", "Pairing session is no longer active."));
        }
        let pending = guard.pending_pairing.as_ref().unwrap().clone();
        let now = now_rfc3339();
        Self::check_client_capacity_and_slug(&guard.clients, pending.client_kind, &pending.client_slug, &now)?;
        let id = Uuid::new_v4().to_string();
        let enc = protect_bytes_b64(derived_key, &dpapi_context(&id))?;
        let record = AutomationClientRecord {
            id, slug: pending.client_slug, label: pending.label, kind: pending.client_kind,
            scopes: pending.scopes, allowed_asset_ids: pending.allowed_asset_ids,
            allowed_tags: pending.allowed_tags, require_session_prompt: pending.require_session_prompt,
            rate_limit_per_min: pending.rate_limit_per_min, secret_dpapi_b64: enc,
            token_fingerprint: key_fingerprint(derived_key), created_at: now.clone(),
            last_used_at: None, expires_at: None, revoked_at: None,
        };
        let mut next_clients = guard.clients.clone();
        Self::prune_old_inactive_records(&mut next_clients, &now);
        next_clients.push(record.clone());
        self.commit_clients(&mut guard, next_clients)?;
        guard.pending_pairing = None;
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_cli_script_token(
        &self,
        slug: &str,
        label: &str,
        scopes: &[AutomationScope],
        allowed_asset_ids: &[String],
        allowed_tags: &[String],
        ttl_minutes: Option<u32>,
        rate_limit_per_min: Option<u32>,
    ) -> AppResult<IssuedScriptToken> {
        let clean_slug = validate_client_slug(slug)?;
        let clean_label = validate_client_label(label)?;
        let clean_scopes = validate_scope_list(ClientKind::Cli, scopes)?;
        let clean_assets = validate_allowlist(allowed_asset_ids, "asset ID")?;
        let clean_tags = validate_allowlist(allowed_tags, "tag")?;
        let _io = self.clients_io_mu.lock().unwrap();
        let mut guard = self.inner.lock().unwrap();
        let now = now_rfc3339();
        Self::check_client_capacity_and_slug(&guard.clients, ClientKind::Cli, &clean_slug, &now)?;
        let key = generate_client_key();
        let token = encode_client_token(&key);
        let id = Uuid::new_v4().to_string();
        let enc = protect_bytes_b64(&*key, &dpapi_context(&id))?;
        let expires_at = ttl_minutes.map(|mins| {
            (Utc::now() + ChronoDuration::minutes(i64::from(mins.clamp(5, 60 * 24 * 30))))
                .to_rfc3339_opts(SecondsFormat::Secs, true)
        });
        let rate_limit = rate_limit_per_min.unwrap_or(guard.config.default_rate_limit_per_min).clamp(5, 300);
        let record = AutomationClientRecord {
            id, slug: clean_slug, label: clean_label, kind: ClientKind::Cli, scopes: clean_scopes,
            allowed_asset_ids: clean_assets, allowed_tags: clean_tags, require_session_prompt: false,
            rate_limit_per_min: rate_limit, secret_dpapi_b64: enc, token_fingerprint: key_fingerprint(&key),
            created_at: now.clone(), last_used_at: None, expires_at, revoked_at: None,
        };
        let view = record.to_view(&now);
        let mut next_clients = guard.clients.clone();
        Self::prune_old_inactive_records(&mut next_clients, &now);
        next_clients.push(record);
        self.commit_clients(&mut guard, next_clients)?;
        Ok(IssuedScriptToken { client: view, token: token.to_string() })
    }

    pub fn update_client(&self, client_id: &str, patch: ClientUpdatePatch<'_>) -> AppResult<AutomationClientView> {
        let now = now_rfc3339();
        let _io = self.clients_io_mu.lock().unwrap();
        let mut guard = self.inner.lock().unwrap();
        let mut next_clients = guard.clients.clone();
        let client = next_clients.iter_mut().find(|c| c.id == client_id)
            .ok_or_else(|| AppError::not_found("clientNotFound", "Automation client not found."))?;
        if client.revoked_at.is_some() {
            return Err(AppError::conflict("clientRevoked", "Revoked automation clients cannot be modified."));
        }
        if !client.is_active_at(&now) {
            return Err(AppError::conflict("clientExpired", "Expired automation clients cannot be modified."));
        }
        if let Some(l) = patch.label { client.label = validate_client_label(l)?; }
        if let Some(s) = patch.scopes { client.scopes = validate_scope_list(client.kind, s)?; }
        if let Some(a) = patch.allowed_asset_ids { client.allowed_asset_ids = validate_allowlist(a, "asset ID")?; }
        if let Some(t) = patch.allowed_tags { client.allowed_tags = validate_allowlist(t, "tag")?; }
        if let Some(prompt) = patch.require_session_prompt { client.require_session_prompt = client.kind == ClientKind::Mcp && prompt; }
        if let Some(rate) = patch.rate_limit_per_min { client.rate_limit_per_min = rate.clamp(5, 300); }
        let view = client.to_view(&now);
        self.commit_clients(&mut guard, next_clients)?;
        Ok(view)
    }

    pub fn revoke_client(&self, client_id: &str) -> AppResult<AutomationClientView> {
        let now = now_rfc3339();
        let _io = self.clients_io_mu.lock().unwrap();
        let mut guard = self.inner.lock().unwrap();
        let mut next_clients = guard.clients.clone();
        let client = next_clients.iter_mut().find(|c| c.id == client_id)
            .ok_or_else(|| AppError::not_found("clientNotFound", "Automation client not found."))?;
        client.revoked_at = Some(now.clone());
        client.secret_dpapi_b64.clear();
        let view = client.to_view(&now);
        self.commit_clients(&mut guard, next_clients)?;
        Ok(view)
    }

    pub fn delete_client(&self, client_id: &str) -> AppResult<()> {
        let _io = self.clients_io_mu.lock().unwrap();
        let mut guard = self.inner.lock().unwrap();
        let mut next_clients = guard.clients.clone();
        let before = next_clients.len();
        next_clients.retain(|c| c.id != client_id);
        if next_clients.len() == before {
            return Err(AppError::not_found("clientNotFound", "Automation client not found."));
        }
        self.commit_clients(&mut guard, next_clients)
    }

    pub fn append_audit(&self, entry: AutomationAuditEntry) {
        let mut guard = self.inner.lock().unwrap();
        let cutoff = (Utc::now() - ChronoDuration::days(i64::from(guard.config.audit_retention_days)))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        guard.audit.retain(|e| e.occurred_at.as_str() >= cutoff.as_str());
        guard.audit.push(entry);
        if guard.audit.len() > MAX_AUDIT_ENTRIES {
            let drain_n = guard.audit.len() - MAX_AUDIT_ENTRIES;
            guard.audit.drain(0..drain_n);
        }
        guard.audit_rev += 1;
    }

    pub fn persist_audit_if_dirty(&self) -> AppResult<()> {
        let _io = self.audit_io_mu.lock().unwrap();
        let (rev, snap) = {
            let guard = self.inner.lock().unwrap();
            if guard.audit_rev <= guard.persisted_audit_rev { return Ok(()); }
            (guard.audit_rev, guard.audit.clone())
        };
        save_private_json(&self.data_dir.join(AUDIT_FILE), &snap)?;
        let mut guard = self.inner.lock().unwrap();
        if rev > guard.persisted_audit_rev { guard.persisted_audit_rev = rev; }
        Ok(())
    }

    pub fn list_audit(&self, limit: usize) -> Vec<AutomationAuditEntry> {
        let cap = limit.clamp(1, MAX_AUDIT_ENTRIES);
        self.inner.lock().unwrap().audit.iter().rev().take(cap).cloned().collect()
    }

    pub fn clear_audit(&self) -> AppResult<()> {
        let _io = self.audit_io_mu.lock().unwrap();
        let mut guard = self.inner.lock().unwrap();
        let empty: Vec<AutomationAuditEntry> = Vec::new();
        save_private_json(&self.data_dir.join(AUDIT_FILE), &empty)?;
        guard.audit.clear();
        guard.audit_rev += 1;
        guard.persisted_audit_rev = guard.audit_rev;
        Ok(())
    }
}
