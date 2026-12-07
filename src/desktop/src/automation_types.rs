//! Shared data models, scopes, validation, wire envelopes, and exit codes for SSHBay local automation (`OS-14`, `PRO-11`, `PRO-17`).

use crate::asset_model::is_unsafe_display_char;
use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const AUTOMATION_PROTOCOL_VERSION: u8 = 1;
pub const MAX_AUTOMATION_CLIENTS: usize = 64;
pub const MAX_AUDIT_ENTRIES: usize = 2000;
pub const MAX_ALLOWLIST_ENTRIES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    Cli,
    Mcp,
}

impl ClientKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Mcp => "mcp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AutomationScope {
    #[serde(rename = "read:inventory")]
    ReadInventory,
    #[serde(rename = "read:status")]
    ReadStatus,
    #[serde(rename = "read:checks")]
    ReadChecks,
    #[serde(rename = "read:operations")]
    ReadOperations,
    #[serde(rename = "collect:live")]
    CollectLive,
    #[serde(rename = "pro:fleet:read")]
    ProFleetRead,
    #[serde(rename = "pro:fleet:collect")]
    ProFleetCollect,
    #[serde(rename = "pro:reports:export")]
    ProReportsExport,
    #[serde(rename = "mcp:read")]
    McpRead,
    #[serde(rename = "mcp:propose:plan")]
    McpProposePlan,
}

impl AutomationScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadInventory => "read:inventory",
            Self::ReadStatus => "read:status",
            Self::ReadChecks => "read:checks",
            Self::ReadOperations => "read:operations",
            Self::CollectLive => "collect:live",
            Self::ProFleetRead => "pro:fleet:read",
            Self::ProFleetCollect => "pro:fleet:collect",
            Self::ProReportsExport => "pro:reports:export",
            Self::McpRead => "mcp:read",
            Self::McpProposePlan => "mcp:propose:plan",
        }
    }

    pub fn allowed_for_kind(self, kind: ClientKind) -> bool {
        match kind {
            ClientKind::Cli => !matches!(self, Self::McpRead | Self::McpProposePlan),
            ClientKind::Mcp => matches!(self, Self::McpRead | Self::McpProposePlan),
        }
    }
}

pub fn validate_client_slug(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 48
        && trimmed.as_bytes()[0].is_ascii_alphanumeric()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !valid {
        return Err(AppError::bad_request(
            "invalidClientSlug",
            "Client slug must be 1-48 lowercase ASCII letters, digits, '-' or '_', starting with a letter or digit.",
        ));
    }
    Ok(trimmed)
}

pub fn validate_client_label(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > 64
        || trimmed.chars().any(is_unsafe_display_char)
    {
        return Err(AppError::bad_request(
            "invalidClientLabel",
            "Client label must be 1-64 safe single-line characters.",
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_scope_list(
    kind: ClientKind,
    scopes: &[AutomationScope],
) -> AppResult<Vec<AutomationScope>> {
    if scopes.is_empty() {
        return Err(AppError::bad_request(
            "invalidScopes",
            "Select at least one permission scope for this client.",
        ));
    }
    let mut out = Vec::with_capacity(scopes.len());
    for &scope in scopes {
        if !scope.allowed_for_kind(kind) {
            return Err(AppError::forbidden(
                "wrongClientKindScope",
                format!(
                    "Scope '{}' is not permitted for {} clients.",
                    scope.as_str(),
                    kind.as_str()
                ),
            ));
        }
        if !out.contains(&scope) {
            out.push(scope);
        }
    }
    Ok(out)
}

pub fn validate_allowlist(items: &[String], field: &str) -> AppResult<Vec<String>> {
    if items.len() > MAX_ALLOWLIST_ENTRIES {
        return Err(AppError::bad_request(
            "invalidAllowlist",
            format!("Up to {MAX_ALLOWLIST_ENTRIES} {field} entries are allowed."),
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let v = raw.trim();
        if v.is_empty() || v.chars().count() > 80 || v.chars().any(is_unsafe_display_char) {
            return Err(AppError::bad_request(
                "invalidAllowlist",
                format!("Each {field} entry must be 1-80 safe single-line characters."),
            ));
        }
        if !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(v)) {
            out.push(v.to_string());
        }
    }
    Ok(out)
}

fn default_rate_limit() -> u32 {
    60
}
fn default_concurrency() -> u32 {
    4
}
fn default_retention_days() -> u32 {
    90
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomationConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allow_pro_mcp: bool,
    #[serde(default = "default_rate_limit")]
    pub default_rate_limit_per_min: u32,
    #[serde(default = "default_concurrency")]
    pub max_concurrent_requests_per_client: u32,
    #[serde(default = "default_retention_days")]
    pub audit_retention_days: u32,
    #[serde(default)]
    pub updated_at: String,
}

impl Default for AutomationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_pro_mcp: false,
            default_rate_limit_per_min: default_rate_limit(),
            max_concurrent_requests_per_client: default_concurrency(),
            audit_retention_days: default_retention_days(),
            updated_at: String::new(),
        }
    }
}

impl AutomationConfig {
    pub fn clamped(mut self) -> Self {
        self.default_rate_limit_per_min = self.default_rate_limit_per_min.clamp(5, 300);
        self.max_concurrent_requests_per_client = self.max_concurrent_requests_per_client.clamp(1, 16);
        self.audit_retention_days = self.audit_retention_days.clamp(7, 365);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomationClientRecord {
    pub id: String,
    pub slug: String,
    pub label: String,
    pub kind: ClientKind,
    pub scopes: Vec<AutomationScope>,
    #[serde(default)]
    pub allowed_asset_ids: Vec<String>,
    #[serde(default)]
    pub allowed_tags: Vec<String>,
    #[serde(default)]
    pub require_session_prompt: bool,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_min: u32,
    pub secret_dpapi_b64: String,
    pub token_fingerprint: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomationClientView {
    pub id: String,
    pub slug: String,
    pub label: String,
    pub kind: ClientKind,
    pub scopes: Vec<AutomationScope>,
    pub allowed_asset_ids: Vec<String>,
    pub allowed_tags: Vec<String>,
    pub require_session_prompt: bool,
    pub rate_limit_per_min: u32,
    pub token_fingerprint: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub active: bool,
}

impl AutomationClientRecord {
    pub fn is_active_at(&self, now_rfc3339: &str) -> bool {
        if self.revoked_at.is_some() || self.secret_dpapi_b64.is_empty() {
            return false;
        }
        if let Some(ref exp) = self.expires_at {
            return exp.as_str() > now_rfc3339;
        }
        true
    }

    pub fn to_view(&self, now_rfc3339: &str) -> AutomationClientView {
        AutomationClientView {
            id: self.id.clone(),
            slug: self.slug.clone(),
            label: self.label.clone(),
            kind: self.kind,
            scopes: self.scopes.clone(),
            allowed_asset_ids: self.allowed_asset_ids.clone(),
            allowed_tags: self.allowed_tags.clone(),
            require_session_prompt: self.require_session_prompt,
            rate_limit_per_min: self.rate_limit_per_min,
            token_fingerprint: self.token_fingerprint.clone(),
            created_at: self.created_at.clone(),
            last_used_at: self.last_used_at.clone(),
            expires_at: self.expires_at.clone(),
            revoked_at: self.revoked_at.clone(),
            active: self.is_active_at(now_rfc3339),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingPairingView {
    pub pairing_id: String,
    pub client_kind: ClientKind,
    pub client_slug: String,
    pub label: String,
    pub scopes: Vec<AutomationScope>,
    pub require_session_prompt: bool,
    pub expires_at: String,
    pub remaining_attempts: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartedPairing {
    pub pairing: PendingPairingView,
    pub pairing_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedScriptToken {
    pub client: AutomationClientView,
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomationAuditEntry {
    pub id: String,
    pub occurred_at: String,
    pub client_id: Option<String>,
    pub client_slug: Option<String>,
    pub client_kind: Option<ClientKind>,
    pub capability: String,
    pub outcome: String,
    pub error_code: Option<String>,
    pub duration_ms: u64,
    pub target_summary: Option<String>,
    pub lifecycle_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomationStatus {
    pub enabled: bool,
    pub pipe_listening: bool,
    pub ready: bool,
    pub workstation_locked: bool,
    pub shutting_down: bool,
    pub lifecycle_epoch: u64,
    pub pipe_name: String,
    pub active_client_count: usize,
    pub pending_pairing: Option<PendingPairingView>,
    pub last_error: Option<String>,
    pub config: AutomationConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientWireFrame {
    Hello {
        protocol_version: u8,
        client_kind: ClientKind,
        client_slug: String,
        client_nonce_hex: String,
    },
    Request {
        seq: u64,
        capability: String,
        args: Value,
        client_mac_hex: String,
    },
    PairHello {
        protocol_version: u8,
        client_kind: ClientKind,
        client_slug: String,
        client_nonce_hex: String,
    },
    PairConfirm {
        client_pair_mac_hex: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServerWireFrame {
    Challenge {
        protocol_version: u8,
        server_nonce_hex: String,
        server_mac_hex: String,
        lifecycle_epoch: u64,
    },
    Response {
        seq: u64,
        ok: bool,
        payload: Option<Value>,
        error: Option<AppError>,
        response_mac_hex: String,
    },
    PairChallenge {
        protocol_version: u8,
        server_nonce_hex: String,
        server_pair_mac_hex: String,
    },
    PairOk {
        client_id: String,
        client_slug: String,
        client_kind: ClientKind,
        scopes: Vec<AutomationScope>,
        confirm_mac_hex: String,
    },
    Error {
        error: AppError,
    },
}

pub mod exit_codes {
    use crate::error::AppError;

    pub const OK: i32 = 0;
    pub const USAGE: i32 = 2;
    pub const NOT_RUNNING: i32 = 3;
    pub const AUTH_OR_LOCKED: i32 = 4;
    pub const FORBIDDEN: i32 = 5;
    pub const NOT_FOUND: i32 = 6;
    pub const CONFLICT_OR_STALE: i32 = 7;
    pub const PROBE_OR_REMOTE_ERROR: i32 = 8;
    pub const INTERNAL: i32 = 9;
    pub const INTERRUPTED: i32 = 130;

    pub fn for_error(err: &AppError) -> i32 {
        match err.code.as_str() {
            "invalidArguments" | "invalidClientSlug" | "invalidClientLabel" | "invalidScopes"
            | "invalidAllowlist" | "bannedTokenFlag" => USAGE,
            "desktopNotRunning" | "automationDisabled" | "pipeUnavailable" => NOT_RUNNING,
            "workstationLocked" | "unauthorized" | "authFailed" | "pipeServerAuthFailed"
            | "pipeServerIdentityMismatch" | "clientRevoked" | "clientExpired"
            | "pairingInvalid" | "pairingExpired" | "pairingLocked" | "sessionInvalidated" => {
                AUTH_OR_LOCKED
            }
            "forbidden" | "scopeDenied" | "wrongClientKind" | "wrongClientKindScope"
            | "assetNotAllowed" | "accessDenied" | "proFeatureRequired" | "licenseRequired"
            | "mcpDisabled" | "rateLimited" | "privateEndpointDenied" => FORBIDDEN,
            "notFound" | "assetNotFound" | "serverNotFound" | "operationNotFound"
            | "unknownCapability" => NOT_FOUND,
            "conflict" | "staleGeneration" | "stalePolicy" | "assetIdentityConflict"
            | "conflictingOs" | "concurrencyLimit" => CONFLICT_OR_STALE,
            "probeFailed" | "serverNotConnected" | "sshFailed" | "timeout" => PROBE_OR_REMOTE_ERROR,
            _ => match err.status {
                400 => USAGE,
                401 => AUTH_OR_LOCKED,
                403 | 429 => FORBIDDEN,
                404 => NOT_FOUND,
                409 => CONFLICT_OR_STALE,
                503 => NOT_RUNNING,
                _ => INTERNAL,
            },
        }
    }
}
