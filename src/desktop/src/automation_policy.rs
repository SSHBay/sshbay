//! Strict `ClientKind` isolation, capability scope policy, per-server allowlist filtering,
//! failed-auth rate limiting, and per-client request rate & concurrency limits.

use crate::asset_model::ManagedAsset;
use crate::asset_store::AssetStore;
use crate::automation_types::{AutomationConfig, AutomationScope, ClientKind};
use crate::error::{AppError, AppResult};
use crate::extensions::AutomationCallContext;
use crate::snippets::WorkspacePrefs;
use crate::storage::{ServerProfile, Store};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Known read-only MCP Gateway capabilities (exhaustive allowlist; unknown `mcp.*` fail closed).
pub const ALLOWED_MCP_READ_CAPABILITIES: &[&str] = &[
    "mcp.list_assets",
    "mcp.get_asset_summary",
    "mcp.get_asset_status",
    "mcp.list_security_findings",
    "mcp.get_security_posture",
    "mcp.get_security_advisories",
    "mcp.get_fleet_summary",
    "mcp.get_fleet_diagnostics",
    "mcp.get_operation_status",
];

/// Returns `true` iff `server` has `access.view == true` AND matches `caller.allowed_tags` (when set).
pub fn server_visible_to_caller(
    server: &ServerProfile,
    tags_by_server_id: &HashMap<String, String>,
    caller: &AutomationCallContext,
) -> bool {
    if !server.access.view {
        return false;
    }
    if caller.allowed_tags.is_empty() {
        return true;
    }
    tags_by_server_id.get(&server.id).is_some_and(|tag| {
        caller
            .allowed_tags
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(tag))
    })
}

/// Returns the primary linked SSH server ID for `asset`, if any (unfiltered; prefer
/// [`primary_visible_ssh_server_id`] for caller-scoped access).
pub fn primary_ssh_server_id(asset: &ManagedAsset) -> Option<&str> {
    asset
        .transports
        .iter()
        .find(|t| t.transport_kind == "ssh" && t.is_primary)
        .or_else(|| asset.transports.iter().find(|t| t.transport_kind == "ssh"))
        .and_then(|t| t.ssh_server_id.as_deref())
}

/// Returns all SSH server IDs attached to `asset` that satisfy `server_visible_to_caller`.
pub fn visible_ssh_server_ids<'a>(
    asset: &'a ManagedAsset,
    servers_by_id: &HashMap<String, ServerProfile>,
    tags_by_server_id: &HashMap<String, String>,
    caller: &AutomationCallContext,
) -> Vec<&'a str> {
    asset
        .transports
        .iter()
        .filter(|t| t.transport_kind == "ssh")
        .filter_map(|t| t.ssh_server_id.as_deref())
        .filter(|sid| {
            servers_by_id
                .get(*sid)
                .is_some_and(|srv| server_visible_to_caller(srv, tags_by_server_id, caller))
        })
        .collect()
}

/// Returns the primary SSH server ID if it is visible to `caller`, otherwise the first visible
/// SSH transport on `asset`. Never returns an `access.view == false` or disallowed-tag server.
pub fn primary_visible_ssh_server_id<'a>(
    asset: &'a ManagedAsset,
    servers_by_id: &HashMap<String, ServerProfile>,
    tags_by_server_id: &HashMap<String, String>,
    caller: &AutomationCallContext,
) -> Option<&'a str> {
    let is_vis = |sid: &str| {
        servers_by_id
            .get(sid)
            .is_some_and(|srv| server_visible_to_caller(srv, tags_by_server_id, caller))
    };
    if let Some(primary) = primary_ssh_server_id(asset) {
        if is_vis(primary) {
            return Some(primary);
        }
    }
    asset
        .transports
        .iter()
        .filter(|t| t.transport_kind == "ssh")
        .filter_map(|t| t.ssh_server_id.as_deref())
        .find(|sid| is_vis(sid))
}

/// Evaluates whether `caller` may read `asset` based on asset ID allowlist, tag allowlist,
/// and per-server `access.view` policy.
pub fn asset_visible_to_caller(
    asset: &ManagedAsset,
    servers_by_id: &HashMap<String, ServerProfile>,
    tags_by_server_id: &HashMap<String, String>,
    caller: &AutomationCallContext,
) -> bool {
    if !caller.allowed_asset_ids.is_empty()
        && !caller
            .allowed_asset_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(&asset.id))
    {
        return false;
    }
    let has_ssh = asset
        .transports
        .iter()
        .any(|t| t.transport_kind == "ssh" && t.ssh_server_id.is_some());
    if has_ssh {
        return !visible_ssh_server_ids(asset, servers_by_id, tags_by_server_id, caller).is_empty();
    }
    caller.allowed_tags.is_empty()
}

pub struct AllowedAssetBundle {
    pub assets: Vec<ManagedAsset>,
    pub servers: HashMap<String, ServerProfile>,
    pub tags: HashMap<String, String>,
}

/// Filters all workspace assets to those visible to `caller`.
pub fn load_allowed_assets(
    store: &Store,
    asset_store: &AssetStore,
    prefs: &WorkspacePrefs,
    caller: &AutomationCallContext,
) -> AppResult<AllowedAssetBundle> {
    let assets = asset_store.list_assets()?;
    let servers: HashMap<String, ServerProfile> =
        store.list_servers()?.into_iter().map(|s| (s.id.clone(), s)).collect();
    let tags = prefs.list_tags()?;
    let visible = assets
        .into_iter()
        .filter(|a| asset_visible_to_caller(a, &servers, &tags, caller))
        .collect();
    Ok(AllowedAssetBundle { assets: visible, servers, tags })
}

pub struct InFlightGuard {
    map: Arc<Mutex<HashMap<String, u32>>>,
    client_id: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut guard = self.map.lock().unwrap();
        if let Some(count) = guard.get_mut(&self.client_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.client_id);
            }
        }
    }
}

#[derive(Default)]
pub struct ClientRateLimiter {
    rate_windows: Mutex<HashMap<String, VecDeque<Instant>>>,
    in_flight: Arc<Mutex<HashMap<String, u32>>>,
    auth_failures: Mutex<VecDeque<Instant>>,
}

impl ClientRateLimiter {
    /// Checks concurrency BEFORE pushing into the sliding rate window so concurrency rejections
    /// never burn per-minute request quota.
    pub fn acquire(&self, client_id: &str, rate_limit: u32, max_conc: u32) -> AppResult<InFlightGuard> {
        let mut inflight = self.in_flight.lock().unwrap();
        let entry = inflight.entry(client_id.to_string()).or_insert(0);
        if *entry >= max_conc {
            return Err(AppError::conflict(
                "concurrencyLimit",
                format!("Client exceeded {max_conc} concurrent automation requests."),
            ));
        }
        let now = Instant::now();
        {
            let mut windows = self.rate_windows.lock().unwrap();
            let q = windows.entry(client_id.to_string()).or_default();
            let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
            while q.front().is_some_and(|t| *t < cutoff) {
                q.pop_front();
            }
            if q.len() >= rate_limit as usize {
                return Err(AppError::new(
                    429,
                    "rateLimited",
                    format!("Client exceeded {rate_limit} automation requests per minute."),
                ));
            }
            q.push_back(now);
        }
        *entry += 1;
        Ok(InFlightGuard {
            map: self.in_flight.clone(),
            client_id: client_id.to_string(),
        })
    }

    pub fn remove_client(&self, client_id: &str) {
        self.rate_windows.lock().unwrap().remove(client_id);
        self.in_flight.lock().unwrap().remove(client_id);
    }

    /// Lightweight unauthenticated handshake failure throttle (max 20 failures per 30 seconds).
    pub fn check_auth_failure_budget(&self) -> AppResult<()> {
        let now = Instant::now();
        let mut q = self.auth_failures.lock().unwrap();
        let cutoff = now.checked_sub(Duration::from_secs(30)).unwrap_or(now);
        while q.front().is_some_and(|t| *t < cutoff) {
            q.pop_front();
        }
        if q.len() >= 20 {
            return Err(AppError::new(
                429,
                "rateLimited",
                "Too many failed automation authentication attempts. Wait briefly and retry.",
            ));
        }
        Ok(())
    }

    pub fn record_auth_failure(&self) {
        let now = Instant::now();
        let mut q = self.auth_failures.lock().unwrap();
        let cutoff = now.checked_sub(Duration::from_secs(30)).unwrap_or(now);
        while q.front().is_some_and(|t| *t < cutoff) {
            q.pop_front();
        }
        q.push_back(now);
    }
}

pub fn enforce_client_kind_and_scope(
    cfg: &AutomationConfig,
    kind: &ClientKind,
    scopes: &[AutomationScope],
    capability: &str,
) -> AppResult<()> {
    if capability == "auth.whoami" {
        return Ok(());
    }
    if capability.starts_with("mcp.") {
        if *kind != ClientKind::Mcp {
            return Err(AppError::forbidden(
                "wrongClientKind",
                "CLI credentials cannot invoke MCP Gateway capabilities.",
            ));
        }
        if !cfg.allow_pro_mcp {
            return Err(AppError::forbidden(
                "mcpDisabled",
                "The Controlled MCP Gateway is disabled in SSHBay Desktop settings.",
            ));
        }
        if matches!(capability, "mcp.session.open" | "mcp.session.status" | "mcp.session.close") {
            if !scopes.contains(&AutomationScope::McpRead)
                && !scopes.contains(&AutomationScope::McpProposePlan)
            {
                return Err(AppError::forbidden(
                    "scopeDenied",
                    "MCP client lacks an active MCP scope.",
                ));
            }
            return Ok(());
        }
        let req = if capability == "mcp.propose_change_plan" {
            AutomationScope::McpProposePlan
        } else if ALLOWED_MCP_READ_CAPABILITIES.contains(&capability) {
            AutomationScope::McpRead
        } else {
            return Err(AppError::not_found(
                "unknownCapability",
                format!("Unknown MCP capability: {capability}"),
            ));
        };
        if !scopes.contains(&req) {
            return Err(AppError::forbidden(
                "scopeDenied",
                format!("MCP client lacks required scope '{}'.", req.as_str()),
            ));
        }
        return Ok(());
    }

    if *kind != ClientKind::Cli {
        return Err(AppError::forbidden(
            "wrongClientKind",
            "MCP credentials cannot invoke Core or Pro CLI capabilities directly.",
        ));
    }

    let required: &[AutomationScope] = match capability {
        "core.status" | "core.assets.status" | "core.tunnels.list" => &[AutomationScope::ReadStatus],
        "core.assets.list" | "core.assets.get" => &[AutomationScope::ReadInventory],
        "core.checks.list" => &[AutomationScope::ReadChecks],
        "core.checks.run" => &[AutomationScope::ReadChecks, AutomationScope::CollectLive],
        "core.operations.list" | "core.operations.status" => &[AutomationScope::ReadOperations],
        "pro.fleet.status" | "pro.posture.get" | "pro.advisories.get" | "pro.diagnostics.get" => {
            &[AutomationScope::ProFleetRead]
        }
        "pro.posture.run" | "pro.advisories.collect" | "pro.diagnostics.run" => {
            &[AutomationScope::ProFleetRead, AutomationScope::ProFleetCollect]
        }
        "pro.reports.export" => &[AutomationScope::ProReportsExport],
        _ => {
            return Err(AppError::not_found(
                "unknownCapability",
                format!("Unknown capability: {capability}"),
            ));
        }
    };
    for req in required {
        if !scopes.contains(req) {
            return Err(AppError::forbidden(
                "scopeDenied",
                format!("CLI client lacks required scope '{}'.", req.as_str()),
            ));
        }
    }
    Ok(())
}
