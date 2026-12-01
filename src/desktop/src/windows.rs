//! Multi-window manager for detachable and re-dockable SSHBay tool panes (OS-12).
//! Detached windows use label prefix `pane-` matching `capabilities/default.json` (`["main", "pane-*"]`)
//! without introducing any extra Tauri permissions.

use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};
use tokio::sync::broadcast;

const MAX_DETACHED_PANES: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetachedPaneInfo {
    pub label: String,
    pub pane: String,
    pub server_id: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
}

pub fn normalize_pane_kind(raw: &str) -> AppResult<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "terminal" => Ok("terminal"),
        "files" | "commander" => Ok("files"),
        "logs" => Ok("logs"),
        "network" => Ok("network"),
        _ => Err(AppError::bad_request(
            "invalidPaneKind",
            "Only terminal, files, logs, and network panes can be detached.",
        )),
    }
}

pub fn build_pane_label(pane: &str, server_id: &str, target_id: Option<&str>) -> String {
    let srv: String = server_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(12)
        .collect::<String>()
        .to_ascii_lowercase();
    let suffix = match target_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => {
            let clean: String = t
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                .take(10)
                .collect::<String>()
                .to_ascii_lowercase();
            let hash = hex::encode(&Sha256::digest(t.as_bytes())[..4]);
            if clean.is_empty() { format!("-{hash}") } else { format!("-{clean}-{hash}") }
        }
        None => String::new(),
    };
    format!("pane-{pane}-{srv}{suffix}")
}

pub fn is_valid_pane_label(label: &str) -> bool {
    label.starts_with("pane-")
        && label.len() <= 64
        && label.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn build_detached_url(info: &DetachedPaneInfo) -> String {
    let mut qs = format!(
        "index.html?detached=1&label={}&pane={}&serverId={}",
        encode_query_component(&info.label),
        encode_query_component(&info.pane),
        encode_query_component(&info.server_id),
    );
    if let Some(ref tk) = info.target_kind {
        qs.push_str(&format!("&targetKind={}", encode_query_component(tk)));
    }
    if let Some(ref tid) = info.target_id {
        qs.push_str(&format!("&targetId={}", encode_query_component(tid)));
    }
    if let Some(ref rt) = info.runtime {
        qs.push_str(&format!("&runtime={}", encode_query_component(rt)));
    }
    qs
}

pub struct WindowManager {
    events_tx: broadcast::Sender<(String, Value)>,
    panes: Arc<Mutex<HashMap<String, DetachedPaneInfo>>>,
}

impl WindowManager {
    pub fn new(events_tx: broadcast::Sender<(String, Value)>) -> Self {
        Self {
            events_tx,
            panes: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn list(&self) -> Vec<DetachedPaneInfo> {
        let mut items: Vec<DetachedPaneInfo> = self.panes.lock().unwrap().values().cloned().collect();
        items.sort_by(|a, b| a.label.cmp(&b.label));
        items
    }

    fn emit_changed(&self) {
        let list = self.list();
        let _ = self.events_tx.send((
            "detached-panes-changed".into(),
            serde_json::to_value(list).unwrap_or(Value::Array(vec![])),
        ));
    }

    pub fn on_window_destroyed(&self, label: &str) -> Option<DetachedPaneInfo> {
        if !label.starts_with("pane-") {
            return None;
        }
        let removed = self.panes.lock().unwrap().remove(label);
        if removed.is_some() {
            self.emit_changed();
        }
        removed
    }

    #[allow(clippy::too_many_arguments)]
    pub fn detach(
        &self,
        app: &AppHandle,
        pane_raw: &str,
        server_id: &str,
        server_name: &str,
        target_kind: Option<String>,
        target_id: Option<String>,
        runtime: Option<String>,
    ) -> AppResult<DetachedPaneInfo> {
        let pane = normalize_pane_kind(pane_raw)?;
        let label = build_pane_label(pane, server_id, target_id.as_deref());
        if !is_valid_pane_label(&label) {
            return Err(AppError::bad_request("invalidPaneLabel", "Invalid detached pane label."));
        }

        if let Some(existing) = app.get_webview_window(&label) {
            let _ = existing.unminimize();
            let _ = existing.show();
            let _ = existing.set_focus();
            if let Some(info) = self.panes.lock().unwrap().get(&label).cloned() {
                return Ok(info);
            }
        }

        let pane_title = match pane {
            "terminal" => "Terminal",
            "files" => "SSHBay Commander",
            "logs" => "Live Logs",
            _ => "Network & Tunnels",
        };
        let title = match target_id.as_deref().filter(|s| !s.is_empty()) {
            Some(tid) => format!("SSHBay · {server_name} · {pane_title} ({tid})"),
            None => format!("SSHBay · {server_name} · {pane_title}"),
        };
        let info = DetachedPaneInfo {
            label: label.clone(),
            pane: pane.into(),
            server_id: server_id.into(),
            title: title.clone(),
            target_kind,
            target_id,
            runtime,
        };

        {
            let mut guard = self.panes.lock().unwrap();
            if guard.len() >= MAX_DETACHED_PANES && !guard.contains_key(&label) {
                return Err(AppError::conflict("windowQuota", "Maximum detached tool windows reached (8)."));
            }
            guard.insert(label.clone(), info.clone());
        }

        let url = build_detached_url(&info);
        let built = WebviewWindowBuilder::new(app, &label, WebviewUrl::App(url.into()))
            .title(&title)
            .inner_size(1120.0, 740.0)
            .min_inner_size(640.0, 420.0)
            .resizable(true)
            .center()
            .build();
        if let Err(e) = built {
            self.panes.lock().unwrap().remove(&label);
            return Err(AppError::unavailable("windowCreateFailed", format!("Could not open detached window: {e}")));
        }

        self.emit_changed();
        Ok(info)
    }

    pub fn focus(&self, app: &AppHandle, label: &str) -> AppResult<Value> {
        if !is_valid_pane_label(label) {
            return Err(AppError::bad_request("invalidPaneLabel", "Invalid detached pane label."));
        }
        if let Some(win) = app.get_webview_window(label) {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
            Ok(json!({ "focused": true }))
        } else {
            self.on_window_destroyed(label);
            Err(AppError::not_found("windowNotFound", "Detached window is already closed."))
        }
    }

    pub fn dock(&self, app: &AppHandle, label: &str) -> AppResult<Value> {
        if !is_valid_pane_label(label) {
            return Err(AppError::bad_request("invalidPaneLabel", "Invalid detached pane label."));
        }
        self.panes.lock().unwrap().remove(label);
        if let Some(win) = app.get_webview_window(label) {
            let _ = win.close();
        }
        if let Some(main_win) = app.get_webview_window("main") {
            let _ = main_win.unminimize();
            let _ = main_win.show();
            let _ = main_win.set_focus();
        }
        self.emit_changed();
        Ok(json!({ "docked": true }))
    }

    pub fn close_for_server(&self, app: &AppHandle, server_id: &str) {
        let labels: Vec<String> = {
            let mut guard = self.panes.lock().unwrap();
            let matching: Vec<String> = guard
                .iter()
                .filter(|(_, info)| info.server_id == server_id)
                .map(|(k, _)| k.clone())
                .collect();
            for k in &matching {
                guard.remove(k);
            }
            matching
        };
        for label in &labels {
            if let Some(win) = app.get_webview_window(label) {
                let _ = win.close();
            }
        }
        if !labels.is_empty() {
            self.emit_changed();
        }
    }

    pub fn close_all(&self, app: &AppHandle) {
        let labels: Vec<String> = self.panes.lock().unwrap().drain().map(|(k, _)| k).collect();
        for label in labels {
            if let Some(win) = app.get_webview_window(&label) {
                let _ = win.close();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pane_kind_label_and_url_validation_work() {
        assert_eq!(normalize_pane_kind("terminal").unwrap(), "terminal");
        assert_eq!(normalize_pane_kind("files").unwrap(), "files");
        assert_eq!(normalize_pane_kind("logs").unwrap(), "logs");
        assert_eq!(normalize_pane_kind("network").unwrap(), "network");
        assert!(normalize_pane_kind("settings").is_err());

        let lbl = build_pane_label("terminal", "10000000-0000-4000-8000-000000000001", None);
        assert!(lbl.starts_with("pane-terminal-"));
        assert!(is_valid_pane_label(&lbl));
        let lbl_a = build_pane_label("logs", "srv-1", Some("myapp-production-web-1"));
        let lbl_b = build_pane_label("logs", "srv-1", Some("myapp-production-worker-1"));
        assert_ne!(lbl_a, lbl_b);
        assert!(is_valid_pane_label(&lbl_a) && is_valid_pane_label(&lbl_b));
        assert!(!is_valid_pane_label("main"));
        assert!(!is_valid_pane_label("pane-../evil"));

        let info = DetachedPaneInfo {
            label: lbl.clone(),
            pane: "logs".into(),
            server_id: "srv-1".into(),
            title: "SSHBay".into(),
            target_kind: Some("systemd".into()),
            target_id: Some("nginx.service".into()),
            runtime: None,
        };
        let url = build_detached_url(&info);
        assert!(url.contains("detached=1"));
        assert!(url.contains("targetId=nginx.service"));

        let (tx, _rx) = broadcast::channel(8);
        let mgr = WindowManager::new(tx);
        mgr.panes.lock().unwrap().insert(lbl.clone(), info);
        assert_eq!(mgr.on_window_destroyed(&lbl).unwrap().pane, "logs");
        assert!(mgr.on_window_destroyed(&lbl).is_none());
    }
}
