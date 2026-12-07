//! Fail-closed Web Access command policy: every dispatched core command carries an explicit
//! decision, and anything without one (unknown commands, extension commands an extension did
//! not classify) returns `403 desktopOnlyCommand` over loopback Web Access.

use crate::extensions::ExtensionRegistry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebAccessPolicy {
    /// Reachable from the loopback browser Web Access API.
    Allowed,
    /// Returns `403 desktopOnlyCommand` over Web Access.
    DesktopOnly,
}

/// Core commands that stay on the desktop: local filesystem, native windows and processes,
/// Web Access settings, external links, app updates, and schema backup recovery.
const DESKTOP_ONLY_COMMANDS: &[&str] = &[
    "detach_tool_pane", "focus_detached_pane", "dock_tool_pane", "install_app_update",
    "commander_list_local", "commander_preview_local", "commander_stat_local", "commander_local_mkdir",
    "commander_local_rename", "commander_local_copy", "commander_local_move", "commander_local_delete",
    "commander_upload", "commander_download", "download_remote_file", "launch_rdp_session",
    "focus_rdp_session", "open_windows_credman", "browse_ssh_key_file", "ssh_agent_add_key",
    "send_wake_on_lan", "discover_putty_sessions", "scan_local_ssh_keys", "set_web_access",
    "rotate_web_access_token", "open_web_access_in_browser", "open_external_link",
    "restore_schema_backup", "delete_schema_backup", "confirm_recovery_exit",
    "probe_ssh_host_key", "pin_ssh_host_key", "rotate_ssh_host_key",
    "generate_local_ssh_key", "prepare_ssh_key_authorization", "authorize_ssh_key_in_terminal",
    "enqueue_transfer", "retry_transfer", "abort_partial_transfer",
    "launch_console_scp_transfer", "confirm_close_with_active_transfers",
    "check_windows_credman_target", "open_helper_powershell_console",
    "get_openssh_config_sync_status", "preview_openssh_config_sync",
    "apply_openssh_config_sync", "remove_openssh_config_sync",
    "automation_get_status", "automation_set_config", "automation_list_clients",
    "automation_start_pairing", "automation_cancel_pairing", "automation_issue_script_token",
    "automation_update_client", "automation_revoke_client", "automation_delete_client",
    "automation_list_audit", "automation_clear_audit", "automation_verify_unlock",
];

/// Core commands that browser Web Access may invoke.
const WEB_ALLOWED_COMMANDS: &[&str] = &[
    // commands.rs
    "list_ssh_aliases", "discover_ssh_hosts", "list_fleet", "get_server_detail", "add_server",
    "import_servers", "edit_server", "delete_server", "set_access", "connect_server",
    "disconnect_server", "refresh_server", "read_workload_logs", "preview_action", "cancel_action",
    "approve_action", "get_production_helper", "install_production_helper",
    // commands_assets.rs
    "list_assets", "get_asset", "list_asset_suggestions", "create_asset", "update_asset_metadata",
    "set_primary_asset_transport", "link_asset_transport", "merge_assets", "split_asset_transport",
    "delete_asset", "list_schema_backups",
    // commands_commander.rs
    "commander_list_remote", "commander_preview_remote", "commander_stat_remote",
    "commander_remote_mkdir", "commander_remote_rename", "commander_remote_copy",
    "commander_remote_move", "commander_remote_delete", "commander_remote_chmod",
    "commander_upload_bytes", "commander_cancel_transfer", "commander_list_transfers",
    "clear_finished_transfers", "get_transfer_settings", "set_transfer_settings",
    "commander_bridge_transfer",
    // commands_extra.rs
    "list_tunnels", "start_tunnel", "stop_tunnel", "get_host_diagnostics", "list_remote_dir",
    "preview_remote_file", "list_snippets", "get_metric_history", "list_tunnel_presets",
    "save_tunnel_preset", "delete_tunnel_preset", "save_snippet", "update_snippet", "delete_snippet",
    "get_alert_thresholds", "set_alert_thresholds", "list_server_tags", "set_server_tag",
    "get_checks", "add_check_endpoint", "remove_check_endpoint", "save_recovery", "run_checks",
    "get_retention", "get_web_access", "get_edition_info", "get_extensions",
    // commands_tools.rs
    "test_ssh_connection", "set_server_notes", "export_workspace_backup", "import_workspace_backup",
    "get_ui_prefs", "set_ui_prefs", "get_update_settings", "set_update_settings",
    "check_app_update", "inspect_process", "signal_process", "list_containers", "inspect_container",
    "read_container_logs", "container_action", "run_local_probe", "open_container_exec",
    // commands_wave2.rs
    "list_terminals", "open_terminal", "terminal_write", "terminal_resize", "close_terminal",
    "get_terminal_replay", "list_detached_panes", "list_log_streams", "start_log_stream",
    "stop_log_stream", "compose_stack_action", "get_system_schedule_firewall",
    "inspect_ssh_agent_keys", "list_rdp_profiles", "save_rdp_profile", "delete_rdp_profile",
    "list_rdp_sessions", "disconnect_rdp_session",
    // commands_wave3.rs
    "list_identity_profiles", "save_identity_profile", "delete_identity_profile",
    "set_server_ssh_options", "export_snippets_catalog", "import_snippets_catalog",
    "export_rdp_catalog", "get_ssh_client_kex_info", "import_rdp_catalog",
    // commands_ux.rs
    "get_server_auth_modes", "set_server_auth_mode",
    "get_server_transfer_protocols", "set_server_transfer_protocol",
    // commands_b5.rs
    "list_transfer_templates", "save_transfer_template", "delete_transfer_template",
];

/// Explicit Web Access decision for a core command, or `None` when the core does not dispatch it.
pub fn core_web_access_policy(cmd: &str) -> Option<WebAccessPolicy> {
    if DESKTOP_ONLY_COMMANDS.contains(&cmd) {
        Some(WebAccessPolicy::DesktopOnly)
    } else if WEB_ALLOWED_COMMANDS.contains(&cmd) {
        Some(WebAccessPolicy::Allowed)
    } else {
        None
    }
}

pub fn is_core_desktop_only_command(cmd: &str) -> bool {
    core_web_access_policy(cmd) == Some(WebAccessPolicy::DesktopOnly)
}

/// Web Access gate: core decisions win, extension decisions cover extension commands, and a
/// command without any explicit `Allowed` decision fails closed.
pub fn web_access_allowed(cmd: &str, extensions: &ExtensionRegistry) -> bool {
    let policy = core_web_access_policy(cmd).or_else(|| extensions.web_access_policy(cmd));
    policy == Some(WebAccessPolicy::Allowed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::{ExtensionContext, ExtensionDescriptor, SshbayExtension};
    use serde_json::json;
    use std::collections::HashSet;
    use std::sync::Arc;

    const DISPATCHER_SOURCES: [(&str, &str); 10] = [
        ("commands.rs", include_str!("commands.rs")),
        ("commands_assets.rs", include_str!("commands_assets.rs")),
        ("commands_automation.rs", include_str!("commands_automation.rs")),
        ("commands_b5.rs", include_str!("commands_b5.rs")),
        ("commands_commander.rs", include_str!("commands_commander.rs")),
        ("commands_extra.rs", include_str!("commands_extra.rs")),
        ("commands_tools.rs", include_str!("commands_tools.rs")),
        ("commands_ux.rs", include_str!("commands_ux.rs")),
        ("commands_wave2.rs", include_str!("commands_wave2.rs")),
        ("commands_wave3.rs", include_str!("commands_wave3.rs")),
    ];

    fn indent(line: &str) -> usize {
        line.len() - line.trim_start().len()
    }

    /// Command names from the top-level arms of every `match cmd {` block in the dispatchers.
    fn dispatched_commands() -> Vec<String> {
        let mut out = Vec::new();
        for (file, src) in DISPATCHER_SOURCES {
            let lines: Vec<&str> = src.lines().collect();
            let mut blocks = 0;
            let mut i = 0;
            while i < lines.len() {
                if lines[i].trim_end().ends_with("match cmd {") {
                    blocks += 1;
                    let base = indent(lines[i]);
                    i += 1;
                    while i < lines.len() && !(indent(lines[i]) == base && lines[i].trim_start().starts_with('}')) {
                        let line = lines[i];
                        if indent(line) == base + 4 && line.trim_start().starts_with('"') {
                            assert!(line.contains("=>"), "{file}:{}: keep command arm patterns on one line", i + 1);
                            let head = line.split("=>").next().unwrap_or_default();
                            out.extend(head.split('|').map(|p| p.trim().trim_matches('"').to_string()));
                        }
                        i += 1;
                    }
                }
                i += 1;
            }
            assert!(blocks >= 1, "{file}: no `match cmd {{` dispatcher block found");
        }
        out
    }

    #[test]
    fn every_dispatched_core_command_has_an_explicit_web_access_decision() {
        let dispatched = dispatched_commands();
        assert!(dispatched.len() >= 140, "source scan found only {} commands", dispatched.len());
        let missing: Vec<&String> = dispatched.iter().filter(|c| core_web_access_policy(c).is_none()).collect();
        assert!(missing.is_empty(), "commands without a Web Access decision: {missing:?}");
        let dispatched: HashSet<&str> = dispatched.iter().map(String::as_str).collect();
        let stale: Vec<&&str> = DESKTOP_ONLY_COMMANDS
            .iter()
            .chain(WEB_ALLOWED_COMMANDS)
            .filter(|c| !dispatched.contains(**c))
            .collect();
        assert!(stale.is_empty(), "policy entries for commands the core does not dispatch: {stale:?}");
        let both: Vec<&&str> = DESKTOP_ONLY_COMMANDS.iter().filter(|c| WEB_ALLOWED_COMMANDS.contains(c)).collect();
        assert!(both.is_empty(), "commands with two decisions: {both:?}");
    }

    #[test]
    fn recovery_and_backup_delete_stay_desktop_only_while_listing_is_web_reachable() {
        assert!(is_core_desktop_only_command("restore_schema_backup"));
        assert!(is_core_desktop_only_command("delete_schema_backup"));
        assert!(is_core_desktop_only_command("confirm_recovery_exit"));
        assert_eq!(core_web_access_policy("list_schema_backups"), Some(WebAccessPolicy::Allowed));
        assert_eq!(core_web_access_policy("no_such_command"), None);
    }

    struct PolicyExt;

    impl SshbayExtension for PolicyExt {
        fn descriptor(&self, _ctx: &ExtensionContext) -> ExtensionDescriptor {
            ExtensionDescriptor { id: "p".into(), name: "P".into(), version: "0".into(), capabilities: json!({}) }
        }

        fn web_access_policy(&self, cmd: &str) -> Option<WebAccessPolicy> {
            match cmd {
                "ext_allowed" | "list_assets" | "restore_schema_backup" => Some(WebAccessPolicy::Allowed),
                "ext_desktop" => Some(WebAccessPolicy::DesktopOnly),
                _ => None,
            }
        }
    }

    #[test]
    fn web_gate_fails_closed_and_core_decisions_win_over_extensions() {
        let none = ExtensionRegistry::empty();
        assert!(web_access_allowed("list_assets", &none));
        assert!(!web_access_allowed("restore_schema_backup", &none));
        assert!(!web_access_allowed("ext_allowed", &none), "unknown command fails closed");
        let reg = ExtensionRegistry::new(vec![Arc::new(PolicyExt)]);
        assert!(web_access_allowed("ext_allowed", &reg));
        assert!(!web_access_allowed("ext_desktop", &reg));
        assert!(!web_access_allowed("ext_unclassified", &reg), "extension command without a decision fails closed");
        assert!(!web_access_allowed("restore_schema_backup", &reg), "an extension cannot open a core desktop-only command");
    }
}
