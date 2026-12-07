//! Calm human-readable and `--json` output formatting for `sshbay-cli`.
//! Strips terminal escape, C1 control, and Unicode bidi/formatting characters before printing.

use crate::asset_model::is_unsafe_display_char;
use crate::error::AppError;
use serde_json::{json, Value};

pub const CLI_HELP_TEXT: &str = "\
SSHBay Native CLI (sshbay-cli)

USAGE:
  sshbay-cli [GLOBAL OPTIONS] <COMMAND> [ARGS]

GLOBAL OPTIONS:
  --json                Emit machine-readable JSON to stdout
  --client <slug>       Paired client profile slug (default: 'default')
  --token-stdin         Read a temporary CLI script token from stdin (never use --token)
  --no-color            Disable ANSI colors
  -h, --help            Print help
  -V, --version         Print version

OFFLINE COMMANDS (no inventory access):
  doctor                               Verify OpenSSH, local automation pipe, and credential setup
  automation status                    Inspect local automation status (live when paired, offline otherwise)
  completion <pwsh|bash|zsh>           Emit shell completion script

AUTHENTICATION:
  auth pair [--code-stdin]             Pair this CLI client with running SSHBay Desktop
  auth whoami                          Show authenticated client identity, scopes, and edition
  auth logout                          Remove stored credential for --client from Credential Manager

CORE WORKSPACE COMMANDS:
  status                               Show Desktop edition, schema version, and scoped counts
  assets list [--tag T] [--os O]       List viewable managed assets (cached)
  assets show <asset-id>               Show asset metadata and transports (cached)
  assets status <asset-id>             Show cached connection, metrics, and updates summary
  checks list [--asset <id>]           List enrolled HTTPS health checks (cached)
  checks show <asset-id>               Show checks for a single asset (cached)
  checks run <asset-id>                Run enrolled HTTPS checks (requires read:checks + collect:live)
  tunnels list [--asset <id>]          List active tunnels and saved presets
  operations list [--asset <id>] [--limit N]
                                       List recent Guided Action operations
  operations show <operation-id>       Show a single operation summary

PRO FLEET COMMANDS (SSHBay Pro - Planned):
  fleet status [--tag T] [--os O]      Show fleet health and status summary
  fleet posture [--asset ID] [--run]   Show cached posture or run live posture audit
  fleet advisories [--asset ID] [--severity S] [--collect]
                                       Show cached advisories or collect live package list
  fleet diagnostics <asset-id> [--run] Show cached diagnostics or run read-only bundle
  reports export --asset ID --format <json|csv|markdown|pdf> --out <path> [--days N]
                                       Export a Pro client maintenance report
";

pub fn sanitize_terminal_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c == ' ' || c == '\t' || !is_unsafe_display_char(c))
        .collect()
}

pub fn print_success(json_mode: bool, command_label: &str, value: &Value) {
    if json_mode {
        if let Ok(s) = serde_json::to_string_pretty(value) {
            println!("{s}");
        }
        return;
    }
    match command_label {
        "assets.list" => print_assets_table(value),
        "operations.list" => print_operations_table(value),
        _ => print_kv_summary(value),
    }
}

pub fn print_error(json_mode: bool, err: &AppError) {
    if json_mode {
        let payload = json!({
            "ok": false,
            "error": {
                "code": err.code,
                "message": err.message,
                "status": err.status,
            }
        });
        if let Ok(s) = serde_json::to_string_pretty(&payload) {
            eprintln!("{s}");
        }
    } else {
        eprintln!(
            "Error [{}]: {}",
            sanitize_terminal_text(&err.code),
            sanitize_terminal_text(&err.message)
        );
    }
}

fn print_assets_table(value: &Value) {
    let Some(list) = value.get("assets").and_then(Value::as_array) else {
        print_kv_summary(value);
        return;
    };
    if list.is_empty() {
        println!("No accessible assets found.");
        return;
    }
    println!("{:<36}  {:<24}  {:<8}  {:<22}  TAG", "ASSET ID", "NAME", "OS", "STATE");
    for item in list {
        let id = sanitize_terminal_text(item.get("id").and_then(Value::as_str).unwrap_or("-"));
        let name = sanitize_terminal_text(item.get("displayName").and_then(Value::as_str).unwrap_or("-"));
        let os = sanitize_terminal_text(item.get("osFamily").and_then(Value::as_str).unwrap_or("-"));
        let st = sanitize_terminal_text(item.get("managementState").and_then(Value::as_str).unwrap_or("-"));
        let tag = sanitize_terminal_text(item.get("tag").and_then(Value::as_str).unwrap_or("-"));
        println!("{id:<36}  {name:<24}  {os:<8}  {st:<22}  {tag}");
    }
}

fn print_operations_table(value: &Value) {
    let Some(list) = value.get("operations").and_then(Value::as_array) else {
        print_kv_summary(value);
        return;
    };
    if list.is_empty() {
        println!("No operations found.");
        return;
    }
    println!("{:<36}  {:<14}  {:<24}  UPDATED", "OPERATION ID", "STATUS", "KIND");
    for item in list {
        let id = sanitize_terminal_text(item.get("id").and_then(Value::as_str).unwrap_or("-"));
        let st = sanitize_terminal_text(item.get("status").and_then(Value::as_str).unwrap_or("-"));
        let kind = sanitize_terminal_text(item.get("kind").and_then(Value::as_str).unwrap_or("-"));
        let upd = sanitize_terminal_text(item.get("updatedAt").and_then(Value::as_str).unwrap_or("-"));
        println!("{id:<36}  {st:<14}  {kind:<24}  {upd}");
    }
}

fn print_kv_summary(value: &Value) {
    if let Some(obj) = value.as_object() {
        for (k, v) in obj {
            let rendered = match v {
                Value::String(s) => sanitize_terminal_text(s),
                Value::Null => "-".into(),
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                _ => sanitize_terminal_text(&serde_json::to_string(v).unwrap_or_default()),
            };
            println!("{}: {}", sanitize_terminal_text(k), rendered);
        }
    } else if let Ok(s) = serde_json::to_string_pretty(value) {
        println!("{}", sanitize_terminal_text(&s));
    }
}
