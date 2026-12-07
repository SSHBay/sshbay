//! Strict argument parser for `sshbay-cli` (`OS-14` & `PRO-11`).
//! Hard-rejects `--token` and `--code` command-line flags so secrets never appear in process arguments.

use crate::automation_types::validate_client_slug;
use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalOpts {
    pub json: bool,
    pub client_slug: Option<String>,
    pub token_stdin: bool,
    pub no_color: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Help,
    Version,
    Completion { shell: String },
    Doctor,
    AutomationStatus,
    Status,
    AuthPair { code_stdin: bool },
    AuthWhoami,
    AuthLogout,
    AssetsList { tag: Option<String>, os_family: Option<String> },
    AssetsShow { asset_id: String },
    AssetsStatus { asset_id: String },
    ChecksList { asset_id: Option<String> },
    ChecksShow { asset_id: String },
    ChecksRun { asset_id: String },
    TunnelsList { asset_id: Option<String> },
    OperationsList { asset_id: Option<String>, limit: Option<usize> },
    OperationsShow { operation_id: String },
    FleetStatus { tag: Option<String>, os_family: Option<String> },
    FleetPosture { asset_id: Option<String>, run: bool },
    FleetAdvisories { asset_id: Option<String>, severity: Option<String>, collect: bool },
    FleetDiagnostics { asset_id: String, run: bool },
    ReportsExport { asset_id: String, format: String, out: String, days: Option<u32> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCli {
    pub opts: GlobalOpts,
    pub command: CliCommand,
}

fn usage_err(msg: impl Into<String>) -> AppError {
    AppError::bad_request("invalidArguments", msg)
}

fn take_value(args: &[String], idx: &mut usize, flag: &str) -> AppResult<String> {
    if let Some((_, val)) = args[*idx].split_once('=') {
        if val.trim().is_empty() {
            return Err(usage_err(format!("Flag {flag} requires a non-empty value.")));
        }
        return Ok(val.to_string());
    }
    *idx += 1;
    let val = args
        .get(*idx)
        .cloned()
        .ok_or_else(|| usage_err(format!("Flag {flag} requires a value.")))?;
    if val.trim().is_empty() {
        return Err(usage_err(format!("Flag {flag} requires a non-empty value.")));
    }
    Ok(val)
}

/// Parses raw CLI arguments (excluding `argv[0]`).
pub fn parse_cli_args(raw_args: &[String]) -> AppResult<ParsedCli> {
    for arg in raw_args {
        if arg == "--token" || arg.starts_with("--token=") {
            return Err(AppError::bad_request(
                "bannedTokenFlag",
                "Passing secrets via --token on the command line is forbidden. Use paired Windows Credential Manager (--client <slug>) or pipe a temporary script token via --token-stdin.",
            ));
        }
        if arg == "--code" || arg.starts_with("--code=") {
            return Err(AppError::bad_request(
                "bannedTokenFlag",
                "Passing pairing codes via --code on the command line is forbidden. Enter the code interactively or use --code-stdin.",
            ));
        }
    }

    let mut opts = GlobalOpts::default();
    let mut rest = Vec::new();
    let mut want_help = false;
    let mut want_version = false;
    let mut i = 0;
    while i < raw_args.len() {
        let a = &raw_args[i];
        match a.as_str() {
            "-h" | "--help" => want_help = true,
            "-V" | "--version" => want_version = true,
            "--json" => opts.json = true,
            "--token-stdin" => opts.token_stdin = true,
            "--no-color" => opts.no_color = true,
            "--client" => {
                let v = take_value(raw_args, &mut i, "--client")?;
                opts.client_slug = Some(validate_client_slug(&v)?);
            }
            s if s.starts_with("--client=") => {
                let v = take_value(raw_args, &mut i, "--client")?;
                opts.client_slug = Some(validate_client_slug(&v)?);
            }
            _ => rest.push(a.clone()),
        }
        i += 1;
    }

    if want_help {
        return Ok(ParsedCli { opts, command: CliCommand::Help });
    }
    if want_version {
        return Ok(ParsedCli { opts, command: CliCommand::Version });
    }
    if rest.is_empty() {
        return Ok(ParsedCli { opts, command: CliCommand::Help });
    }

    let cmd = match rest[0].as_str() {
        "help" => CliCommand::Help,
        "version" => CliCommand::Version,
        "status" => {
            ensure_no_extra(&rest[1..], "status")?;
            CliCommand::Status
        }
        "doctor" => {
            ensure_no_extra(&rest[1..], "doctor")?;
            CliCommand::Doctor
        }
        "completion" => {
            if rest.len() != 2 {
                return Err(usage_err("Usage: sshbay-cli completion <pwsh|bash|zsh>"));
            }
            let sh = rest[1].to_ascii_lowercase();
            if !matches!(sh.as_str(), "pwsh" | "bash" | "zsh") {
                return Err(usage_err("Shell must be pwsh, bash, or zsh."));
            }
            CliCommand::Completion { shell: sh }
        }
        "automation" => {
            if rest.get(1).map(String::as_str) != Some("status") || rest.len() != 2 {
                return Err(usage_err("Usage: sshbay-cli automation status"));
            }
            CliCommand::AutomationStatus
        }
        "auth" => parse_auth(&rest[1..])?,
        "assets" => parse_assets(&rest[1..])?,
        "checks" => parse_checks(&rest[1..])?,
        "tunnels" => parse_tunnels(&rest[1..])?,
        "operations" => parse_operations(&rest[1..])?,
        "fleet" => parse_fleet(&rest[1..])?,
        "reports" => parse_reports(&rest[1..])?,
        other => return Err(usage_err(format!("Unknown command '{other}'. Run 'sshbay-cli --help'."))),
    };

    Ok(ParsedCli { opts, command: cmd })
}

fn ensure_no_extra(tail: &[String], name: &str) -> AppResult<()> {
    if !tail.is_empty() {
        return Err(usage_err(format!("Unexpected argument '{}' for '{name}'.", tail[0])));
    }
    Ok(())
}

fn parse_auth(tail: &[String]) -> AppResult<CliCommand> {
    match tail.first().map(String::as_str) {
        Some("pair") => {
            let mut code_stdin = false;
            for arg in &tail[1..] {
                if arg == "--code-stdin" {
                    code_stdin = true;
                } else {
                    return Err(usage_err(format!("Unknown flag '{arg}' for 'auth pair'.")));
                }
            }
            Ok(CliCommand::AuthPair { code_stdin })
        }
        Some("whoami") => {
            ensure_no_extra(&tail[1..], "auth whoami")?;
            Ok(CliCommand::AuthWhoami)
        }
        Some("logout") => {
            ensure_no_extra(&tail[1..], "auth logout")?;
            Ok(CliCommand::AuthLogout)
        }
        _ => Err(usage_err("Usage: sshbay-cli auth <pair|whoami|logout>")),
    }
}

fn parse_assets(tail: &[String]) -> AppResult<CliCommand> {
    match tail.first().map(String::as_str) {
        Some("list") => {
            let mut tag = None;
            let mut os_family = None;
            let mut i = 1;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--tag" => tag = Some(take_value(tail, &mut i, "--tag")?),
                    s if s.starts_with("--tag=") => tag = Some(take_value(tail, &mut i, "--tag")?),
                    "--os" => os_family = Some(take_value(tail, &mut i, "--os")?),
                    s if s.starts_with("--os=") => os_family = Some(take_value(tail, &mut i, "--os")?),
                    other => return Err(usage_err(format!("Unknown option '{other}' for 'assets list'."))),
                }
                i += 1;
            }
            Ok(CliCommand::AssetsList { tag, os_family })
        }
        Some("show") if tail.len() == 2 => Ok(CliCommand::AssetsShow {
            asset_id: tail[1].clone(),
        }),
        Some("status") if tail.len() == 2 => Ok(CliCommand::AssetsStatus {
            asset_id: tail[1].clone(),
        }),
        _ => Err(usage_err("Usage: sshbay-cli assets <list [--tag T] [--os O] | show <id> | status <id>>")),
    }
}

fn parse_checks(tail: &[String]) -> AppResult<CliCommand> {
    match tail.first().map(String::as_str) {
        Some("list") => {
            let mut asset_id = None;
            let mut i = 1;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--asset" => asset_id = Some(take_value(tail, &mut i, "--asset")?),
                    s if s.starts_with("--asset=") => asset_id = Some(take_value(tail, &mut i, "--asset")?),
                    other => return Err(usage_err(format!("Unknown option '{other}' for 'checks list'."))),
                }
                i += 1;
            }
            Ok(CliCommand::ChecksList { asset_id })
        }
        Some("show") if tail.len() == 2 => Ok(CliCommand::ChecksShow { asset_id: tail[1].clone() }),
        Some("run") if tail.len() == 2 => Ok(CliCommand::ChecksRun { asset_id: tail[1].clone() }),
        _ => Err(usage_err("Usage: sshbay-cli checks <list [--asset <id>] | show <id> | run <id>>")),
    }
}

fn parse_tunnels(tail: &[String]) -> AppResult<CliCommand> {
    if tail.first().map(String::as_str) != Some("list") {
        return Err(usage_err("Usage: sshbay-cli tunnels list [--asset <id>]"));
    }
    let mut asset_id = None;
    let mut i = 1;
    while i < tail.len() {
        match tail[i].as_str() {
            "--asset" => asset_id = Some(take_value(tail, &mut i, "--asset")?),
            s if s.starts_with("--asset=") => asset_id = Some(take_value(tail, &mut i, "--asset")?),
            other => return Err(usage_err(format!("Unknown option '{other}' for 'tunnels list'."))),
        }
        i += 1;
    }
    Ok(CliCommand::TunnelsList { asset_id })
}

fn parse_operations(tail: &[String]) -> AppResult<CliCommand> {
    match tail.first().map(String::as_str) {
        Some("list") => {
            let mut asset_id = None;
            let mut limit = None;
            let mut i = 1;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--asset" => asset_id = Some(take_value(tail, &mut i, "--asset")?),
                    s if s.starts_with("--asset=") => asset_id = Some(take_value(tail, &mut i, "--asset")?),
                    "--limit" => {
                        let v = take_value(tail, &mut i, "--limit")?;
                        let n = v.parse::<usize>().map_err(|_| usage_err("--limit must be a positive integer."))?;
                        if n == 0 { return Err(usage_err("--limit must be at least 1.")); }
                        limit = Some(n);
                    }
                    s if s.starts_with("--limit=") => {
                        let v = take_value(tail, &mut i, "--limit")?;
                        let n = v.parse::<usize>().map_err(|_| usage_err("--limit must be a positive integer."))?;
                        if n == 0 { return Err(usage_err("--limit must be at least 1.")); }
                        limit = Some(n);
                    }
                    other => return Err(usage_err(format!("Unknown option '{other}' for 'operations list'."))),
                }
                i += 1;
            }
            Ok(CliCommand::OperationsList { asset_id, limit })
        }
        Some("show") if tail.len() == 2 => Ok(CliCommand::OperationsShow {
            operation_id: tail[1].clone(),
        }),
        _ => Err(usage_err("Usage: sshbay-cli operations <list [--asset <id>] [--limit N] | show <op-id>>")),
    }
}

fn parse_fleet(tail: &[String]) -> AppResult<CliCommand> {
    match tail.first().map(String::as_str) {
        Some("status") => {
            let mut tag = None;
            let mut os_family = None;
            let mut i = 1;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--tag" => tag = Some(take_value(tail, &mut i, "--tag")?),
                    s if s.starts_with("--tag=") => tag = Some(take_value(tail, &mut i, "--tag")?),
                    "--os" => os_family = Some(take_value(tail, &mut i, "--os")?),
                    s if s.starts_with("--os=") => os_family = Some(take_value(tail, &mut i, "--os")?),
                    other => return Err(usage_err(format!("Unknown option '{other}' for 'fleet status'."))),
                }
                i += 1;
            }
            Ok(CliCommand::FleetStatus { tag, os_family })
        }
        Some("posture") => {
            let mut asset_id = None;
            let mut run = false;
            let mut i = 1;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--asset" => asset_id = Some(take_value(tail, &mut i, "--asset")?),
                    s if s.starts_with("--asset=") => asset_id = Some(take_value(tail, &mut i, "--asset")?),
                    "--run" => run = true,
                    other => return Err(usage_err(format!("Unknown option '{other}' for 'fleet posture'."))),
                }
                i += 1;
            }
            Ok(CliCommand::FleetPosture { asset_id, run })
        }
        Some("advisories") => {
            let mut asset_id = None;
            let mut severity = None;
            let mut collect = false;
            let mut i = 1;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--asset" => asset_id = Some(take_value(tail, &mut i, "--asset")?),
                    s if s.starts_with("--asset=") => asset_id = Some(take_value(tail, &mut i, "--asset")?),
                    "--severity" => severity = Some(take_value(tail, &mut i, "--severity")?),
                    s if s.starts_with("--severity=") => severity = Some(take_value(tail, &mut i, "--severity")?),
                    "--collect" => collect = true,
                    other => return Err(usage_err(format!("Unknown option '{other}' for 'fleet advisories'."))),
                }
                i += 1;
            }
            Ok(CliCommand::FleetAdvisories { asset_id, severity, collect })
        }
        Some("diagnostics") => {
            let mut asset_id = None;
            let mut run = false;
            for arg in &tail[1..] {
                if arg == "--run" {
                    run = true;
                } else if !arg.starts_with('-') && asset_id.is_none() {
                    asset_id = Some(arg.clone());
                } else {
                    return Err(usage_err("Usage: sshbay-cli fleet diagnostics <asset-id> [--run]"));
                }
            }
            let asset_id = asset_id.ok_or_else(|| usage_err("Usage: sshbay-cli fleet diagnostics <asset-id> [--run]"))?;
            Ok(CliCommand::FleetDiagnostics { asset_id, run })
        }
        _ => Err(usage_err("Usage: sshbay-cli fleet <status|posture|advisories|diagnostics>")),
    }
}

fn parse_reports(tail: &[String]) -> AppResult<CliCommand> {
    if tail.first().map(String::as_str) != Some("export") {
        return Err(usage_err("Usage: sshbay-cli reports export --asset <id> --format <json|csv|markdown|pdf> --out <path> [--days N]"));
    }
    let mut asset_id = None;
    let mut format = None;
    let mut out = None;
    let mut days = None;
    let mut i = 1;
    while i < tail.len() {
        match tail[i].as_str() {
            "--asset" => asset_id = Some(take_value(tail, &mut i, "--asset")?),
            s if s.starts_with("--asset=") => asset_id = Some(take_value(tail, &mut i, "--asset")?),
            "--format" => format = Some(take_value(tail, &mut i, "--format")?.to_ascii_lowercase()),
            s if s.starts_with("--format=") => format = Some(take_value(tail, &mut i, "--format")?.to_ascii_lowercase()),
            "--out" => out = Some(take_value(tail, &mut i, "--out")?),
            s if s.starts_with("--out=") => out = Some(take_value(tail, &mut i, "--out")?),
            "--days" => {
                let v = take_value(tail, &mut i, "--days")?;
                days = Some(v.parse::<u32>().map_err(|_| usage_err("--days must be an integer."))?);
            }
            s if s.starts_with("--days=") => {
                let v = take_value(tail, &mut i, "--days")?;
                days = Some(v.parse::<u32>().map_err(|_| usage_err("--days must be an integer."))?);
            }
            other => return Err(usage_err(format!("Unknown option '{other}' for 'reports export'."))),
        }
        i += 1;
    }
    let asset_id = asset_id.ok_or_else(|| usage_err("--asset <id> is required for reports export."))?;
    let format = format.ok_or_else(|| usage_err("--format <json|csv|markdown|pdf> is required."))?;
    if !matches!(format.as_str(), "json" | "csv" | "markdown" | "pdf") {
        return Err(usage_err("Format must be json, csv, markdown, or pdf."));
    }
    let out = out.ok_or_else(|| usage_err("--out <path> is required for reports export."))?;
    Ok(CliCommand::ReportsExport { asset_id, format, out, days })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn rejects_banned_token_and_code_flags() {
        assert_eq!(parse_cli_args(&vec_s(&["--token", "sba_v1_abc", "status"])).unwrap_err().code, "bannedTokenFlag");
        assert_eq!(parse_cli_args(&vec_s(&["status", "--token=sba_v1_abc"])).unwrap_err().code, "bannedTokenFlag");
        assert_eq!(parse_cli_args(&vec_s(&["auth", "pair", "--code", "sbp_1234"])).unwrap_err().code, "bannedTokenFlag");
    }

    #[test]
    fn parses_core_and_pro_commands_cleanly() {
        let p = parse_cli_args(&vec_s(&["--json", "--client", "ci-bot", "--token-stdin", "assets", "list", "--tag", "prod"])).unwrap();
        assert!(p.opts.json && p.opts.token_stdin && p.opts.client_slug.as_deref() == Some("ci-bot"));
        assert_eq!(p.command, CliCommand::AssetsList { tag: Some("prod".into()), os_family: None });

        let r = parse_cli_args(&vec_s(&["reports", "export", "--asset", "a1", "--format", "PDF", "--out", "r.pdf", "--days", "30"])).unwrap();
        assert_eq!(r.command, CliCommand::ReportsExport { asset_id: "a1".into(), format: "pdf".into(), out: "r.pdf".into(), days: Some(30) });

        let v = parse_cli_args(&vec_s(&["--version", "--json"])).unwrap();
        assert!(v.opts.json && v.command == CliCommand::Version);
        assert!(parse_cli_args(&vec_s(&["assets", "list", "--tag", ""])).is_err());
        assert!(parse_cli_args(&vec_s(&["operations", "list", "--limit", "0"])).is_err());
    }
}
