//! Native console CLI binary (`sshbay-cli.exe`) for SSHBay Core and Pro.
//! Connects to running SSHBay Desktop over a mutually authenticated Windows Named Pipe.

use serde_json::{json, Value};
use sshbay_lib::automation_credman::{delete_credential, read_credential, store_credential};
use sshbay_lib::automation_crypto::{decode_client_token, encode_client_token};
use sshbay_lib::automation_pipe_win::ServerExePolicy;
use sshbay_lib::automation_types::{exit_codes, validate_client_slug, ClientKind};
use sshbay_lib::cli_doctor::{completion_script, resolve_user_pipe_identity, run_offline_doctor};
use sshbay_lib::cli_output::{print_error, print_success, CLI_HELP_TEXT};
use sshbay_lib::cli_parse::{parse_cli_args, CliCommand, GlobalOpts};
use sshbay_lib::error::{AppError, AppResult};
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use zeroize::Zeroizing;

#[cfg(windows)]
static SAVED_CONSOLE_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(windows)]
static SAVED_CONSOLE_HANDLE: AtomicUsize = AtomicUsize::new(0);
#[cfg(windows)]
static SAVED_CONSOLE_MODE: AtomicU32 = AtomicU32::new(0);

#[cfg(windows)]
fn restore_saved_console_echo() {
    if SAVED_CONSOLE_ACTIVE.swap(false, Ordering::SeqCst) {
        let handle = SAVED_CONSOLE_HANDLE.load(Ordering::SeqCst) as windows_sys::Win32::Foundation::HANDLE;
        let orig = SAVED_CONSOLE_MODE.load(Ordering::SeqCst);
        if !handle.is_null() {
            unsafe {
                let _ = windows_sys::Win32::System::Console::SetConsoleMode(handle, orig);
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match parse_cli_args(&raw_args) {
        Ok(p) => p,
        Err(err) => {
            let json_mode = raw_args.iter().any(|a| a == "--json");
            print_error(json_mode, &err);
            std::process::exit(exit_codes::for_error(&err));
        }
    };
    let json_mode = parsed.opts.json;
    let code = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            #[cfg(windows)]
            restore_saved_console_echo();
            if !json_mode {
                eprintln!("\nInterrupted.");
            }
            exit_codes::INTERRUPTED
        }
        res = execute(parsed.opts, parsed.command) => match res {
            Ok(()) => exit_codes::OK,
            Err(err) => {
                print_error(json_mode, &err);
                exit_codes::for_error(&err)
            }
        }
    };
    std::process::exit(code);
}

fn resolve_client_slug(opts: &GlobalOpts) -> AppResult<String> {
    if let Some(ref s) = opts.client_slug {
        return Ok(s.clone());
    }
    if let Ok(env_slug) = std::env::var("SSHBAY_AUTOMATION_CLIENT") {
        if !env_slug.trim().is_empty() {
            return validate_client_slug(&env_slug);
        }
    }
    Ok("default".into())
}

#[cfg(windows)]
struct ConsoleEchoGuard;

#[cfg(windows)]
impl ConsoleEchoGuard {
    fn disable_echo() -> Option<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
        };
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut orig_mode: u32 = 0;
        if unsafe { GetConsoleMode(handle, &mut orig_mode) } == 0 {
            return None;
        }
        let next = orig_mode & !ENABLE_ECHO_INPUT;
        if unsafe { SetConsoleMode(handle, next) } == 0 {
            return None;
        }
        SAVED_CONSOLE_HANDLE.store(handle as usize, Ordering::SeqCst);
        SAVED_CONSOLE_MODE.store(orig_mode, Ordering::SeqCst);
        SAVED_CONSOLE_ACTIVE.store(true, Ordering::SeqCst);
        Some(Self)
    }
}

#[cfg(windows)]
impl Drop for ConsoleEchoGuard {
    fn drop(&mut self) {
        restore_saved_console_echo();
    }
}

async fn read_secret_line_async(prompt: Option<&'static str>, hide_console_echo: bool) -> AppResult<Zeroizing<String>> {
    tokio::task::spawn_blocking(move || read_secret_line_from_stdin(prompt, hide_console_echo))
        .await
        .map_err(|e| AppError::internal(format!("Stdin reader task failed: {e}")))?
}

fn read_secret_line_from_stdin(prompt: Option<&str>, hide_console_echo: bool) -> AppResult<Zeroizing<String>> {
    const MAX_STDIN_SECRET_BYTES: u64 = 4096;
    if let Some(p) = prompt {
        eprint!("{p}");
        let _ = io::stderr().flush();
    }
    #[cfg(windows)]
    let echo_guard = if hide_console_echo {
        ConsoleEchoGuard::disable_echo()
    } else {
        None
    };
    #[cfg(not(windows))]
    let _ = hide_console_echo;

    let mut raw = Zeroizing::new(Vec::new());
    let stdin = io::stdin();
    let mut limited = stdin.lock().take(MAX_STDIN_SECRET_BYTES + 1);
    let read_res = limited.read_until(b'\n', &mut raw);

    #[cfg(windows)]
    if echo_guard.is_some() {
        drop(echo_guard);
        eprintln!();
    }

    read_res.map_err(|e| {
        AppError::bad_request("invalidArguments", format!("Could not read secret from stdin: {e}"))
    })?;
    if raw.len() as u64 > MAX_STDIN_SECRET_BYTES {
        return Err(AppError::bad_request(
            "invalidArguments",
            "Credential or code on stdin exceeded 4096 bytes.",
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| AppError::bad_request("invalidArguments", "Stdin secret must be valid UTF-8."))?;
    let trimmed = Zeroizing::new(text.trim().to_string());
    if trimmed.is_empty() {
        return Err(AppError::new(401, "authFailed", "No credential or code was provided on stdin."));
    }
    Ok(trimmed)
}

async fn load_cli_key(opts: &GlobalOpts, pipe_tag: &str, slug: &str) -> AppResult<Zeroizing<[u8; 32]>> {
    if opts.token_stdin {
        let tok = read_secret_line_async(None, false).await?;
        return decode_client_token(&tok);
    }
    if let Ok(env_tok) = std::env::var("SSHBAY_AUTOMATION_TOKEN") {
        if !env_tok.trim().is_empty() {
            let z = Zeroizing::new(env_tok);
            return decode_client_token(&z);
        }
    }
    let stored = read_credential(ClientKind::Cli, pipe_tag, slug)?.ok_or_else(|| {
        AppError::new(
            401,
            "unauthorized",
            format!("No paired CLI credential found for client '{slug}'. Run 'sshbay-cli auth pair --client {slug}' first."),
        )
    })?;
    decode_client_token(&stored)
}

fn resolve_out_path(raw: &str) -> AppResult<String> {
    let p = PathBuf::from(raw.trim());
    if p.as_os_str().is_empty() {
        return Err(AppError::bad_request("invalidArguments", "--out path cannot be empty."));
    }
    let abs = if p.is_absolute() {
        p
    } else {
        std::env::current_dir()
            .map_err(|e| AppError::internal(format!("Could not determine current working directory: {e}")))?
            .join(p)
    };
    Ok(abs.to_string_lossy().into_owned())
}

async fn execute(opts: GlobalOpts, cmd: CliCommand) -> AppResult<()> {
    match cmd {
        CliCommand::Help => {
            print!("{CLI_HELP_TEXT}");
            Ok(())
        }
        CliCommand::Version => {
            if opts.json {
                print_success(true, "version", &json!({ "name": "sshbay-cli", "version": env!("CARGO_PKG_VERSION") }));
            } else {
                println!("sshbay-cli {}", env!("CARGO_PKG_VERSION"));
            }
            Ok(())
        }
        CliCommand::Completion { shell } => {
            print!("{}", completion_script(&shell));
            Ok(())
        }
        CliCommand::Doctor => {
            let slug = resolve_client_slug(&opts)?;
            let report = run_offline_doctor(&slug, ServerExePolicy::default_for_build()).await?;
            print_success(opts.json, "doctor", &report);
            Ok(())
        }
        CliCommand::AutomationStatus => run_automation_status(&opts).await,
        CliCommand::AuthLogout => {
            let slug = resolve_client_slug(&opts)?;
            let (_, pipe_tag, _) = resolve_user_pipe_identity()?;
            let removed = delete_credential(ClientKind::Cli, &pipe_tag, &slug)?;
            print_success(
                opts.json,
                "auth.logout",
                &json!({
                    "clientSlug": slug,
                    "removed": removed,
                    "note": "Removed local Windows Credential Manager entry. Revoke this client in SSHBay Desktop Settings to invalidate server-side access.",
                }),
            );
            Ok(())
        }
        CliCommand::AuthPair { code_stdin } => run_pair(&opts, code_stdin).await,
        other => run_ipc_command(opts, other).await,
    }
}

async fn run_automation_status(opts: &GlobalOpts) -> AppResult<()> {
    let slug = resolve_client_slug(opts)?;
    let policy = ServerExePolicy::default_for_build();
    let mut report = run_offline_doctor(&slug, policy).await?;
    #[cfg(windows)]
    if report.get("pipeServerVerified").and_then(Value::as_bool) == Some(true) {
        if let Ok((_, pipe_tag, pipe_name)) = resolve_user_pipe_identity() {
            match load_cli_key(opts, &pipe_tag, &slug).await {
                Ok(key) => {
                    match sshbay_lib::automation_pipe_client::AutomationClientConnection::connect(
                        &pipe_name,
                        ClientKind::Cli,
                        &slug,
                        &key,
                        policy,
                    )
                    .await
                    {
                        Ok(mut conn) => match conn.call("auth.whoami", Value::Null).await {
                            Ok(live) => {
                                if let Some(obj) = report.as_object_mut() {
                                    obj.insert("onlineVerified".into(), json!(true));
                                    obj.insert("liveClient".into(), live);
                                }
                            }
                            Err(err) => {
                                if let Some(obj) = report.as_object_mut() {
                                    obj.insert("onlineVerified".into(), json!(false));
                                    obj.insert("onlineError".into(), json!(err.code));
                                }
                            }
                        },
                        Err(err) => {
                            if let Some(obj) = report.as_object_mut() {
                                obj.insert("onlineVerified".into(), json!(false));
                                obj.insert("onlineError".into(), json!(err.code));
                            }
                        }
                    }
                }
                Err(err) if opts.token_stdin => return Err(err),
                Err(err) => {
                    if let Some(obj) = report.as_object_mut() {
                        obj.insert("onlineVerified".into(), json!(false));
                        obj.insert("onlineError".into(), json!(err.code));
                    }
                }
            }
        }
    }
    print_success(opts.json, "automation.status", &report);
    Ok(())
}

#[cfg(windows)]
async fn run_pair(opts: &GlobalOpts, code_stdin: bool) -> AppResult<()> {
    let slug = resolve_client_slug(opts)?;
    let (_, pipe_tag, pipe_name) = resolve_user_pipe_identity()?;
    let code = if code_stdin {
        read_secret_line_async(None, false).await?
    } else {
        read_secret_line_async(Some("Enter 60-second SSHBay pairing code (sbp_...): "), true).await?
    };
    let paired = sshbay_lib::automation_pipe_client::pipe_pair_client(
        &pipe_name,
        ClientKind::Cli,
        &slug,
        &code,
        ServerExePolicy::default_for_build(),
    )
    .await?;
    let token = encode_client_token(&paired.key);
    let target = store_credential(ClientKind::Cli, &pipe_tag, &paired.client_slug, &token)?;
    print_success(
        opts.json,
        "auth.pair",
        &json!({
            "paired": true,
            "clientId": paired.client_id,
            "clientSlug": paired.client_slug,
            "clientKind": paired.client_kind,
            "scopes": paired.scopes,
            "credentialTarget": target,
        }),
    );
    Ok(())
}

#[cfg(not(windows))]
async fn run_pair(_opts: &GlobalOpts, _code_stdin: bool) -> AppResult<()> {
    Err(AppError::unavailable("pipeUnavailable", "Named Pipe pairing is only available on Windows."))
}

#[cfg(windows)]
async fn run_ipc_command(opts: GlobalOpts, cmd: CliCommand) -> AppResult<()> {
    let slug = resolve_client_slug(&opts)?;
    let (_, pipe_tag, pipe_name) = resolve_user_pipe_identity()?;
    let key = load_cli_key(&opts, &pipe_tag, &slug).await?;
    let mut conn = sshbay_lib::automation_pipe_client::AutomationClientConnection::connect(
        &pipe_name,
        ClientKind::Cli,
        &slug,
        &key,
        ServerExePolicy::default_for_build(),
    )
    .await?;

    let (cap, label, args): (&str, &str, Value) = match cmd {
        CliCommand::Status => ("core.status", "status", Value::Null),
        CliCommand::AuthWhoami => ("auth.whoami", "auth.whoami", Value::Null),
        CliCommand::AssetsList { tag, os_family } => ("core.assets.list", "assets.list", json!({ "tag": tag, "osFamily": os_family })),
        CliCommand::AssetsShow { asset_id } => ("core.assets.get", "assets.show", json!({ "assetId": asset_id })),
        CliCommand::AssetsStatus { asset_id } => ("core.assets.status", "assets.status", json!({ "assetId": asset_id })),
        CliCommand::ChecksList { asset_id } => ("core.checks.list", "checks.list", json!({ "assetId": asset_id })),
        CliCommand::ChecksShow { asset_id } => ("core.checks.list", "checks.show", json!({ "assetId": asset_id })),
        CliCommand::ChecksRun { asset_id } => ("core.checks.run", "checks.run", json!({ "assetId": asset_id })),
        CliCommand::TunnelsList { asset_id } => ("core.tunnels.list", "tunnels.list", json!({ "assetId": asset_id })),
        CliCommand::OperationsList { asset_id, limit } => ("core.operations.list", "operations.list", json!({ "assetId": asset_id, "limit": limit })),
        CliCommand::OperationsShow { operation_id } => ("core.operations.status", "operations.show", json!({ "operationId": operation_id })),
        CliCommand::FleetStatus { tag, os_family } => ("pro.fleet.status", "fleet.status", json!({ "tag": tag, "osFamily": os_family })),
        CliCommand::FleetPosture { asset_id, run } => (if run { "pro.posture.run" } else { "pro.posture.get" }, "fleet.posture", json!({ "assetId": asset_id })),
        CliCommand::FleetAdvisories { asset_id, severity, collect } => (if collect { "pro.advisories.collect" } else { "pro.advisories.get" }, "fleet.advisories", json!({ "assetId": asset_id, "severity": severity })),
        CliCommand::FleetDiagnostics { asset_id, run } => (if run { "pro.diagnostics.run" } else { "pro.diagnostics.get" }, "fleet.diagnostics", json!({ "assetId": asset_id })),
        CliCommand::ReportsExport { asset_id, format, out, days } => {
            let abs_out = resolve_out_path(&out)?;
            ("pro.reports.export", "reports.export", json!({ "assetId": asset_id, "format": format, "outPath": abs_out, "days": days }))
        }
        _ => return Ok(()),
    };

    let result = conn.call(cap, args).await?;
    print_success(opts.json, label, &result);
    Ok(())
}

#[cfg(not(windows))]
async fn run_ipc_command(_opts: GlobalOpts, _cmd: CliCommand) -> AppResult<()> {
    Err(AppError::unavailable("pipeUnavailable", "Named Pipe IPC is only available on Windows."))
}
