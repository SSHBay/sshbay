//! Mutual-authenticated Windows Named Pipe client shared by `sshbay-cli.exe` and `sshbay-mcp.exe`.
//! Verifies Layer 1 server process identity BEFORE sending 1 byte, and Layer 2 server HMAC-SHA256
//! proof BEFORE sending requests or deriving/accepting credentials.

use crate::automation_crypto::{
    canonical_json_bytes, compute_client_request_mac, compute_pair_client_mac,
    compute_pair_confirm_mac, compute_pair_server_mac, compute_server_challenge_mac,
    compute_server_response_mac, derive_paired_client_key, derive_pairing_key, generate_nonce_hex,
    validate_nonce_hex, validate_pairing_code, verify_mac_hex,
};
use crate::automation_pipe::{
    read_bounded_line, write_frame, HANDSHAKE_TIMEOUT, MAX_REQUEST_FRAME_BYTES,
    MAX_RESPONSE_FRAME_BYTES, REQUEST_TIMEOUT,
};
use crate::automation_pipe_win::{ServerExePolicy, VerifiedPipeServer};
use crate::automation_types::{
    validate_client_slug, AutomationScope, ClientKind, ClientWireFrame, ServerWireFrame,
    AUTOMATION_PROTOCOL_VERSION,
};
use crate::error::{AppError, AppResult};
use serde_json::Value;
use std::time::Duration;
use tokio::io::BufReader;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct PairedClientResult {
    pub client_id: String,
    pub client_slug: String,
    pub client_kind: ClientKind,
    pub scopes: Vec<AutomationScope>,
    pub key: Zeroizing<[u8; 32]>,
    pub verified_server: VerifiedPipeServer,
}

#[cfg(windows)]
async fn open_pipe_client_with_retry(
    pipe_name: &str,
) -> AppResult<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    use windows_sys::Win32::Storage::FileSystem::{SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT};

    const ERROR_PIPE_BUSY: i32 = 231;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        match ClientOptions::new()
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS)
            .open(pipe_name)
        {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(e) => {
                return Err(AppError::unavailable(
                    "desktopNotRunning",
                    format!(
                        "Could not connect to running SSHBay Desktop local automation pipe ({e}). Start SSHBay Desktop and enable Local Automation in Settings."
                    ),
                ));
            }
        }
    }
}

/// Checks whether the expected SSHBay Named Pipe exists and passes Layer 1 server process verification.
#[cfg(windows)]
pub async fn probe_pipe_server_identity(
    pipe_name: &str,
    policy: ServerExePolicy,
) -> AppResult<VerifiedPipeServer> {
    use crate::automation_pipe_win::verify_pipe_server_process;

    let client = open_pipe_client_with_retry(pipe_name).await?;
    verify_pipe_server_process(&client, policy)
}

/// Pairs a CLI or MCP client with running SSHBay Desktop using mutual HMAC-SHA256 verification.
/// Verifies the server process identity BEFORE sending any bytes, and never sends `pairing_code` over the pipe.
#[cfg(windows)]
pub async fn pipe_pair_client(
    pipe_name: &str,
    kind: ClientKind,
    slug: &str,
    pairing_code: &str,
    policy: ServerExePolicy,
) -> AppResult<PairedClientResult> {
    use crate::automation_pipe_win::verify_pipe_server_process;

    let clean_slug = validate_client_slug(slug)?;
    let clean_code = validate_pairing_code(pairing_code)?;
    let k_pair = derive_pairing_key(&clean_code);
    let client = open_pipe_client_with_retry(pipe_name).await?;
    let verified_server = verify_pipe_server_process(&client, policy)?;

    let (read_half, mut write_half) = tokio::io::split(client);
    let mut reader = BufReader::new(read_half);

    let client_nonce_hex = generate_nonce_hex();
    let client_nonce = validate_nonce_hex(&client_nonce_hex)?;
    write_frame(
        &mut write_half,
        &ClientWireFrame::PairHello {
            protocol_version: AUTOMATION_PROTOCOL_VERSION,
            client_kind: kind,
            client_slug: clean_slug.clone(),
            client_nonce_hex,
        },
        MAX_REQUEST_FRAME_BYTES,
    )
    .await?;

    let challenge_line = read_bounded_line(&mut reader, MAX_RESPONSE_FRAME_BYTES, HANDSHAKE_TIMEOUT)
        .await?
        .ok_or_else(|| AppError::new(401, "pipeServerAuthFailed", "Pipe closed before server pairing challenge."))?;
    let (server_nonce, server_pair_mac_hex) = match serde_json::from_str::<ServerWireFrame>(&challenge_line)
        .map_err(|_| AppError::new(401, "pipeServerAuthFailed", "Malformed server pairing challenge."))?
    {
        ServerWireFrame::PairChallenge {
            protocol_version: AUTOMATION_PROTOCOL_VERSION,
            server_nonce_hex,
            server_pair_mac_hex,
        } => (validate_nonce_hex(&server_nonce_hex)?, server_pair_mac_hex),
        ServerWireFrame::Error { error } => return Err(error),
        _ => {
            return Err(AppError::new(
                401,
                "pipeServerAuthFailed",
                "Unexpected server frame during pairing challenge.",
            ));
        }
    };

    let expected_server_mac = compute_pair_server_mac(&k_pair, pipe_name, kind, &clean_slug, &client_nonce, &server_nonce);
    if !verify_mac_hex(&expected_server_mac, &server_pair_mac_hex) {
        return Err(AppError::new(
            401,
            "pipeServerAuthFailed",
            "Named Pipe server failed pairing code proof (wrong pairing code or untrusted pipe server).",
        ));
    }

    let client_pair_mac = compute_pair_client_mac(&k_pair, pipe_name, kind, &clean_slug, &client_nonce, &server_nonce);
    let derived_key = derive_paired_client_key(&k_pair, pipe_name, kind, &clean_slug, &client_nonce, &server_nonce);
    write_frame(
        &mut write_half,
        &ClientWireFrame::PairConfirm {
            client_pair_mac_hex: hex::encode(client_pair_mac),
        },
        MAX_REQUEST_FRAME_BYTES,
    )
    .await?;

    let ok_line = read_bounded_line(&mut reader, MAX_RESPONSE_FRAME_BYTES, HANDSHAKE_TIMEOUT)
        .await?
        .ok_or_else(|| AppError::new(401, "pipeServerAuthFailed", "Pipe closed before pairing confirmation."))?;
    match serde_json::from_str::<ServerWireFrame>(&ok_line)
        .map_err(|_| AppError::new(401, "pipeServerAuthFailed", "Malformed pairing confirmation frame."))?
    {
        ServerWireFrame::PairOk {
            client_id,
            client_slug,
            client_kind,
            scopes,
            confirm_mac_hex,
        } => {
            if client_slug != clean_slug || client_kind != kind {
                return Err(AppError::new(
                    401,
                    "pipeServerAuthFailed",
                    "Server pairing confirmation returned unexpected client slug or kind.",
                ));
            }
            let expected_confirm = compute_pair_confirm_mac(
                &derived_key,
                pipe_name,
                kind,
                &client_slug,
                &client_nonce,
                &server_nonce,
                &client_id,
            );
            if !verify_mac_hex(&expected_confirm, &confirm_mac_hex) {
                return Err(AppError::new(
                    401,
                    "pipeServerAuthFailed",
                    "Server confirmation MAC failed verification after key derivation.",
                ));
            }
            Ok(PairedClientResult {
                client_id,
                client_slug,
                client_kind,
                scopes,
                key: derived_key,
                verified_server,
            })
        }
        ServerWireFrame::Error { error } => Err(error),
        _ => Err(AppError::new(401, "pipeServerAuthFailed", "Unexpected pairing result frame.")),
    }
}

#[cfg(windows)]
pub struct AutomationClientConnection {
    pipe_name: String,
    kind: ClientKind,
    slug: String,
    key: Zeroizing<[u8; 32]>,
    client_nonce: [u8; 32],
    server_nonce: [u8; 32],
    seq: u64,
    pub lifecycle_epoch: u64,
    pub verified_server: VerifiedPipeServer,
    reader: BufReader<tokio::io::ReadHalf<tokio::net::windows::named_pipe::NamedPipeClient>>,
    writer: tokio::io::WriteHalf<tokio::net::windows::named_pipe::NamedPipeClient>,
}

#[cfg(windows)]
impl AutomationClientConnection {
    /// Connects to the SSHBay Named Pipe, verifies server PID/SID/exe/Authenticode (Layer 1)
    /// BEFORE writing a single byte, and verifies the server's HMAC-SHA256 challenge MAC (Layer 2)
    /// BEFORE sending any authenticated request.
    pub async fn connect(
        pipe_name: &str,
        kind: ClientKind,
        slug: &str,
        key: &[u8; 32],
        policy: ServerExePolicy,
    ) -> AppResult<Self> {
        use crate::automation_pipe_win::verify_pipe_server_process;

        let clean_slug = validate_client_slug(slug)?;
        let client = open_pipe_client_with_retry(pipe_name).await?;
        let verified_server = verify_pipe_server_process(&client, policy)?;
        let (read_half, mut write_half) = tokio::io::split(client);
        let mut reader = BufReader::new(read_half);

        let client_nonce_hex = generate_nonce_hex();
        let client_nonce = validate_nonce_hex(&client_nonce_hex)?;
        write_frame(
            &mut write_half,
            &ClientWireFrame::Hello {
                protocol_version: AUTOMATION_PROTOCOL_VERSION,
                client_kind: kind,
                client_slug: clean_slug.clone(),
                client_nonce_hex,
            },
            MAX_REQUEST_FRAME_BYTES,
        )
        .await?;

        let line = read_bounded_line(&mut reader, MAX_RESPONSE_FRAME_BYTES, HANDSHAKE_TIMEOUT)
            .await?
            .ok_or_else(|| AppError::new(401, "pipeServerAuthFailed", "Pipe closed before server challenge."))?;
        let (server_nonce, server_mac_hex, lifecycle_epoch) =
            match serde_json::from_str::<ServerWireFrame>(&line)
                .map_err(|_| AppError::new(401, "pipeServerAuthFailed", "Malformed server challenge."))?
            {
                ServerWireFrame::Challenge {
                    protocol_version: AUTOMATION_PROTOCOL_VERSION,
                    server_nonce_hex,
                    server_mac_hex,
                    lifecycle_epoch,
                } => (validate_nonce_hex(&server_nonce_hex)?, server_mac_hex, lifecycle_epoch),
                ServerWireFrame::Error { error } => return Err(error),
                _ => {
                    return Err(AppError::new(
                        401,
                        "pipeServerAuthFailed",
                        "Unexpected frame during server challenge.",
                    ));
                }
            };

        let expected_server_mac = compute_server_challenge_mac(
            key,
            pipe_name,
            kind,
            &clean_slug,
            &client_nonce,
            &server_nonce,
            lifecycle_epoch,
        );
        if !verify_mac_hex(&expected_server_mac, &server_mac_hex) {
            return Err(AppError::new(
                401,
                "pipeServerAuthFailed",
                "Named Pipe server failed HMAC-SHA256 authentication challenge; refusing to send request.",
            ));
        }

        Ok(Self {
            pipe_name: pipe_name.to_string(),
            kind,
            slug: clean_slug,
            key: Zeroizing::new(*key),
            client_nonce,
            server_nonce,
            seq: 0,
            lifecycle_epoch,
            verified_server,
            reader,
            writer: write_half,
        })
    }

    pub async fn call(&mut self, capability: &str, args: Value) -> AppResult<Value> {
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let args_bytes = canonical_json_bytes(&args)?;
        let client_mac = compute_client_request_mac(
            &self.key,
            &self.pipe_name,
            self.kind,
            &self.slug,
            &self.client_nonce,
            &self.server_nonce,
            seq,
            capability,
            &args_bytes,
        );
        write_frame(
            &mut self.writer,
            &ClientWireFrame::Request {
                seq,
                capability: capability.to_string(),
                args,
                client_mac_hex: hex::encode(client_mac),
            },
            MAX_REQUEST_FRAME_BYTES,
        )
        .await?;

        let line = read_bounded_line(&mut self.reader, MAX_RESPONSE_FRAME_BYTES, REQUEST_TIMEOUT)
            .await?
            .ok_or_else(|| AppError::new(401, "sessionInvalidated", "SSHBay Desktop closed the automation pipe."))?;
        match serde_json::from_str::<ServerWireFrame>(&line)
            .map_err(|_| AppError::new(401, "pipeServerAuthFailed", "Malformed response frame from server."))?
        {
            ServerWireFrame::Response {
                seq: resp_seq,
                ok,
                payload,
                error,
                response_mac_hex,
            } => {
                if resp_seq != seq {
                    return Err(AppError::new(401, "pipeServerAuthFailed", "Mismatched response sequence number."));
                }
                let body_val = if ok {
                    payload.clone().unwrap_or(Value::Null)
                } else {
                    serde_json::to_value(error.as_ref()).unwrap_or(Value::Null)
                };
                let body_bytes = canonical_json_bytes(&body_val)?;
                let expected_resp_mac = compute_server_response_mac(
                    &self.key,
                    &self.pipe_name,
                    self.kind,
                    &self.slug,
                    &self.client_nonce,
                    &self.server_nonce,
                    seq,
                    ok,
                    &body_bytes,
                );
                if !verify_mac_hex(&expected_resp_mac, &response_mac_hex) {
                    return Err(AppError::new(
                        401,
                        "pipeServerAuthFailed",
                        "Server response MAC failed verification.",
                    ));
                }
                if ok {
                    Ok(payload.unwrap_or(Value::Null))
                } else {
                    Err(error.unwrap_or_else(|| AppError::internal("Unknown server error.")))
                }
            }
            ServerWireFrame::Error { error } => Err(error),
            _ => Err(AppError::new(401, "pipeServerAuthFailed", "Unexpected response frame.")),
        }
    }
}
