//! Server-side mutual-authenticated pairing handshake over Windows Named Pipe (`sbp_...` -> `K_client`).

#[cfg(windows)]
use crate::automation_crypto::{
    compute_pair_client_mac, compute_pair_confirm_mac, compute_pair_server_mac,
    derive_paired_client_key, generate_nonce_hex, validate_nonce_hex, verify_mac_hex,
};
#[cfg(windows)]
use crate::automation_pipe::{
    read_bounded_line, watch_signalled, write_frame, HANDSHAKE_TIMEOUT, MAX_REQUEST_FRAME_BYTES,
    MAX_RESPONSE_FRAME_BYTES,
};
#[cfg(windows)]
use crate::automation_types::{
    ClientKind, ClientWireFrame, ServerWireFrame, AUTOMATION_PROTOCOL_VERSION,
};
#[cfg(windows)]
use crate::error::AppError;
#[cfg(windows)]
use crate::state::AppState;
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
#[cfg(windows)]
use tokio::sync::watch;

#[cfg(windows)]
async fn send_pair_err<W: AsyncWriteExt + Unpin>(writer: &mut W, error: AppError) {
    let _ = write_frame(writer, &ServerWireFrame::Error { error }, MAX_RESPONSE_FRAME_BYTES).await;
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_pair_handshake<R: AsyncBufReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    state: Arc<AppState>,
    pipe_name: &str,
    reader: &mut R,
    writer: &mut W,
    shutdown_rx: &mut watch::Receiver<bool>,
    protocol_version: u8,
    kind: ClientKind,
    slug: &str,
    client_nonce_hex: &str,
) {
    if protocol_version != AUTOMATION_PROTOCOL_VERSION {
        send_pair_err(writer, AppError::bad_request("unsupportedProtocol", "Unsupported automation protocol version.")).await;
        return;
    }
    if let Err(err) = state.automation.check_auth_failure_budget() {
        send_pair_err(writer, err).await;
        return;
    }
    let client_nonce = match validate_nonce_hex(client_nonce_hex) {
        Ok(n) => n,
        Err(e) => {
            send_pair_err(writer, e).await;
            return;
        }
    };
    let pending = match state.automation.store().begin_pairing_attempt(kind, slug) {
        Ok(p) => p,
        Err(e) => {
            state.automation.record_auth_failure();
            state.automation.record_auth_event(None, Some(slug), Some(kind), "auth.pair", "denied", Some(&e.code));
            send_pair_err(writer, e).await;
            return;
        }
    };
    let server_nonce_hex = generate_nonce_hex();
    let Ok(server_nonce) = validate_nonce_hex(&server_nonce_hex) else {
        state.automation.store().expire_pairing_if_exhausted(&pending.pairing_id);
        return;
    };
    let server_pair_mac = compute_pair_server_mac(
        &pending.pairing_key,
        pipe_name,
        kind,
        &pending.client_slug,
        &client_nonce,
        &server_nonce,
    );
    if write_frame(
        writer,
        &ServerWireFrame::PairChallenge {
            protocol_version: AUTOMATION_PROTOCOL_VERSION,
            server_nonce_hex,
            server_pair_mac_hex: hex::encode(server_pair_mac),
        },
        MAX_RESPONSE_FRAME_BYTES,
    )
    .await
    .is_err()
    {
        state.automation.store().expire_pairing_if_exhausted(&pending.pairing_id);
        return;
    }

    let confirm_res = tokio::select! {
        _ = watch_signalled(shutdown_rx) => {
            state.automation.store().expire_pairing_if_exhausted(&pending.pairing_id);
            return;
        }
        r = read_bounded_line(reader, MAX_REQUEST_FRAME_BYTES, HANDSHAKE_TIMEOUT) => r,
    };
    let confirm_line = match confirm_res {
        Ok(Some(l)) => l,
        _ => {
            state.automation.store().expire_pairing_if_exhausted(&pending.pairing_id);
            state.automation.record_auth_failure();
            state.automation.record_auth_event(None, Some(&pending.client_slug), Some(kind), "auth.pair", "denied", Some("pairingAborted"));
            return;
        }
    };
    let parsed_confirm = match serde_json::from_str::<ClientWireFrame>(&confirm_line) {
        Ok(f) => f,
        Err(_) => {
            state.automation.store().expire_pairing_if_exhausted(&pending.pairing_id);
            state.automation.record_auth_failure();
            send_pair_err(writer, AppError::new(401, "pairingInvalid", "Invalid pairing confirmation frame.")).await;
            return;
        }
    };
    let ClientWireFrame::PairConfirm { client_pair_mac_hex } = parsed_confirm else {
        state.automation.store().expire_pairing_if_exhausted(&pending.pairing_id);
        state.automation.record_auth_failure();
        send_pair_err(writer, AppError::new(401, "pairingInvalid", "Expected pair_confirm frame.")).await;
        return;
    };

    let expected_client_mac = compute_pair_client_mac(
        &pending.pairing_key,
        pipe_name,
        kind,
        &pending.client_slug,
        &client_nonce,
        &server_nonce,
    );
    if !verify_mac_hex(&expected_client_mac, &client_pair_mac_hex) {
        state.automation.store().expire_pairing_if_exhausted(&pending.pairing_id);
        state.automation.record_auth_failure();
        state.automation.record_auth_event(None, Some(&pending.client_slug), Some(kind), "auth.pair", "denied", Some("pairingInvalid"));
        send_pair_err(writer, AppError::new(401, "pairingInvalid", "Pairing code verification failed.")).await;
        return;
    }
    if let Err(err) = state.automation.ensure_accepting_connections() {
        send_pair_err(writer, err).await;
        return;
    }
    if kind == ClientKind::Mcp && !state.automation.store().config().allow_pro_mcp {
        state.automation.store().cancel_pairing();
        send_pair_err(
            writer,
            AppError::forbidden("mcpDisabled", "Controlled MCP Gateway is disabled in SSHBay Desktop settings."),
        )
        .await;
        return;
    }
    let derived_key = derive_paired_client_key(
        &pending.pairing_key,
        pipe_name,
        kind,
        &pending.client_slug,
        &client_nonce,
        &server_nonce,
    );
    let record = match state.automation.store().commit_paired_client(&pending.pairing_id, &derived_key) {
        Ok(r) => r,
        Err(e) => {
            send_pair_err(writer, e).await;
            return;
        }
    };
    let confirm_mac = compute_pair_confirm_mac(
        &derived_key,
        pipe_name,
        kind,
        &record.slug,
        &client_nonce,
        &server_nonce,
        &record.id,
    );
    state.automation.record_auth_event(Some(&record.id), Some(&record.slug), Some(kind), "auth.pair", "ok", None);
    state.emit("automation-state-changed", serde_json::json!({ "reason": "client-paired" }));
    let _ = write_frame(
        writer,
        &ServerWireFrame::PairOk {
            client_id: record.id,
            client_slug: record.slug,
            client_kind: record.kind,
            scopes: record.scopes,
            confirm_mac_hex: hex::encode(confirm_mac),
        },
        MAX_RESPONSE_FRAME_BYTES,
    )
    .await;
}
