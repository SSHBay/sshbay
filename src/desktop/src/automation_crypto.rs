//! Cryptographic primitives for SSHBay local automation: deterministic Named Pipe naming,
//! RFC 2104 `HMAC-SHA256` mutual server/client challenge-response, and token/pairing codecs.
//! Never transmits pairing codes or long-lived client keys over the wire.

use crate::automation_types::ClientKind;
use crate::error::{AppError, AppResult};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const TOKEN_PREFIX: &str = "sba_v1_";
pub const PAIRING_PREFIX: &str = "sbp_";
pub const PIPE_PREFIX: &str = r"\\.\pipe\sshbay-automation-v1-";

/// Computes a deterministic 16-hex-character tag bound to `(user_sid, canonical_data_dir)`.
pub fn pipe_tag_for_data_dir(user_sid: &str, data_dir: &Path) -> String {
    let canonical = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let mut norm = canonical.to_string_lossy().into_owned();
    if let Some(stripped) = norm.strip_prefix(r"\\?\") {
        norm = stripped.to_string();
    }
    while norm.len() > 3 && (norm.ends_with('\\') || norm.ends_with('/')) {
        norm.pop();
    }
    #[cfg(windows)]
    {
        norm = norm.to_ascii_lowercase();
    }
    let mut hasher = Sha256::new();
    hasher.update(b"sshbay:pipe-name:v1\0");
    hasher.update(user_sid.trim().to_ascii_uppercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(norm.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

/// Returns the deterministic Windows Named Pipe path for `(user_sid, data_dir)`.
pub fn derive_pipe_name(user_sid: &str, data_dir: &Path) -> String {
    let tag = pipe_tag_for_data_dir(user_sid, data_dir);
    format!("{PIPE_PREFIX}{tag}")
}

/// Extracts the 16-hex-char tag from a derived pipe name.
pub fn extract_pipe_tag(pipe_name: &str) -> AppResult<&str> {
    let tag = pipe_name
        .strip_prefix(PIPE_PREFIX)
        .ok_or_else(|| AppError::bad_request("invalidPipeName", "Unexpected SSHBay pipe name format."))?;
    if tag.len() != 16 || !tag.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::bad_request("invalidPipeName", "Pipe tag must be 16 hex characters."));
    }
    Ok(tag)
}

pub fn generate_random_bytes<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut buf = Zeroizing::new([0u8; N]);
    rand::rng().fill_bytes(&mut *buf);
    buf
}

pub fn generate_nonce_hex() -> String {
    let bytes = generate_random_bytes::<32>();
    hex::encode(*bytes)
}

pub fn validate_nonce_hex(raw: &str) -> AppResult<[u8; 32]> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| AppError::bad_request("invalidNonce", "Handshake nonce must be 64 hex characters."))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| AppError::bad_request("invalidNonce", "Handshake nonce must be 32 bytes."))?;
    Ok(arr)
}

pub fn generate_client_key() -> Zeroizing<[u8; 32]> {
    generate_random_bytes::<32>()
}

pub fn encode_client_token(key: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(key)))
}

pub fn decode_client_token(raw: &str) -> AppResult<Zeroizing<[u8; 32]>> {
    let trimmed = raw.trim();
    let encoded = trimmed.strip_prefix(TOKEN_PREFIX).ok_or_else(|| {
        AppError::new(
            401,
            "authFailed",
            "Automation token must start with 'sba_v1_'.",
        )
    })?;
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| AppError::new(401, "authFailed", "Automation token encoding is invalid."))?,
    );
    if decoded.len() != 32 {
        return Err(AppError::new(401, "authFailed", "Automation token key length is invalid."));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn generate_pairing_code() -> Zeroizing<String> {
    let bytes = generate_random_bytes::<16>();
    Zeroizing::new(format!("{PAIRING_PREFIX}{}", hex::encode(*bytes)))
}

pub fn validate_pairing_code(raw: &str) -> AppResult<Zeroizing<String>> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let hex_part = trimmed.strip_prefix(PAIRING_PREFIX).ok_or_else(|| {
        AppError::new(401, "pairingInvalid", "Pairing code must start with 'sbp_'.")
    })?;
    if hex_part.len() != 32 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::new(
            401,
            "pairingInvalid",
            "Pairing code must be 'sbp_' followed by 32 hexadecimal characters.",
        ));
    }
    Ok(Zeroizing::new(trimmed))
}

pub fn key_fingerprint(key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sshbay:key-fp:v1\0");
    hasher.update(key);
    let digest = hasher.finalize();
    hex::encode(&digest[..6])
}

pub fn derive_pairing_key(pairing_code: &str) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(b"sshbay:pair-key:v1\0");
    hasher.update(pairing_code.trim().to_ascii_lowercase().as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&hasher.finalize());
    out
}

fn hmac_fields(key: &[u8; 32], domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(domain);
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn sort_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                out.insert(k.clone(), sort_json_value(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

pub fn canonical_json_bytes(val: &Value) -> AppResult<Vec<u8>> {
    let sorted = sort_json_value(val);
    serde_json::to_vec(&sorted)
        .map_err(|e| AppError::internal(format!("JSON canonicalization failed: {e}")))
}

pub fn compute_server_challenge_mac(
    k_client: &[u8; 32],
    pipe_name: &str,
    kind: ClientKind,
    slug: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    lifecycle_epoch: u64,
) -> [u8; 32] {
    let epoch_bytes = lifecycle_epoch.to_be_bytes();
    hmac_fields(
        k_client,
        b"sshbay-ipc-v1:server-challenge",
        &[
            pipe_name.as_bytes(),
            kind.as_str().as_bytes(),
            slug.as_bytes(),
            client_nonce,
            server_nonce,
            &epoch_bytes,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn compute_client_request_mac(
    k_client: &[u8; 32],
    pipe_name: &str,
    kind: ClientKind,
    slug: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    seq: u64,
    capability: &str,
    canonical_args: &[u8],
) -> [u8; 32] {
    let seq_bytes = seq.to_be_bytes();
    let args_hash = Sha256::digest(canonical_args);
    hmac_fields(
        k_client,
        b"sshbay-ipc-v1:client-request",
        &[
            pipe_name.as_bytes(),
            kind.as_str().as_bytes(),
            slug.as_bytes(),
            client_nonce,
            server_nonce,
            &seq_bytes,
            capability.as_bytes(),
            args_hash.as_slice(),
        ],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn compute_server_response_mac(
    k_client: &[u8; 32],
    pipe_name: &str,
    kind: ClientKind,
    slug: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    seq: u64,
    ok: bool,
    canonical_body: &[u8],
) -> [u8; 32] {
    let seq_bytes = seq.to_be_bytes();
    let ok_byte = [u8::from(ok)];
    let body_hash = Sha256::digest(canonical_body);
    hmac_fields(
        k_client,
        b"sshbay-ipc-v1:server-response",
        &[
            pipe_name.as_bytes(),
            kind.as_str().as_bytes(),
            slug.as_bytes(),
            client_nonce,
            server_nonce,
            &seq_bytes,
            &ok_byte,
            body_hash.as_slice(),
        ],
    )
}

pub fn compute_pair_server_mac(
    k_pair: &[u8; 32],
    pipe_name: &str,
    kind: ClientKind,
    slug: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    hmac_fields(
        k_pair,
        b"sshbay-pair-v1:server-proof",
        &[
            pipe_name.as_bytes(),
            kind.as_str().as_bytes(),
            slug.as_bytes(),
            client_nonce,
            server_nonce,
        ],
    )
}

pub fn compute_pair_client_mac(
    k_pair: &[u8; 32],
    pipe_name: &str,
    kind: ClientKind,
    slug: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    hmac_fields(
        k_pair,
        b"sshbay-pair-v1:client-proof",
        &[
            pipe_name.as_bytes(),
            kind.as_str().as_bytes(),
            slug.as_bytes(),
            client_nonce,
            server_nonce,
        ],
    )
}

pub fn derive_paired_client_key(
    k_pair: &[u8; 32],
    pipe_name: &str,
    kind: ClientKind,
    slug: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(k_pair).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(b"sshbay-pair-v1:derived-client-key");
    for part in [
        pipe_name.as_bytes(),
        kind.as_str().as_bytes(),
        slug.as_bytes(),
        client_nonce.as_slice(),
        server_nonce.as_slice(),
    ] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

pub fn compute_pair_confirm_mac(
    k_client: &[u8; 32],
    pipe_name: &str,
    kind: ClientKind,
    slug: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    client_id: &str,
) -> [u8; 32] {
    hmac_fields(
        k_client,
        b"sshbay-pair-v1:server-confirm",
        &[
            pipe_name.as_bytes(),
            kind.as_str().as_bytes(),
            slug.as_bytes(),
            client_nonce,
            server_nonce,
            client_id.as_bytes(),
        ],
    )
}

pub fn verify_mac_hex(expected: &[u8; 32], actual_hex: &str) -> bool {
    let Ok(decoded) = hex::decode(actual_hex.trim()) else {
        return false;
    };
    if decoded.len() != 32 {
        return false;
    }
    bool::from(expected.ct_eq(decoded.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn token_and_pairing_codecs_round_trip() {
        let key = generate_client_key();
        let tok = encode_client_token(&key);
        assert!(tok.starts_with(TOKEN_PREFIX));
        let dec = decode_client_token(&tok).unwrap();
        assert_eq!(&*dec, &*key);
        assert!(decode_client_token("bad_prefix_123").is_err());

        let code = generate_pairing_code();
        assert!(code.starts_with(PAIRING_PREFIX));
        assert_eq!(code.len(), 36);
        assert_eq!(*validate_pairing_code(&code.to_uppercase()).unwrap(), *code);
        assert!(validate_pairing_code("sbp_short").is_err());
    }

    #[test]
    fn canonical_json_and_hmac_verification_are_deterministic() {
        let a = json!({"b": 2, "a": 1});
        let b = json!({"a": 1, "b": 2});
        assert_eq!(canonical_json_bytes(&a).unwrap(), canonical_json_bytes(&b).unwrap());

        let k = generate_client_key();
        let cn = [1u8; 32];
        let sn = [2u8; 32];
        let pipe = r"\\.\pipe\sshbay-automation-v1-0123456789abcdef";
        let mac = compute_server_challenge_mac(&k, pipe, ClientKind::Cli, "default", &cn, &sn, 7);
        assert!(verify_mac_hex(&mac, &hex::encode(mac)));
        assert!(!verify_mac_hex(&mac, &hex::encode([0u8; 32])));
        let mac_mcp = compute_server_challenge_mac(&k, pipe, ClientKind::Mcp, "default", &cn, &sn, 7);
        assert_ne!(mac, mac_mcp);
    }
}
