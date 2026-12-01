//! Local Wake-on-LAN (WoL) magic packet builder and UDP broadcast sender.

use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WakeOnLanResult {
    pub mac_address: String,
    pub target: String,
    pub bytes_sent: usize,
}

pub fn parse_mac_address(raw: &str) -> AppResult<[u8; 6]> {
    let trimmed = raw.trim();
    let hex_only: String = trimmed
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    if hex_only.len() != 12 || !hex_only.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::bad_request(
            "invalidMacAddress",
            "Enter a valid MAC address (e.g. AA:BB:CC:DD:EE:FF).",
        ));
    }
    let mut bytes = [0u8; 6];
    for (idx, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex_only[idx * 2..idx * 2 + 2], 16)
            .map_err(|_| AppError::bad_request("invalidMacAddress", "Invalid hexadecimal byte in MAC address."))?;
    }
    if bytes == [0u8; 6] || bytes == [0xFFu8; 6] {
        return Err(AppError::bad_request(
            "invalidMacAddress",
            "MAC address cannot be all-zero or broadcast FF:FF:FF:FF:FF:FF.",
        ));
    }
    Ok(bytes)
}

pub fn normalize_mac_address(raw: &str) -> AppResult<String> {
    let b = parse_mac_address(raw)?;
    Ok(format_mac_address(&b))
}

pub fn format_mac_address(b: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

pub fn build_magic_packet(mac: &[u8; 6]) -> [u8; 102] {
    let mut pkt = [0u8; 102];
    pkt[..6].fill(0xFF);
    for i in 0..16 {
        let offset = 6 + i * 6;
        pkt[offset..offset + 6].copy_from_slice(mac);
    }
    pkt
}

pub fn send_wake_on_lan(
    mac_raw: &str,
    broadcast_addr: Option<&str>,
    port: Option<u16>,
) -> AppResult<WakeOnLanResult> {
    let mac = parse_mac_address(mac_raw)?;
    let ip: Ipv4Addr = match broadcast_addr.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ipv4Addr::BROADCAST,
        Some(raw) => raw.parse::<Ipv4Addr>().map_err(|_| {
            AppError::bad_request("invalidBroadcastAddress", "Enter a valid IPv4 broadcast address (e.g. 255.255.255.255).")
        })?,
    };
    let udp_port = port.unwrap_or(9);
    if udp_port != 7 && udp_port != 9 {
        return Err(AppError::bad_request("invalidPort", "Wake-on-LAN UDP port must be 7 or 9."));
    }
    let dest = SocketAddrV4::new(ip, udp_port);
    send_magic_packet_to(&mac, dest)
}

fn send_magic_packet_to(mac: &[u8; 6], dest: SocketAddrV4) -> AppResult<WakeOnLanResult> {
    let pkt = build_magic_packet(mac);
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| AppError::unavailable("wolFailed", format!("Could not open UDP socket for Wake-on-LAN: {e}")))?;
    sock.set_broadcast(true)
        .map_err(|e| AppError::unavailable("wolFailed", format!("Could not enable UDP broadcast: {e}")))?;
    let bytes_sent = sock
        .send_to(&pkt, dest)
        .map_err(|e| AppError::unavailable("wolFailed", format!("Could not send Wake-on-LAN packet: {e}")))?;
    Ok(WakeOnLanResult {
        mac_address: format_mac_address(mac),
        target: dest.to_string(),
        bytes_sent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_normalizes_and_builds_102_byte_magic_packet() {
        assert_eq!(normalize_mac_address("aa-bb-cc-dd-ee-01").unwrap(), "AA:BB:CC:DD:EE:01");
        assert!(parse_mac_address("00:00:00:00:00:00").is_err());
        assert!(parse_mac_address("FF:FF:FF:FF:FF:FF").is_err());
        assert!(parse_mac_address("not-a-mac").is_err());

        let mac = parse_mac_address("10:20:30:40:50:60").unwrap();
        let pkt = build_magic_packet(&mac);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..6 + (i + 1) * 6], &mac);
        }

        let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = match listener.local_addr().unwrap() {
            std::net::SocketAddr::V4(v4) => v4,
            _ => panic!("expected v4"),
        };
        let res = send_magic_packet_to(&mac, addr).unwrap();
        assert_eq!(res.bytes_sent, 102);
        let mut recv_buf = [0u8; 128];
        let (n, _) = listener.recv_from(&mut recv_buf).unwrap();
        assert_eq!(n, 102);
        assert_eq!(&recv_buf[..102], &pkt);
    }
}
