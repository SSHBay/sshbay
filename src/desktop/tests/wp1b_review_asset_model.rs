//! WP-1b review remediation: the loopback check must see the loose IPv4 forms Windows accepts,
//! display names must reject invisible and line-breaking characters, and ProxyJump hashing must
//! keep every user part verbatim.

use serde_json::json;
use sshbay_lib::asset_model::{is_loopback_target_host, normalize_proxy_jump, validate_asset_display_name};
use sshbay_lib::asset_query::check_rdp_launch_allowed;
use sshbay_lib::rdp_store::RdpStore;
use sshbay_lib::rdp_types::RdpProfileInput;
use sshbay_lib::storage::Store;

#[test]
fn loose_ipv4_and_unspecified_hosts_count_as_loopback() {
    for host in ["127.1", "2130706433", "0x7f000001", "0X7F.1", "0177.0.0.1", "127.0.1", "0.0.0.0", "0", "::", "[::]"] {
        assert!(is_loopback_target_host(host), "Windows connects {host} to this machine");
    }
    for host in ["10.0.0.1", "0x0a000001", "128.1", "1.2.3.4.5", "08.0.0.1", "127..1", "0x", "4294967296", "127.0.0.1.example.com", "rdp.example.com"] {
        assert!(!is_loopback_target_host(host), "{host} is not a loopback target");
    }
}

#[test]
fn loopback_hosts_with_a_trailing_dot_or_a_zone_id_count_as_loopback() {
    for host in ["127.0.0.1.", "127.1.", "0x7f000001.", "0.0.0.0.", "::1%1", "[::1%1]", "::%eth0", "::ffff:127.0.0.1%3"] {
        assert!(is_loopback_target_host(host), "Windows connects {host} to this machine");
    }
    for host in ["10.0.0.1.", "fe80::1%1", "[fe80::1%eth0]", "rdp.example.com.", "127.0.0.1..", "%1"] {
        assert!(!is_loopback_target_host(host), "{host} is not a loopback target");
    }
}

#[test]
fn direct_rdp_launch_to_a_loose_loopback_form_is_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    Store::open(&db).unwrap();
    let input: RdpProfileInput = serde_json::from_value(json!({ "name": "Tunnel end", "targetHost": "127.1" })).unwrap();
    let profile = RdpStore::open(&db).unwrap().save_profile(None, input).unwrap();
    let err = check_rdp_launch_allowed(&db, &profile.id).expect_err("a loopback target without a bastion must not launch");
    assert_eq!(err.code, "loopbackTargetRequiresEdit");
}

#[test]
fn display_names_reject_invisible_and_line_breaking_characters() {
    for c in ['\u{2028}', '\u{2029}', '\u{00ad}', '\u{180e}', '\u{3164}', '\u{115f}', '\u{fe0f}', '\u{e0041}', '\u{2061}', '\u{fff9}'] {
        let err = validate_asset_display_name(&format!("web{c}01")).expect_err(&format!("U+{:04X} must be rejected", c as u32));
        assert_eq!(err.code, "invalidAssetName");
    }
    assert_eq!(validate_asset_display_name(" Web 01 Süd ").unwrap(), "Web 01 Süd");
}

#[test]
fn proxy_jump_keeps_every_user_part_verbatim() {
    assert_eq!(normalize_proxy_jump("Alice@Corp@Bastion.Example:2222"), "Alice@Corp@bastion.example:2222");
    assert_ne!(normalize_proxy_jump("Alice@Corp@bastion.example"), normalize_proxy_jump("Alice@corp@bastion.example"));
}
