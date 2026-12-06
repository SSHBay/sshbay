//! Ubuntu APT DepCache package eligibility qualification against root helper capabilities (`WP-B2` / `OS-18`).

use crate::action_types::ProductionCapabilities;
use crate::observations::LiveServerSnapshot;
use std::collections::HashSet;

pub fn normalize_eligibility_state(category: &str, raw: Option<&str>) -> String {
    if category == "held" {
        return "held".into();
    }
    match raw {
        Some(
            "installable"
            | "phased"
            | "held"
            | "pinnedBlocked"
            | "requiresRemoval"
            | "dependencyConflict"
            | "unverified",
        ) => raw.unwrap().into(),
        _ => "installable".into(),
    }
}

pub fn default_package_reason(eligibility_state: &str) -> String {
    match eligibility_state {
        "held" => "Package is on APT hold and excluded from guided upgrades.".into(),
        "phased" => "Deferred by Ubuntu phased rollout policy until APT releases it for this machine.".into(),
        "pinnedBlocked" => "Candidate is blocked by APT pin priority or release policy.".into(),
        "requiresRemoval" => {
            "Upgrade requires removing conflicting or obsolete packages; guided updates enforce --no-remove.".into()
        }
        "dependencyConflict" => "Kept back by held or conflicting dependencies in APT DepCache.".into(),
        "unverified" => "Exceeded read-only DepCache check budget; re-read cache or inspect in SSH terminal.".into(),
        _ => "Read-only observation. Enable guided actions and helper to review updates.".into(),
    }
}

pub fn qualify_snapshot_with_capabilities(snap: &mut LiveServerSnapshot, caps: &ProductionCapabilities) {
    let allowed: HashSet<&str> = caps.allowed_services.iter().map(String::as_str).collect();
    if let Some(ref mut w) = snap.workloads {
        for item in &mut w.items {
            if item.kind == "systemd" && item.owner == "Systemd" && allowed.contains(item.id.as_str()) {
                item.guided_restart = true;
                item.detail = "Allowlisted systemd service. Preview verifies unit identity and root policy.".into();
            }
        }
    }
    if let Some(ref mut u) = snap.updates {
        for pkg in &mut u.items {
            let state = normalize_eligibility_state(&pkg.category, Some(&pkg.eligibility_state));
            let known_origin = matches!(pkg.category.as_str(), "security" | "ubuntu" | "vendor");
            if !caps.package_update {
                pkg.eligible = false;
                pkg.reason = if state != "installable" {
                    default_package_reason(&state)
                } else {
                    "Guided package updates are disabled in the root helper policy.".into()
                };
            } else if known_origin && pkg.candidate.is_some() && state == "installable" {
                pkg.eligible = true;
                pkg.reason = "Preview verifies exact version-pinned upgrade, holds and dpkg state.".into();
            } else {
                pkg.eligible = false;
                pkg.reason = if state != "installable" {
                    default_package_reason(&state)
                } else if !known_origin {
                    "Unclassified package origin is excluded from guided updates.".into()
                } else {
                    "No upgrade candidate version is available.".into()
                };
            }
            pkg.eligibility_state = state;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::{LinuxIdentity, PackageItem, UpdatesSample};
    use crate::observations::ConnectionState;
    use crate::storage::{ServerAccess, ServerProfile};
    use std::collections::HashMap;

    fn sample_pkg(name: &str, category: &str, eligibility_state: &str, cand: Option<&str>) -> PackageItem {
        PackageItem {
            name: name.into(),
            installed: "1.0-1".into(),
            candidate: cand.map(String::from),
            category: category.into(),
            origin: "Ubuntu:noble-security".into(),
            eligible: false,
            eligibility_state: eligibility_state.into(),
            reason: String::new(),
        }
    }

    fn base_snap(items: Vec<PackageItem>) -> LiveServerSnapshot {
        LiveServerSnapshot {
            profile: ServerProfile {
                id: "s1".into(),
                display_name: "Node".into(),
                alias: "node-1".into(),
                generation: 1,
                policy_revision: 1,
                access: ServerAccess { view: true, guided_actions: true, interactive_shell: false },
                target: None,
                direct: None,
                notes: None,
                ssh_options: crate::storage_v3::ServerSshOptions::default(),
            },
            connection: ConnectionState::default(),
            metrics: None,
            workloads: None,
            updates: Some(UpdatesSample {
                identity: LinuxIdentity {
                    machine_id: "a".repeat(32),
                    boot_id: "b".into(),
                    account: "ops".into(),
                    hostname: "node".into(),
                    observed_at: "2026-12-06T00:00:00Z".into(),
                    received_at: "2026-12-06T00:00:00Z".into(),
                    host_key: "SHA256:test".into(),
                },
                state: "fresh".into(),
                index_updated_at: None,
                automatic_updates: "Unknown".into(),
                constraints: String::new(),
                items,
            }),
            cpu_history: vec![],
            memory_history: vec![],
            disk_history: vec![],
            errors: HashMap::new(),
        }
    }

    #[test]
    fn qualifies_only_installable_packages_and_emits_accurate_reasons() {
        let mut snap = base_snap(vec![
            sample_pkg("curl", "security", "installable", Some("1.0-2")),
            sample_pkg("systemd", "ubuntu", "phased", Some("1.0-2")),
            sample_pkg("linux-oem", "ubuntu", "requiresRemoval", Some("1.0-2")),
            sample_pkg("libfoo", "ubuntu", "dependencyConflict", Some("1.0-2")),
            sample_pkg("docker-ce", "held", "held", Some("1.0-2")),
            sample_pkg("pin-pkg", "vendor", "pinnedBlocked", Some("1.0-2")),
            sample_pkg("over-budget", "ubuntu", "unverified", Some("1.0-2")),
            sample_pkg("mystery", "unknown", "installable", Some("1.0-2")),
            sample_pkg("no-cand", "ubuntu", "installable", None),
        ]);
        let caps = ProductionCapabilities {
            allowed_services: vec![],
            apt_refresh: true,
            package_update: true,
            max_packages_per_operation: 20,
            policy_hash: "h".into(),
            capability_version: 2,
            features: vec![],
            allowed_local_probes: vec![],
            sshd_pq_kex_drop_in: false,
            sshd_kex: None,
        };
        qualify_snapshot_with_capabilities(&mut snap, &caps);
        let items = &snap.updates.as_ref().unwrap().items;
        assert!(items[0].eligible);
        assert!(!items[1].eligible && items[1].reason.contains("phased"));
        assert!(!items[2].eligible && items[2].reason.contains("--no-remove"));
        assert!(!items[3].eligible && items[3].reason.contains("DepCache"));
        assert!(!items[4].eligible && items[4].eligibility_state == "held");
        assert!(!items[5].eligible && items[5].reason.contains("pin"));
        assert!(!items[6].eligible && items[6].reason.contains("budget"));
        assert!(!items[7].eligible && items[7].reason.contains("Unclassified"));
        assert!(!items[8].eligible && items[8].reason.contains("No upgrade candidate"));

        // When root helper policy disables package_update, report policy reason accurately.
        let mut snap_dis = base_snap(vec![sample_pkg("curl", "security", "installable", Some("1.0-2"))]);
        let mut caps_dis = caps;
        caps_dis.package_update = false;
        qualify_snapshot_with_capabilities(&mut snap_dis, &caps_dis);
        let dis_item = &snap_dis.updates.unwrap().items[0];
        assert!(!dis_item.eligible && dis_item.reason.contains("root helper policy"));
    }
}
