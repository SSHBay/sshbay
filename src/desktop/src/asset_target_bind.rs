//! Fenced SSH target binding and probed OS metadata persistence (ADR-008).

use crate::asset_model::{
    validate_arch, validate_optional_os_text, validate_os_family, ProbedOsMetadata,
};
use crate::asset_sync::{create_asset_for_new_ssh_on, sync_ssh_transport_after_change_on};
use crate::error::{AppError, AppResult};
use crate::storage_schema::{map_server_row, ServerProfile, VerifiedTarget};
use crate::storage_v3::SERVER_SELECT_COLUMNS;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};

fn is_bare_non_linux_sentinel(mid: &str) -> bool {
    mid.is_empty()
        || matches!(
            mid,
            "linux-minimal" | "non-linux:windows" | "non-linux:macos" | "non-linux:other" | "non-linux:unknown"
        )
}

pub fn apply_probed_os_to_asset_on(
    conn: &Connection,
    asset_id: &str,
    probed: &ProbedOsMetadata,
    now: &str,
) -> AppResult<()> {
    let fam = validate_os_family(&probed.os_family).unwrap_or_else(|_| "unknown".into());
    let distro = validate_optional_os_text(probed.os_distro.as_deref(), 80).ok().flatten();
    let ver = validate_optional_os_text(probed.os_version.as_deref(), 64).ok().flatten();
    let build = validate_optional_os_text(probed.os_build.as_deref(), 64).ok().flatten();
    let arch = validate_arch(probed.arch.as_deref()).ok().flatten();
    if fam == "unknown" {
        conn.execute("UPDATE managed_assets SET updated_at = ?1 WHERE id = ?2", params![now, asset_id])?;
    } else {
        let cur: Option<(String, String)> = conn
            .query_row(
                "SELECT os_family, os_source FROM managed_assets WHERE id = ?1",
                params![asset_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((cur_fam, cur_src)) = cur {
            if cur_src == "conflicting" {
                conn.execute("UPDATE managed_assets SET updated_at = ?1 WHERE id = ?2", params![now, asset_id])?;
                return Ok(());
            }
            if cur_fam == fam && cur_src == "probe_verified" {
                conn.execute(
                    "UPDATE managed_assets
                     SET os_family = ?1, os_distro = COALESCE(?2, os_distro), os_version = COALESCE(?3, os_version),
                         os_build = COALESCE(?4, os_build), arch = COALESCE(?5, arch),
                         os_source = 'probe_verified', os_verified_at = ?6, updated_at = ?6
                     WHERE id = ?7",
                    params![&fam, &distro, &ver, &build, &arch, now, asset_id],
                )?;
            } else {
                conn.execute(
                    "UPDATE managed_assets
                     SET os_family = ?1, os_distro = ?2, os_version = ?3, os_build = ?4, arch = ?5,
                         os_source = 'probe_verified', os_verified_at = ?6, updated_at = ?6
                     WHERE id = ?7",
                    params![&fam, &distro, &ver, &build, &arch, now, asset_id],
                )?;
            }
        }
    }
    Ok(())
}

pub type BindTargetFullResult = (ServerProfile, bool, bool, Vec<String>, crate::collector_fence::CollectorFence);

/// CollectorFence Site 1 transactional implementation (full composite fence).
pub fn bind_or_check_target_with_fence_on(
    tx: &Connection,
    id: &str,
    expected_fence: Option<&crate::collector_fence::CollectorFence>,
    expected_generation: Option<i64>,
    expected_hash: Option<&str>,
    target: &VerifiedTarget,
    probed_os: Option<&ProbedOsMetadata>,
) -> AppResult<BindTargetFullResult> {
    let select_sql = format!("SELECT {SERVER_SELECT_COLUMNS} FROM servers WHERE id = ?1");
    let current = tx
        .query_row(&select_sql, params![id], map_server_row)
        .optional()?
        .ok_or_else(|| AppError::not_found("serverNotFound", "Server profile not found."))?;
    type BindingRow = (String, i64, String, Option<i64>, String, String, String);
    let binding: Option<BindingRow> = tx
        .query_row(
            "SELECT a.id, a.identity_epoch, t.id, t.bound_generation, t.bound_target_hash, a.os_family, a.os_source
             FROM asset_transports t JOIN managed_assets a ON a.id = t.asset_id
             WHERE t.ssh_server_id = ?1 AND t.transport_kind = 'ssh'",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .optional()?;
    if let Some(ef) = expected_fence {
        let valid = binding.as_ref().is_some_and(|b| {
            b.0 == ef.asset_id
                && b.1 == ef.identity_epoch
                && b.2 == ef.transport_id
                && b.3 == ef.profile_generation
                && Some(current.generation) == ef.profile_generation
                && b.4 == ef.bound_target_hash
        });
        if !valid {
            crate::collector_fence::log_fence_discard(
                "connect", id, &ef.asset_id, ef.identity_epoch, ef.profile_generation, ef.session_revision,
            );
            return Err(AppError::conflict("staleCollectorFence", "Server asset binding changed while connecting."));
        }
    } else if expected_generation.is_some() || expected_hash.is_some() {
        let Some(ref b) = binding else {
            crate::collector_fence::log_fence_discard("connect", id, "", 0, expected_generation, 0);
            return Err(AppError::conflict("staleCollectorFence", "Server asset binding disappeared while connecting."));
        };
        if let Some(eg) = expected_generation {
            if current.generation != eg || b.3 != Some(eg) {
                crate::collector_fence::log_fence_discard("connect", id, &b.0, b.1, Some(eg), 0);
                return Err(AppError::conflict("staleCollectorFence", "Server profile changed while connecting."));
            }
        }
        if let Some(eh) = expected_hash {
            if b.4 != eh {
                crate::collector_fence::log_fence_discard("connect", id, &b.0, b.1, b.3, 0);
                return Err(AppError::conflict("staleCollectorFence", "Server target routing changed while connecting."));
            }
        }
    }
    let now = Utc::now().to_rfc3339();
    let asset_id = match binding.as_ref() {
        Some(b) => b.0.clone(),
        None => create_asset_for_new_ssh_on(tx, &current, &now)?,
    };
    let cur_os_family = binding.as_ref().map(|b| b.5.as_str()).unwrap_or("unknown");
    let cur_os_source = binding.as_ref().map(|b| b.6.as_str()).unwrap_or("unverified");
    let clone_collision = if !is_bare_non_linux_sentinel(&target.machine_id) {
        tx.query_row(
            "SELECT 1 FROM asset_transports t JOIN servers s ON s.id = t.ssh_server_id
             WHERE t.asset_id != ?1 AND s.target_machine_id = ?2 LIMIT 1",
            params![&asset_id, &target.machine_id],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false)
    } else {
        false
    };
    let os_mismatch = probed_os.is_some_and(|p| cur_os_family != "unknown" && p.os_family != "unknown" && p.os_family != cur_os_family);
    let target_changed = current.target.as_ref().is_some_and(|e| e != target);
    let already_conflicting = cur_os_source == "conflicting";
    if already_conflicting && os_mismatch && !target_changed {
        return Err(AppError::conflict(
            "assetIdentityConflict",
            "This asset is marked conflicting due to an OS family mismatch. Resolve the asset OS or split conflicting transports in Unified Assets before connecting.",
        ));
    }
    let identity_changed = target_changed || (os_mismatch && !already_conflicting);
    let session_rev = expected_fence.map(|f| f.session_revision).unwrap_or(0);
    if identity_changed {
        tx.execute(
            "UPDATE servers SET generation=generation+1, policy_revision=policy_revision+1,
             access_guided=0, access_shell=0,
             target_host_key=?1, target_machine_id=?2, target_account=?3, target_endpoint=?4,
             updated_at=?5 WHERE id=?6 AND generation=?7",
            params![&target.host_key, &target.machine_id, &target.account, &target.endpoint, &now, id, current.generation],
        )?;
        let updated = tx.query_row(&select_sql, params![id], map_server_row)?;
        let affected_rdp = sync_ssh_transport_after_change_on(tx, &updated, true, &now)?;
        if os_mismatch || already_conflicting {
            tx.execute(
                "UPDATE managed_assets
                 SET os_source = 'conflicting', os_verified_at = NULL,
                     os_distro = NULL, os_version = NULL, os_build = NULL, arch = NULL, updated_at = ?1
                 WHERE id = ?2",
                params![&now, &asset_id],
            )?;
        }
        let post_fence = crate::collector_fence::capture_ssh_collector_fence_on(tx, id, session_rev)?;
        return Ok((updated, true, clone_collision, affected_rdp, post_fence));
    }
    if current.target.is_none() {
        tx.execute(
            "UPDATE servers SET target_host_key=?1, target_machine_id=?2, target_account=?3, target_endpoint=?4,
             updated_at=?5 WHERE id=?6 AND target_host_key IS NULL",
            params![&target.host_key, &target.machine_id, &target.account, &target.endpoint, &now, id],
        )?;
    }
    if let Some(p) = probed_os {
        apply_probed_os_to_asset_on(tx, &asset_id, p, &now)?;
    }
    let updated = tx.query_row(&select_sql, params![id], map_server_row)?;
    let post_fence = crate::collector_fence::capture_ssh_collector_fence_on(tx, id, session_rev)?;
    Ok((updated, false, clone_collision, Vec::new(), post_fence))
}

pub fn bind_or_check_target_fenced_on(
    tx: &Connection,
    id: &str,
    expected_generation: Option<i64>,
    expected_hash: Option<&str>,
    target: &VerifiedTarget,
    probed_os: Option<&ProbedOsMetadata>,
) -> AppResult<(ServerProfile, bool, bool)> {
    let (updated, changed, clone_collision, _, _) =
        bind_or_check_target_with_fence_on(tx, id, None, expected_generation, expected_hash, target, probed_os)?;
    Ok((updated, changed, clone_collision))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset_query::require_linux_server;
    use crate::asset_store::AssetStore;
    use crate::collector_fence::capture_ssh_collector_fence;
    use crate::storage::Store;

    #[test]
    fn h1_forced_merge_conflicting_is_never_laundered_to_probe_verified() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let assets = AssetStore::open(&db).unwrap();

        let s_lin = store.add_server("Lin", "lin-h1").unwrap();
        let s_win = store.add_server("Win", "win-h1").unwrap();
        let a_lin = assets.get_asset_for_server(&s_lin.id).unwrap();
        let a_win = assets.get_asset_for_server(&s_win.id).unwrap();
        assets.update_asset_metadata(&a_lin.id, None, Some("linux"), Some("ubuntu"), Some("24.04"), None, Some("x86_64"), None).unwrap();
        assets.update_asset_metadata(&a_win.id, None, Some("windows"), None, None, None, None, None).unwrap();

        let lin_epoch = assets.get_asset(&a_lin.id).unwrap().identity_epoch;
        let merged = assets.merge_assets(&a_lin.id, &a_win.id, true, lin_epoch, None).unwrap();
        assert_eq!(merged.os_source, "conflicting");

        let fence = capture_ssh_collector_fence(&db, &s_lin.id, 1).unwrap();
        let (_, changed, _, _, _) = store
            .bind_or_check_target_with_fence(
                &s_lin.id,
                Some(&fence),
                &VerifiedTarget {
                    host_key: "SHA256:h1lin".into(),
                    machine_id: "mid-h1-lin".into(),
                    account: "ops".into(),
                    endpoint: "10.0.1.1:22".into(),
                },
                Some(&ProbedOsMetadata {
                    os_family: "linux".into(),
                    os_distro: Some("ubuntu".into()),
                    os_version: Some("24.04".into()),
                    os_build: None,
                    arch: Some("x86_64".into()),
                    machine_id: Some("mid-h1-lin".into()),
                }),
            )
            .unwrap();
        assert!(!changed);

        let after = assets.get_asset(&merged.id).unwrap();
        assert_eq!(after.os_source, "conflicting", "H1: forced-merge conflicting must never become probe_verified");
        assert!(after.os_verified_at.is_none());
    }

    #[test]
    fn m1_os_contradiction_bumps_once_then_settles_with_conflict_error() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let assets = AssetStore::open(&db).unwrap();

        let s = store.add_server("Flip", "flip-m1").unwrap();
        let f0 = capture_ssh_collector_fence(&db, &s.id, 1).unwrap();
        let (_, changed0, _, _, f1) = store
            .bind_or_check_target_with_fence(
                &s.id,
                Some(&f0),
                &VerifiedTarget {
                    host_key: "SHA256:m1-lin".into(),
                    machine_id: "mid-m1-lin".into(),
                    account: "ops".into(),
                    endpoint: "10.0.2.1:22".into(),
                },
                Some(&ProbedOsMetadata {
                    os_family: "linux".into(),
                    os_distro: Some("ubuntu".into()),
                    os_version: Some("24.04".into()),
                    os_build: None,
                    arch: Some("x86_64".into()),
                    machine_id: Some("mid-m1-lin".into()),
                }),
            )
            .unwrap();
        assert!(!changed0);

        // First OS contradiction bumps generation and identity_epoch once and marks conflicting.
        let win_target = VerifiedTarget {
            host_key: "SHA256:m1-win".into(),
            machine_id: "non-linux:windows".into(),
            account: "ops".into(),
            endpoint: "10.0.2.1:22".into(),
        };
        let win_meta = ProbedOsMetadata {
            os_family: "windows".into(),
            os_distro: Some("windows".into()),
            os_version: Some("10.0".into()),
            os_build: None,
            arch: Some("x86_64".into()),
            machine_id: None,
        };
        let (srv_after_1, changed1, _, _, f2) = store
            .bind_or_check_target_with_fence(&s.id, Some(&f1), &win_target, Some(&win_meta))
            .unwrap();
        assert!(changed1);
        let asset_after_1 = assets.get_asset_for_server(&s.id).unwrap();
        assert_eq!(asset_after_1.os_source, "conflicting");

        // Second reconnect with identical target & contradicting OS must NOT bump again; must fail with assetIdentityConflict.
        let err2 = store
            .bind_or_check_target_with_fence(&s.id, Some(&f2), &win_target, Some(&win_meta))
            .unwrap_err();
        assert_eq!(err2.code, "assetIdentityConflict");
        let srv_after_2 = store.get_server(&s.id).unwrap();
        let asset_after_2 = assets.get_asset_for_server(&s.id).unwrap();
        assert_eq!(srv_after_2.generation, srv_after_1.generation, "M1: reconnect must not re-bump server generation");
        assert_eq!(asset_after_2.identity_epoch, asset_after_1.identity_epoch, "M1: reconnect must not re-bump identity_epoch");
    }

    #[test]
    fn conflicting_asset_rejected_by_require_linux_and_unforced_merge_or_link() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let assets = AssetStore::open(&db).unwrap();

        assert_eq!(require_linux_server(&db, "does-not-exist", "Test").unwrap_err().code, "serverNotFound");

        let s1 = store.add_server("C1", "c1").unwrap();
        let s2 = store.add_server("C2", "c2").unwrap();
        let s3 = store.add_server("C3", "c3").unwrap();
        let a1 = assets.get_asset_for_server(&s1.id).unwrap();
        let a2 = assets.get_asset_for_server(&s2.id).unwrap();
        let a3 = assets.get_asset_for_server(&s3.id).unwrap();
        assets.update_asset_metadata(&a1.id, None, Some("linux"), None, None, None, None, None).unwrap();
        assets.update_asset_metadata(&a2.id, None, Some("windows"), None, None, None, None, None).unwrap();
        assets.update_asset_metadata(&a3.id, None, Some("linux"), None, None, None, None, None).unwrap();

        let epoch = |id: &str| assets.get_asset(id).unwrap().identity_epoch;
        let conf = assets.merge_assets(&a1.id, &a2.id, true, epoch(&a1.id), None).unwrap();
        assert_eq!(conf.os_source, "conflicting");
        assert_eq!(conf.os_family, "linux");

        // require_linux_server must reject conflicting linux asset
        assert_eq!(require_linux_server(&db, &s1.id, "Files").unwrap_err().code, "unsupportedPlatform");

        // Unforced merge or link with conflicting asset must reject with assetIdentityConflict
        assert_eq!(assets.merge_assets(&a3.id, &conf.id, false, epoch(&a3.id), None).unwrap_err().code, "assetIdentityConflict");
        assert_eq!(assets.merge_assets(&conf.id, &a3.id, false, epoch(&conf.id), None).unwrap_err().code, "assetIdentityConflict");
        assert_eq!(
            assets.link_transport_to_asset(&conf.id, &a3.transports[0].id, epoch(&conf.id)).unwrap_err().code,
            "assetIdentityConflict"
        );
        // Forced merge keeps conflicting
        let still_conf = assets.merge_assets(&a3.id, &conf.id, true, epoch(&a3.id), None).unwrap();
        assert_eq!(still_conf.os_source, "conflicting");
    }

    #[test]
    fn non_linux_namespaced_guid_triggers_clone_collision_while_bare_sentinel_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let w1 = store.add_server("Win A", "win-a").unwrap();
        let w2 = store.add_server("Win B", "win-b").unwrap();
        let t1 = VerifiedTarget {
            host_key: "SHA256:wa".into(),
            machine_id: "non-linux:windows:11112222-3333-4444-5555-666677778888".into(),
            account: "admin".into(),
            endpoint: "10.0.1.1:22".into(),
        };
        let t2 = VerifiedTarget {
            host_key: "SHA256:wb".into(),
            machine_id: "non-linux:windows:11112222-3333-4444-5555-666677778888".into(),
            account: "admin".into(),
            endpoint: "10.0.1.2:22".into(),
        };
        let (_, _, c1) = store.bind_or_check_target_fenced(&w1.id, Some(1), None, &t1, None).unwrap();
        assert!(!c1);
        let (_, _, c2) = store.bind_or_check_target_fenced(&w2.id, Some(1), None, &t2, None).unwrap();
        assert!(c2, "two Windows hosts sharing a real MachineGuid must flag clone collision");

        let bare1 = store.add_server("Bare A", "bare-a").unwrap();
        let bare2 = store.add_server("Bare B", "bare-b").unwrap();
        let tb1 = VerifiedTarget { host_key: "SHA256:ba".into(), machine_id: "non-linux:windows".into(), account: "a".into(), endpoint: "10.0.2.1:22".into() };
        let tb2 = VerifiedTarget { host_key: "SHA256:bb".into(), machine_id: "non-linux:windows".into(), account: "a".into(), endpoint: "10.0.2.2:22".into() };
        let (_, _, bc1) = store.bind_or_check_target_fenced(&bare1.id, Some(1), None, &tb1, None).unwrap();
        let (_, _, bc2) = store.bind_or_check_target_fenced(&bare2.id, Some(1), None, &tb2, None).unwrap();
        assert!(!bc1 && !bc2, "bare fallback sentinel must not false-positive clone collision");
    }
}
