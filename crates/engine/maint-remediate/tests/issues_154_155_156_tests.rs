//! Integration tests for #154 adaptive quarantine state machine & two-phase cleanup,
//! #155 PlanQuarantine AutoGC execution parity, and #156 deferred GC queue evaluator.

#![cfg(all(
    windows,
    feature = "sqlite-sessions",
    feature = "dedup",
    feature = "full-scanners"
))]

use maint_core::config::{Policy, QuarantinePlacementMode};
use maint_core::rules::{AutoGcPathRuleSpec, PathOriginSpec, RuleMatcherSpec, SemanticAnchor};
use maint_remediate::autogc::AutoGcCandidate;
use maint_remediate::deferred_queue::{
    DeferredGcQueueDoc, DeferredHostSnapshot, collect_or_enqueue_deferred_rules,
    deferred_queue_path, evaluate_due_deferred_entries, load_deferred_queue,
};
use maint_remediate::plan_engine::{
    PlacementMode, PlacementRequest, RollbackItem, RollbackReceipt, VolumeProbePort,
    is_authorized_plan_quarantine_root, register_quarantine_root, remove_plan_with_external_roots,
    select_quarantine_placement,
};
use maint_win32::filesystem_ntfs::FixedVolumeCandidate;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

struct MockVolumeProbe {
    volumes: Vec<FixedVolumeCandidate>,
    unwritable_vols: BTreeSet<String>,
}

impl VolumeProbePort for MockVolumeProbe {
    fn fixed_volumes(&self) -> Vec<FixedVolumeCandidate> {
        self.volumes.clone()
    }
    fn volume_key_for_path(&self, path: &Path) -> Option<String> {
        let s = path.to_string_lossy();
        let bytes = s.as_bytes();
        (bytes.len() >= 2 && bytes[1] == b':')
            .then(|| format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    }
    fn ensure_writable(&self, dir: &Path) -> std::io::Result<()> {
        if let Some(k) = self.volume_key_for_path(dir)
            && self.unwritable_vols.contains(&k)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "mock read-only",
            ));
        }
        Ok(())
    }
    fn is_reparse(&self, _path: &Path) -> bool {
        false
    }
}

fn vol(prefix: &str, root: &str, avail_gb: u64, read_only: bool) -> FixedVolumeCandidate {
    FixedVolumeCandidate {
        drive_root: root.to_owned(),
        drive_prefix: prefix.to_owned(),
        fs: "NTFS".to_owned(),
        volume_serial: 1,
        available_bytes: avail_gb * 1_073_741_824,
        total_bytes: 500 * 1_073_741_824,
        is_read_only: read_only,
    }
}

#[test]
fn placement_state_machine_covers_p1_p2_p3_and_fail_closed() {
    let mut pol = Policy {
        system_drive: "C:".to_owned(),
        ..Policy::default()
    };
    let req = PlacementRequest {
        main_dir: Path::new(r"C:\Maint"),
        out_dir: Path::new(r"C:\MaintOut"),
        plan_id: "plan-abc",
        target_path: Path::new(r"D:\cache\big"),
        estimated_bytes: 4 * 1_073_741_824,
        allow_same_volume: true,
    };

    // P1: Same-volume atomic rename when D: has >= metadata headroom.
    let p1 = MockVolumeProbe {
        volumes: vec![vol("C:", r"C:\", 50, false), vol("D:", r"D:\", 1, false)],
        unwritable_vols: BTreeSet::new(),
    };
    let d1 = select_quarantine_placement(&req, &pol, &p1);
    assert!(d1.is_ok(), "P1 must succeed: {d1:?}");
    if let Ok(d) = d1 {
        assert_eq!(d.mode, PlacementMode::SameVolumeAtomic);
        assert_eq!(d.volume_id, "D:");
    }

    // P2: Configured cross-volume fallback when D: is read-only.
    pol.clean_behavior.quarantine_fallback_roots = vec![r"E:\q-fallback".to_owned()];
    let p2 = MockVolumeProbe {
        volumes: vec![
            vol("C:", r"C:\", 50, false),
            vol("D:", r"D:\", 10, true),
            vol("E:", r"E:\", 20, false),
            vol("F:", r"F:\", 100, false),
        ],
        unwritable_vols: BTreeSet::new(),
    };
    let d2 = select_quarantine_placement(&req, &pol, &p2);
    assert!(d2.is_ok(), "P2 must succeed: {d2:?}");
    if let Ok(d) = d2 {
        assert_eq!(d.mode, PlacementMode::ConfiguredCrossVolume);
        assert_eq!(d.volume_id, "E:");
    }

    // P3: Largest free fixed volume when no fallback fits.
    pol.clean_behavior.quarantine_fallback_roots.clear();
    let p3 = MockVolumeProbe {
        volumes: vec![
            vol("C:", r"C:\", 20, false),
            vol("D:", r"D:\", 10, true),
            vol("F:", r"F:\", 120, false),
        ],
        unwritable_vols: BTreeSet::new(),
    };
    let d3 = select_quarantine_placement(&req, &pol, &p3);
    assert!(d3.is_ok(), "P3 must succeed: {d3:?}");
    if let Ok(d) = d3 {
        assert_eq!(d.mode, PlacementMode::LargestFreeVolume);
        assert_eq!(d.volume_id, "F:");
    }

    // P4: Fail-closed when every candidate volume lacks headroom or writability.
    let p4 = MockVolumeProbe {
        volumes: vec![vol("C:", r"C:\", 1, false), vol("D:", r"D:\", 1, true)],
        unwritable_vols: BTreeSet::new(),
    };
    let err = select_quarantine_placement(&req, &pol, &p4);
    assert!(
        err.err()
            .is_some_and(|e| e.to_string().contains("fail-closed"))
    );

    // Legacy mode rejects non-default placement and checks default C: headroom.
    pol.clean_behavior.quarantine_placement = QuarantinePlacementMode::LegacyOutDir;
    let d_leg = select_quarantine_placement(&req, &pol, &p1);
    assert!(d_leg.is_ok(), "legacy must pick C: {d_leg:?}");
    if let Ok(d) = d_leg {
        assert_eq!(d.mode, PlacementMode::LegacyOutDir);
        assert_eq!(d.volume_id, "C:");
    }
}

#[test]
fn external_root_owner_guard_and_two_phase_purge() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let main_dir = td.path().join("home");
    let other_home = td.path().join("other-home");
    let out_dir = td.path().join("out");
    let ext_container = td.path().join("ext-vol").join(".maint-quarantine");
    let plan_id = "plan-two-phase";
    let local_plan = out_dir.join("quarantine").join(plan_id);
    let ext_plan = ext_container.join(plan_id);
    assert!(fs::create_dir_all(&main_dir).is_ok());
    assert!(fs::create_dir_all(&other_home).is_ok());
    assert!(fs::create_dir_all(&local_plan).is_ok());
    assert!(fs::create_dir_all(&ext_plan).is_ok());
    assert!(fs::write(ext_plan.join("blob.bin"), vec![7u8; 4096]).is_ok());

    assert!(register_quarantine_root(&out_dir, &main_dir, &ext_container, "D:").is_ok());
    assert!(is_authorized_plan_quarantine_root(
        &out_dir,
        Some(&main_dir),
        plan_id,
        &ext_plan
    ));
    assert!(!is_authorized_plan_quarantine_root(
        &out_dir,
        Some(&other_home),
        plan_id,
        &ext_plan
    ));
    let spoofed = td.path().join("unregistered").join(plan_id);
    assert!(!is_authorized_plan_quarantine_root(
        &out_dir,
        Some(&main_dir),
        plan_id,
        &spoofed
    ));

    let receipt = RollbackReceipt {
        schema_version: 1,
        plan_id: plan_id.to_owned(),
        applied_at_utc: "2026-12-31T00:00:00Z".to_owned(),
        maint_home: None,
        items: vec![RollbackItem {
            step_id: "s1".to_owned(),
            item_kind: "quarantine".to_owned(),
            original_path: td.path().join("orig").display().to_string(),
            quarantined_path: ext_plan.join("blob.bin").display().to_string(),
            archive_id: String::new(),
            state_undo: None,
            placement_mode: Some("same_volume_atomic".to_owned()),
            quarantine_root: Some(ext_plan.display().to_string()),
            volume_id: Some("D:".to_owned()),
            sha256: None,
            orphan_wal_opt_in_bypass: None,
            rule_id: None,
        }],
    };
    assert!(
        fs::write(
            local_plan.join(maint_core::config::catalog::FILE_ROLLBACK_JSON),
            serde_json::to_string(&receipt).unwrap_or_default()
        )
        .is_ok()
    );

    let outcome = remove_plan_with_external_roots(&out_dir, &local_plan, plan_id);
    assert!(outcome.removed_completely);
    assert!(!ext_plan.exists());
    assert!(!local_plan.exists());
}

#[test]
fn deferred_gc_queue_respects_dry_run_debounce_cooldown_and_elevation() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let out_dir = td.path().join("out");
    let mut pol = Policy::default();
    pol.autogc.deferred_gc.enabled = true;
    pol.autogc.deferred_gc.idle_min_sec = 300;
    pol.autogc.deferred_gc.boot_quiet_min_sec = 120;
    pol.autogc.deferred_gc.boot_quiet_max_uptime_sec = 1800;

    pol.registered_autogc_paths = vec![
        AutoGcPathRuleSpec {
            id: "user-cache-exit".to_owned(),
            origin: PathOriginSpec::Anchor {
                anchor: SemanticAnchor::UserCache,
                rel: "app-a".to_owned(),
            },
            matcher: RuleMatcherSpec::DirSize,
            action_tier: maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
            action_kind: maint_core::config::catalog::ACTION_KIND_REMOVE_DIR.to_owned(),
            safe_auto: true,
            lock_procs: vec!["app-a.exe".to_owned()],
            deferred_trigger: "on_process_exit".to_owned(),
            exit_debounce_sec: Some(30),
            deferred_ttl_hours: Some(24),
            deferred_cooldown_hours: Some(6),
            ..Default::default()
        },
        AutoGcPathRuleSpec {
            id: "wsl-vhdx-idle".to_owned(),
            origin: PathOriginSpec::Anchor {
                anchor: SemanticAnchor::UserCache,
                rel: "wsl".to_owned(),
            },
            matcher: RuleMatcherSpec::DirSize,
            action_tier: maint_core::config::catalog::ACCESS_TIER_ELEVATED_BATCH.to_owned(),
            action_kind: maint_core::config::catalog::ACTION_KIND_VHDX_COMPACT.to_owned(),
            safe_auto: false,
            deferred_trigger: "on_idle_window".to_owned(),
            ..Default::default()
        },
    ];

    let cands = vec![
        AutoGcCandidate {
            id: "GC-01".to_owned(),
            category: "CustomAutoGc".to_owned(),
            title: "locked user cache".to_owned(),
            path: "C:\\cache".to_owned(),
            total_bytes: Some(1024),
            total_gb: 0.0,
            total_mb: 1.0,
            reclaimable_bytes: 1024,
            reclaimable_gb: 0.0,
            reclaimable_mb: 1.0,
            safe_auto: true,
            locked: true,
            soft_locked: false,
            reason: "locked".to_owned(),
            action_kind: "RemoveDir".to_owned(),
            action_meta: serde_json::json!({ "customRuleId": "user-cache-exit" }),
            executed: false,
        },
        AutoGcCandidate {
            id: "GC-02".to_owned(),
            category: "Vhdx".to_owned(),
            title: "wsl vhdx".to_owned(),
            path: "C:\\wsl\\ext4.vhdx".to_owned(),
            total_bytes: Some(2048),
            total_gb: 0.0,
            total_mb: 2.0,
            reclaimable_bytes: 2048,
            reclaimable_gb: 0.0,
            reclaimable_mb: 2.0,
            safe_auto: false,
            locked: false,
            soft_locked: false,
            reason: "offline".to_owned(),
            action_kind: "VhdxCompact".to_owned(),
            action_meta: serde_json::json!({ "customRuleId": "wsl-vhdx-idle" }),
            executed: false,
        },
    ];

    // dry-run MUST NOT touch disk.
    let preview = collect_or_enqueue_deferred_rules(&out_dir, &pol, &cands, true);
    assert_eq!(preview.len(), 2);
    assert!(!deferred_queue_path(&out_dir).exists());

    // Real run persists both.
    let queued = collect_or_enqueue_deferred_rules(&out_dir, &pol, &cands, false);
    assert_eq!(queued.len(), 2);
    let mut doc: DeferredGcQueueDoc = load_deferred_queue(&out_dir);
    assert_eq!(doc.items.len(), 2);
    let now = doc.items[0].queued_at_epoch + 10;

    // While process runs and WSL runs + fullscreen: nothing fires.
    let mut busy_snap = DeferredHostSnapshot {
        running_procs_lower: BTreeSet::from(["app-a.exe".to_owned()]),
        on_ac_power: true,
        power_saver: false,
        foreground_fullscreen: true,
        user_idle_sec: 600,
        uptime_sec: 500,
        wsl_running: true,
    };
    let e1 = evaluate_due_deferred_entries(&mut doc, &pol, &busy_snap, &BTreeMap::new(), now);
    assert!(e1.to_execute.is_empty());
    assert!(e1.plan_ready_elevated.is_empty());

    // Process gone < debounce_sec: still suppressed.
    busy_snap.running_procs_lower.clear();
    busy_snap.wsl_running = false;
    busy_snap.foreground_fullscreen = false;
    let short_wait = BTreeMap::from([("user-cache-exit".to_owned(), 10)]);
    let e2 = evaluate_due_deferred_entries(&mut doc, &pol, &busy_snap, &short_wait, now);
    assert!(e2.to_execute.is_empty());
    assert_eq!(e2.plan_ready_elevated, vec!["wsl-vhdx-idle"]);

    // Process gone >= debounce_sec: executes user rule; elevated stays plan-ready only.
    let long_wait = BTreeMap::from([("user-cache-exit".to_owned(), 35)]);
    let e3 = evaluate_due_deferred_entries(&mut doc, &pol, &busy_snap, &long_wait, now);
    assert_eq!(e3.to_execute, vec!["user-cache-exit"]);
    assert_eq!(e3.plan_ready_elevated, vec!["wsl-vhdx-idle"]);

    // Cooldown suppresses immediate re-trigger.
    doc.last_triggered_by_rule
        .insert("user-cache-exit".to_owned(), now);
    let e4 = evaluate_due_deferred_entries(&mut doc, &pol, &busy_snap, &long_wait, now + 60);
    assert!(e4.to_execute.is_empty());

    // Disabling rule before TTL invalidates and removes queued item on next eval.
    pol.registered_autogc_paths[0].enabled = false;
    let e5 = evaluate_due_deferred_entries(&mut doc, &pol, &busy_snap, &long_wait, now + 120);
    assert_eq!(e5.invalid_removed, 1);

    // Remaining item expires cleanly after default 72h TTL (> 259_200s).
    let e6 = evaluate_due_deferred_entries(&mut doc, &pol, &busy_snap, &long_wait, now + 300_000);
    assert_eq!(e6.expired_removed, 1);
    assert!(doc.items.is_empty());
    assert!(deferred_queue_path(&out_dir).is_file());
}

#[test]
fn remove_quarantine_dir_with_report_clears_readonly_and_measures_bytes() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let pdir = td.path().join("plan-ro-purge");
    assert!(fs::create_dir_all(&pdir).is_ok());
    let ro_file = pdir.join("ro.bin");
    assert!(fs::write(&ro_file, vec![9u8; 8192]).is_ok());
    if let Ok(meta) = fs::metadata(&ro_file) {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        let _ = fs::set_permissions(&ro_file, perms);
    }
    let out = maint_remediate::plan_engine::remove_quarantine_dir_with_report(&pdir);
    assert!(
        out.removed_completely,
        "readonly quarantine dir should purge: {out:?}"
    );
    assert!(out.bytes_before >= 8192);
    assert_eq!(out.bytes_after, 0);
    assert!(!pdir.exists());
}
