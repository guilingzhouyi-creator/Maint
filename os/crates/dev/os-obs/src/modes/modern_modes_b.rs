//! Modern SMP, Freeze-Regression, and HSM/Cursor-DAG QEMU CI Modes (18, 19, 20):
//! - Mode 18: M12 Real SMP (`-smp 2`) + 14-ELF `virtio-vga` 1080p Desktop GUI + Shootdown
//! - Mode 19: M15-A 3x Desktop <-> Fullscreen Console + Burst Input + Offline ISO-UTC/TZ
//! - Mode 20: M15-B 4-Domain HSM + 22-Click Cliff + GUI-Only Pointer Gate + Cursor Config/DAG

use std::collections::BTreeSet;
use std::time::Duration;

use os_abi::trace_log::TraceEventKind;

use crate::engine::audit::EXIT_CLEAN;
use crate::modes::{
    InteractiveSession, ModeError, ModePass, ModeResult, ModeRunConfig, assert_com1_markers,
    assert_no_trap_and_gos1_clean, exec_events, sample_diff_box,
};
use crate::runtime::qemu_runner::QemuLaunchSpec;

/// Mode 18: Real SMP (`-smp 2`) + 14-ELF `virtio-vga` 1920x1080 Desktop GUI + MSI-X + Shootdown.
pub fn run_mode_18(cfg: &ModeRunConfig) -> ModeResult {
    let mut spec = QemuLaunchSpec::desktop_1080p_ci(cfg.os_root.clone(), "mode18", cfg.force_tcg);
    spec.smp = 2;
    let mut sess = InteractiveSession::launch(&spec, 1920, 1080)?;
    sess.wait_ready(28)?;
    sess.com1.drain(Duration::from_millis(1500));

    sess.send_keys("meta_l-x", 60, 600)?;
    sess.send_keys("i", 60, 1300)?;
    sess.send_ser("sched.stats\n", 800)?;
    sess.send_ser("mem.status\n", 800)?;
    sess.send_ser("exit\n", 1200)?;

    let (bundle, dir) = sess.t2_halt_and_audit("meta_l-x", 15)?;
    assert_com1_markers(
        &bundle,
        &[
            "OS_KERNEL_SMP_AP_ONLINE_OK",
            "OS_KERNEL_TLB_SHOOTDOWN_OK",
            "OS_KERNEL_SMP_STEAL_OK",
        ],
        &dir,
    )?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 18", &dir)?;

    let reaps = exec_events(&bundle)
        .filter(|e| e.event_kind == TraceEventKind::ProcReap as u8)
        .count();
    if reaps == 0 {
        return Err(
            ModeError::msg("Mode 18 COM2 GOS1 missing ProcReap under -smp 2").with_bundle(dir),
        );
    }
    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!("SMP -smp 2 14-ELF GUI reaps={reaps}"),
        cleanup_dirs: vec![dir],
    })
}

/// Mode 19: M15-A 3x Desktop <-> Fullscreen Console Freeze Regression + Offline ISO-UTC/TZ.
pub fn run_mode_19(cfg: &ModeRunConfig) -> ModeResult {
    let spec = QemuLaunchSpec::desktop_1080p_ci(cfg.os_root.clone(), "mode19", cfg.force_tcg);
    let mut sess = InteractiveSession::launch(&spec, 1920, 1080)?;
    sess.wait_ready(28)?;
    sess.com1.drain(Duration::from_millis(1400));

    for cycle in 1..=3u32 {
        sess.send_keys("alt-x", 60, 550)?;
        sess.send_keys("e", 60, 350)?;
        burst_pointer(&mut sess, 300 + cycle * 40, 220 + cycle * 30)?;
        sess.com1.drain(Duration::from_millis(1100));
        if cycle == 1 {
            for cmd in [
                "time.now\n",
                "time.tz.set --offset +08:00\n",
                "time.now\n",
                "time.status\n",
            ] {
                sess.send_ser(cmd, 600)?;
            }
        } else {
            sess.send_ser("time.now\n", 550)?;
        }
        sess.send_ser("session.enter-desktop\n", 100)?;
        burst_pointer(&mut sess, 640 + cycle * 20, 420)?;
        sess.com1.drain(Duration::from_millis(1300));
        sess.send_keys("alt-x", 60, 450)?;
        sess.send_keys("esc", 60, 450)?;
    }

    let (bundle, dir) = sess.t2_halt_and_audit("alt-x", 15)?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 19", &dir)?;

    let gui_spawns = exec_events(&bundle)
        .filter(|e| e.event_kind == TraceEventKind::ProcSpawn as u8 && matches!(e.code, 1 | 2))
        .count();
    let tz_ops = exec_events(&bundle)
        .filter(|e| {
            e.event_kind == TraceEventKind::UiActionDispatch as u8
                && (e.arg0 & 0xFFFF) == 21
                && ((e.arg0 >> 16) & 0xFFFF) == 0x1503
                && e.code == 0
        })
        .count();
    if gui_spawns < 6 || tz_ops == 0 {
        return Err(ModeError::msg(format!(
            "Mode 19 GOS1 assertions failed: gui_spawns={gui_spawns} (exp >=6), tz_ops={tz_ops}"
        ))
        .with_bundle(dir));
    }
    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!("3x Desktop<->Console cycles gui_spawns={gui_spawns} tz_ops={tz_ops}"),
        cleanup_dirs: vec![dir],
    })
}

/// Mode 20: M15-B 4-Domain HSM + 22-Click Cliff + GUI-Only Pointer Gate + Cursor Config/DAG E2E.
pub fn run_mode_20(cfg: &ModeRunConfig) -> ModeResult {
    let spec = QemuLaunchSpec::desktop_1080p_ci(cfg.os_root.clone(), "mode20", cfg.force_tcg);
    let mut sess = InteractiveSession::launch(&spec, 1920, 1080)?;
    sess.wait_ready(28)?;
    sess.com1.drain(Duration::from_millis(1400));
    let p_boot = sess.screendump("m20_boot")?;

    // 1. Break old 16-upcall cliff with 22 pointer clicks across Desktop
    for i in 0..22u32 {
        sess.send_click(360 + (i % 7) * 80, 260 + (i / 7) * 70, 50, 70)?;
    }
    sess.com1.drain(Duration::from_millis(400));

    // 2. Click [GateOS] badge AFTER 22 clicks -> Quick Menu MUST still open cleanly!
    sess.send_click(960, 1052, 220, 650)?;
    let mut menu_diff = 0u64;
    for _ in 0..8 {
        let p_menu = sess.screendump("m20_menu")?;
        menu_diff = sample_diff_box(&p_boot, &p_menu, 10, 760, 420, 1015, 2);
        if menu_diff >= 400 {
            break;
        }
        sess.com1.drain(Duration::from_millis(350));
    }
    if menu_diff < 400 {
        return Err(ModeError::msg(format!(
            "Mode 20 Desktop hung after 22 clicks (menu_diff={menu_diff})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }

    // 3. Launch windowed Terminal [I] and exercise cursor.* + DAG conflict arbitration
    sess.send_keys("i", 70, 1100)?;
    for cmd in [
        "cursor.status\n",
        "drv.list\n",
        "input.status\n",
        "cursor.size --pct 120\n",
        "cursor.size --reset true\n",
        "cursor.config --layer-spec layer_id=21/tier=theme/size_pct=110/fill=#00AABB\n",
        "cursor.config --layer-spec layer_id=22/tier=theme/size_pct=95/components=body,outline\n",
        "cursor.conflicts\n",
        "cursor.config --layer-spec layer_id=22/tier=theme/depends_on=21/size_pct=95/components=body,outline\n",
        "cursor.conflicts\n",
        "cursor.config --reset true\n",
        "exit\n",
    ] {
        sess.send_ser(cmd, 550)?;
    }
    sess.com1.drain(Duration::from_millis(900));

    // 4. Leave Desktop to Fullscreen Non-GUI Console (GuiPointer MUST quiesce!) & re-enter
    sess.send_keys("alt-x", 70, 500)?;
    sess.send_keys("e", 70, 1100)?;
    for step in 0..6u32 {
        sess.send_click(500 + step * 50, 380 + step * 20, 40, 60)?;
    }
    sess.send_ser("cursor.status\n", 550)?;
    sess.send_ser("input.status\n", 550)?;
    sess.send_ser("session.enter-desktop\n", 1400)?;

    let (bundle, dir) = sess.t2_halt_and_audit("alt-x", 15)?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 20", &dir)?;

    let hsm_ev: Vec<_> = exec_events(&bundle)
        .filter(|e| e.event_kind == TraceEventKind::HsmTransition as u8)
        .collect();
    let hsm_illegal = exec_events(&bundle)
        .filter(|e| e.event_kind == TraceEventKind::HsmIllegalEdge as u8)
        .count();
    let cursor_pcts: Vec<u16> = exec_events(&bundle)
        .filter(|e| e.event_kind == TraceEventKind::CursorPolicySync as u8)
        .map(|e| e.code)
        .collect();
    let dag_conflicts = exec_events(&bundle)
        .filter(|e| e.event_kind == TraceEventKind::ConfigDagConflict as u8)
        .count();
    let ui_ok = |op: u32| -> usize {
        exec_events(&bundle)
            .filter(|e| {
                e.event_kind == TraceEventKind::UiActionDispatch as u8
                    && (e.arg0 & 0xFFFF) == 15
                    && ((e.arg0 >> 16) & 0xFFFF) == op
                    && e.code == 0
            })
            .count()
    };

    if hsm_ev.len() < 4 || hsm_illegal != 0 {
        return Err(ModeError::msg(format!(
            "Mode 20 HSM failed: transitions={} illegal={hsm_illegal}",
            hsm_ev.len()
        ))
        .with_bundle(dir));
    }
    if ui_ok(0x0F07) == 0 || ui_ok(0x0F08) == 0 || ui_ok(0x0F09) == 0 || ui_ok(0x0F0A) == 0 {
        return Err(
            ModeError::msg("Mode 20 missing cursor.* 0x0F07..0x0F0A dispatches").with_bundle(dir),
        );
    }
    if dag_conflicts == 0
        || !cursor_pcts.contains(&120)
        || !cursor_pcts.contains(&95)
        || !cursor_pcts.contains(&70)
    {
        return Err(ModeError::msg(format!(
            "Mode 20 cursor/DAG failed: conflicts={dag_conflicts} pcts={cursor_pcts:?}"
        ))
        .with_bundle(dir));
    }
    let ptr_states: BTreeSet<u32> = hsm_ev.iter().map(|e| (e.arg0 >> 16) & 0xFF).collect();
    if !ptr_states.contains(&5) || !ptr_states.contains(&2) {
        return Err(ModeError::msg(format!(
            "Mode 20 PointerDriver did not toggle Armed(5)<->Quiesced(2): {ptr_states:?}"
        ))
        .with_bundle(dir));
    }

    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!(
            "22-click HSM({}) ptr={ptr_states:?} pcts={cursor_pcts:?} dag_conflicts={dag_conflicts}",
            hsm_ev.len()
        ),
        cleanup_dirs: vec![dir],
    })
}

fn burst_pointer(sess: &mut InteractiveSession, cx: u32, cy: u32) -> Result<(), ModeError> {
    for step in 0..8u32 {
        sess.send_abs(cx + step * 35, cy + step * 18, 30)?;
    }
    sess.com1.drain(Duration::from_millis(200));
    Ok(())
}
