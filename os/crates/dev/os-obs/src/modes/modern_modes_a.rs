//! Modern Hardware & Rendering QEMU CI Modes (15, 16A+16B, 17):
//! - Mode 15: M8-B VirtIO-Tablet 1:1 Pointer (`<= 1px` 9-pt grid) + M8-C Analytical AA Wallpaper
//!   + Tier 6 Global Cursor over Focused Terminal + Badge Click Focus + Zero Keystroke Leak
//! - Mode 16A: 14-ELF `virtio-vga` 1920x1080 + `FONTD` A8 AA + 3-Cycle Spawn/Reap 0-Page Drift
//! - Mode 16B: 2560x1600 16:10 UEFI GOP + WB-RAM ShadowScanout Fallback
//! - Mode 17: M10-B1 `session.enter-desktop` Anti-Freeze + `-boot strict=on` 1080p Regression

use std::fs;
use std::time::Duration;

use os_abi::trace_log::TraceEventKind;

use crate::engine::audit::EXIT_CLEAN;
use crate::frame::ppm_diff::PpmImage;
use crate::modes::{
    InteractiveSession, ModeError, ModePass, ModeResult, ModeRunConfig, assert_com1_markers,
    assert_no_trap_and_gos1_clean, diff_bbox, exec_events, find_r1_spawn_code, non_black_sampled,
    pixel_rgb, sample_diff_box,
};
use crate::runtime::qemu_runner::{DiskBackend, DisplayBackend, InputBackend, QemuLaunchSpec};

/// Mode 15: VirtIO-Tablet 1:1 absolute pointer (<= 1px), AA wallpaper, Tier 6 cursor, click focus.
pub fn run_mode_15(cfg: &ModeRunConfig) -> ModeResult {
    let mut spec = QemuLaunchSpec::default_for(cfg.os_root.clone(), "mode15", false);
    spec.bootmode_cfg = Some("DESKTOP 1280x720 DEV\n".to_owned());
    spec.include_blkdrv = true;
    spec.include_daemons = true;
    spec.enable_iommu = true;
    spec.com1_interactive = true;
    spec.display = DisplayBackend::Bochs {
        width: 1280,
        height: 720,
        vgamem_mb: Some(32),
    };
    spec.disk = DiskBackend::VirtioBlk {
        path: None,
        iommu: true,
    };
    spec.input = InputBackend::VirtioKbdTablet { iommu: true };
    spec.force_tcg = cfg.force_tcg;

    let mut sess = InteractiveSession::launch(&spec, 1280, 720)?;
    sess.wait_ready(22)?;
    sess.com1.drain(Duration::from_millis(900));

    let mut p_base = sess.screendump("m15_base")?;
    for _ in 0..10 {
        let px = pixel_rgb(&p_base, 10, 8);
        if (px[0] | px[1] | px[2]) != 0 {
            break;
        }
        sess.com1.drain(Duration::from_millis(350));
        p_base = sess.screendump("m15_base")?;
    }

    // 0. M8-C analytical AA SVG wallpaper verification
    let (aa_steps, luma_bins) = check_wallpaper_aa(&p_base);
    if aa_steps < 20 || luma_bins < 35 {
        return Err(ModeError::msg(format!(
            "Mode 15 M8-C wallpaper AA failed: aa_steps={aa_steps} distinct_lumas={luma_bins}"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }

    // A. 9-point 1:1 absolute pointer accuracy (<= 1px) + zero ghosting across 1280x720
    let grid = [
        (40u32, 40u32),
        (640, 40),
        (1230, 40),
        (40, 360),
        (640, 360),
        (1230, 360),
        (40, 650),
        (640, 650),
        (1230, 650),
    ];
    let mut max_err = 0u32;
    for (idx, &(tx, ty)) in grid.iter().enumerate() {
        sess.send_abs(tx, ty, 350)?;
        let img = sess.screendump(&format!("m15_g{idx}"))?;
        let (cnt, (mnx, mny, mxx, mxy)) = diff_bbox(&p_base, &img, 0, 0, 1280, 720);
        if cnt < 60 {
            return Err(
                ModeError::msg(format!("Mode 15 cursor missing at ({tx},{ty}) cnt={cnt}"))
                    .with_bundle(sess.vm.bundle_dir.clone()),
            );
        }
        let err = (mnx + 1).abs_diff(tx).max((mny + 1).abs_diff(ty));
        max_err = max_err.max(err);
        if err > 1 || (mxx - mnx) > 22 || (mxy - mny) > 26 {
            return Err(ModeError::msg(format!(
                "Mode 15 abs pointer drift/ghost at ({tx},{ty}): err={err} bbox=({mnx},{mny}..{mxx},{mxy})"
            ))
            .with_bundle(sess.vm.bundle_dir.clone()));
        }
    }

    // B. Launch windowed Terminal & verify Tier 6 global cursor live outside & ON TOP of Terminal
    sess.send_keys("meta_l-x", 90, 450)?;
    sess.send_keys("i", 90, 950)?;
    let mut p_term = sess.screendump("m15_term")?;
    for _ in 0..8 {
        if diff_bbox(&p_base, &p_term, 200, 100, 1000, 500).0 > 10_000 {
            break;
        }
        sess.com1.drain(Duration::from_millis(350));
        p_term = sess.screendump("m15_term")?;
    }

    let (_, cnt1, (x1, y1, _, _)) =
        wait_cursor(&mut sess, &p_term, 50, 200, (0, 0, 124, 680), "m15_tm1")?;
    if cnt1 < 60 || (x1 + 1).abs_diff(50) > 1 || (y1 + 1).abs_diff(200) > 1 {
        return Err(ModeError::msg(format!(
            "Mode 15 cursor left strip failed: cnt={cnt1} at ({x1},{y1})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }
    let (p_term_m2, cnt2, (x2, y2, _, _)) = wait_cursor(
        &mut sess,
        &p_term,
        1210,
        420,
        (1156, 0, 1280, 680),
        "m15_tm2",
    )?;
    if diff_bbox(&p_term, &p_term_m2, 0, 0, 124, 680).0 != 0
        || cnt2 < 60
        || (x2 + 1).abs_diff(1210) > 1
        || (y2 + 1).abs_diff(420) > 1
    {
        return Err(
            ModeError::msg("Mode 15 cursor right strip or left ghost check failed")
                .with_bundle(sess.vm.bundle_dir.clone()),
        );
    }
    let (_, cnt_ov, (xo, yo, _, _)) = wait_cursor(
        &mut sess,
        &p_term,
        500,
        300,
        (460, 260, 560, 360),
        "m15_tover",
    )?;
    if cnt_ov < 60 || (xo + 1).abs_diff(500) > 1 || (yo + 1).abs_diff(300) > 1 {
        return Err(
            ModeError::msg("Mode 15 Tier 6 cursor occluded over Terminal")
                .with_bundle(sess.vm.bundle_dir.clone()),
        );
    }
    let (p_term_m2, _, _) = wait_cursor(
        &mut sess,
        &p_term,
        1210,
        420,
        (1156, 0, 1280, 680),
        "m15_tm2b",
    )?;
    if diff_bbox(&p_term, &p_term_m2, 460, 260, 560, 360).0 != 0 {
        return Err(
            ModeError::msg("Mode 15 Tier 6 cursor left ghost over Terminal")
                .with_bundle(sess.vm.bundle_dir.clone()),
        );
    }

    // C. Click [GateOS] badge (565, 702) -> Tier 5 SystemPopup opens
    sess.send_click(565, 702, 250, 550)?;
    let mut pop_px = 0u64;
    for _ in 0..6 {
        let p_pop = sess.screendump("m15_pop")?;
        pop_px = diff_bbox(&p_term_m2, &p_pop, 128, 546, 250, 608).0;
        if pop_px >= 500 {
            break;
        }
        sess.com1.drain(Duration::from_millis(300));
    }
    if pop_px < 500 {
        return Err(ModeError::msg(format!(
            "Mode 15 [GateOS] badge click failed to open popup (diff={pop_px})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }

    // D. Click Terminal (500, 300) -> dismisses popup & regains keyboard focus
    sess.send_click(500, 300, 250, 550)?;
    let mut p_refoc = sess.screendump("m15_refoc")?;
    let mut pop_ghosts = diff_bbox(&p_term, &p_refoc, 10, 546, 124, 672).0;
    for _ in 0..5 {
        if pop_ghosts == 0 {
            break;
        }
        sess.com1.drain(Duration::from_millis(300));
        p_refoc = sess.screendump("m15_refoc")?;
        pop_ghosts = diff_bbox(&p_term, &p_refoc, 10, 546, 124, 672).0;
    }
    if pop_ghosts != 0 {
        return Err(
            ModeError::msg(format!("Mode 15 popup left {pop_ghosts} ghost pixels"))
                .with_bundle(sess.vm.bundle_dir.clone()),
        );
    }
    for k in ["h", "e", "l", "p", "ret"] {
        sess.send_keys(k, 60, 140)?;
    }
    sess.com1.drain(Duration::from_millis(650));
    let mut typed_px = 0u64;
    for _ in 0..6 {
        let p_typed = sess.screendump("m15_typed")?;
        typed_px = diff_bbox(&p_refoc, &p_typed, 260, 100, 900, 500).0;
        if typed_px >= 200 {
            break;
        }
        sess.com1.drain(Duration::from_millis(300));
    }
    if typed_px < 200 {
        return Err(ModeError::msg(format!(
            "Mode 15 Terminal did not regain keyboard focus (typed_px={typed_px})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }

    let (bundle, dir) = sess.t2_halt_and_audit("meta_l-x", 12)?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 15", &dir)?;

    let has_transport = exec_events(&bundle).any(|e| {
        e.event_kind == TraceEventKind::InputTransportSwitch as u8 && (e.code & 0x10) != 0
    });
    let has_badge_click = exec_events(&bundle).any(|e| {
        e.event_kind == TraceEventKind::PointerClickHit as u8
            && ((e.code >> 8) & 0xFF) == 2
            && e.arg1 == 3
    });
    let has_menu_sync = exec_events(&bundle).any(|e| {
        e.event_kind == TraceEventKind::MenuStateSync as u8 && ((e.code >> 8) & 0xFF) == 2
    });
    let has_focus =
        exec_events(&bundle).any(|e| e.event_kind == TraceEventKind::ConsoleFocusSwitch as u8);
    let has_ui =
        exec_events(&bundle).any(|e| e.event_kind == TraceEventKind::UiActionDispatch as u8);
    if !(has_transport && has_badge_click && has_menu_sync && has_focus && has_ui) {
        return Err(ModeError::msg(format!(
            "Mode 15 COM2 GOS1 missing events: transport={has_transport} badge={has_badge_click} menu={has_menu_sync} focus={has_focus} ui={has_ui}"
        ))
        .with_bundle(dir));
    }
    let com2_raw = fs::read(dir.join("com2.gos1")).unwrap_or_default();
    if com2_raw.windows(4).any(|w| w.eq_ignore_ascii_case(b"help")) {
        return Err(ModeError::msg("Mode 15 COM2 leaked raw keystrokes ('help')").with_bundle(dir));
    }

    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!(
            "9-pt max_err={max_err}px AA_steps={aa_steps} badge_pop={pop_px}px typed={typed_px}px"
        ),
        cleanup_dirs: vec![dir],
    })
}

/// Mode 16: 16A (14-ELF virtio-vga 1080p + FONTD A8 AA + 3-cycle 0-page) + 16B (2560x1600 GOP).
pub fn run_mode_16(cfg: &ModeRunConfig) -> ModeResult {
    let (frames_a, dir_a, detail_a) = run_mode_16a(cfg)?;
    let (frames_b, dir_b, detail_b) = run_mode_16b(cfg)?;
    Ok(ModePass {
        gos1_frames: frames_a + frames_b,
        audit_exit_code: EXIT_CLEAN,
        detail: format!("16A({detail_a}) + 16B({detail_b})"),
        cleanup_dirs: vec![dir_a, dir_b],
    })
}

fn run_mode_16a(cfg: &ModeRunConfig) -> Result<(u64, std::path::PathBuf, String), ModeError> {
    let mut spec = QemuLaunchSpec::desktop_1080p_ci(cfg.os_root.clone(), "mode16a", cfg.force_tcg);
    spec.boot_strict_ide = false;
    let mut sess = InteractiveSession::launch(&spec, 1920, 1080)?;
    sess.wait_ready(24)?;
    sess.com1.drain(Duration::from_millis(1000));

    let mut p_desk = sess.screendump("m16a_desk")?;
    let mut nb = non_black_sampled(&p_desk, 48);
    for _ in 0..12 {
        if nb >= 30_000 {
            break;
        }
        sess.com1.drain(Duration::from_millis(450));
        p_desk = sess.screendump("m16a_desk")?;
        nb = non_black_sampled(&p_desk, 48);
    }
    if nb < 30_000 {
        return Err(
            ModeError::msg(format!("Mode 16A desktop mostly black ({nb})"))
                .with_bundle(sess.vm.bundle_dir.clone()),
        );
    }

    let mut aa_mid_px = 0u64;
    for cyc in 1..=3 {
        sess.send_keys("meta_l-x", 90, 450)?;
        sess.send_keys("i", 90, 1000)?;
        if cyc == 1 {
            sess.send_ser("svc.list\n", 850)?;
            let mut diff_term = 0u64;
            for _ in 0..8 {
                let p_term = sess.screendump("m16a_term")?;
                diff_term = 0;
                aa_mid_px = 0;
                let w = 1920usize;
                for sy in (180..760).step_by(2) {
                    let row = sy * w * 3;
                    for sx in (320..1500).step_by(2) {
                        let o = row + sx * 3;
                        let (r, g, b) = (p_term.rgb[o], p_term.rgb[o + 1], p_term.rgb[o + 2]);
                        if p_term.rgb[o..o + 3] != p_desk.rgb[o..o + 3] {
                            diff_term += 1;
                        }
                        let lum =
                            (u32::from(r) * 213 + u32::from(g) * 715 + u32::from(b) * 72) / 1000;
                        if (48..=185).contains(&lum)
                            && (r.abs_diff(0x1E) > 8
                                || g.abs_diff(0x1E) > 8
                                || b.abs_diff(0x2E) > 8)
                        {
                            aa_mid_px += 1;
                        }
                    }
                }
                if diff_term >= 10_000 && aa_mid_px >= 40 {
                    break;
                }
                sess.com1.drain(Duration::from_millis(450));
            }
            if diff_term < 10_000 || aa_mid_px < 40 {
                return Err(ModeError::msg(format!(
                    "Mode 16A Terminal/A8 AA check failed: diff={diff_term} aa_mid={aa_mid_px}"
                ))
                .with_bundle(sess.vm.bundle_dir.clone()));
            }
        } else {
            sess.send_ser("sys.status\n", 550)?;
        }
        sess.send_ser("exit\n", 1400)?;
    }

    let (bundle, dir) = sess.t2_halt_and_audit("meta_l-x", 12)?;
    assert_com1_markers(
        &bundle,
        &[
            "OS_BOOT_UEFI_H0_OK",
            "OS_KERNEL_GEX2_N=09",
            "OS_KERNEL_VTD_DMA_ENFORCED_OK",
            "OS_KERNEL_INTERACTIVE_READY",
            "OS_SYSD_HALT_AUTHORIZED",
            "OS_USER_CONSOLE_HALT_REQ",
        ],
        &dir,
    )?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 16A", &dir)?;
    for (code, name) in [
        (0xD006, "LOGD"),
        (0xD007, "STORAGED"),
        (0xD00A, "COMPD"),
        (0xD00D, "DEVMGRD"),
        (0xD00E, "FONTD"),
    ] {
        if find_r1_spawn_code(&bundle, code).is_none() {
            return Err(
                ModeError::msg(format!("Mode 16A missing 0x{code:04X} ({name})")).with_bundle(dir),
            );
        }
    }
    let fontd = find_r1_spawn_code(&bundle, 0xD00E).map_or(0, |e| e.arg0 & 0xFFFF);
    if fontd < 8 {
        return Err(
            ModeError::msg(format!("Mode 16A FONTD AA edges too low ({fontd})")).with_bundle(dir),
        );
    }
    Ok((
        bundle.audit.total_frames,
        dir,
        format!("nb={nb} aa_mid={aa_mid_px} fontd_aa={fontd}"),
    ))
}

fn run_mode_16b(cfg: &ModeRunConfig) -> Result<(u64, std::path::PathBuf, String), ModeError> {
    let mut spec = QemuLaunchSpec::default_for(cfg.os_root.clone(), "mode16b", false);
    spec.bootmode_cfg = Some("DESKTOP 2560x1600 DEV\n".to_owned());
    spec.include_daemons = true;
    spec.com1_interactive = true;
    spec.display = DisplayBackend::Bochs {
        width: 2560,
        height: 1600,
        vgamem_mb: Some(32),
    };
    spec.input = InputBackend::VirtioKbdTablet { iommu: false };
    spec.force_tcg = cfg.force_tcg;

    let mut sess = InteractiveSession::launch(&spec, 2560, 1600)?;
    sess.wait_ready(24)?;
    sess.com1.drain(Duration::from_millis(1400));

    let mut p_desk = sess.screendump("m16b_desk")?;
    let mut nb = non_black_sampled(&p_desk, 96);
    for _ in 0..12 {
        if nb >= 30_000 {
            break;
        }
        sess.com1.drain(Duration::from_millis(500));
        p_desk = sess.screendump("m16b_desk")?;
        nb = non_black_sampled(&p_desk, 96);
    }
    if nb < 30_000 {
        return Err(
            ModeError::msg(format!("Mode 16B 2560x1600 mostly black ({nb})"))
                .with_bundle(sess.vm.bundle_dir.clone()),
        );
    }

    let layout = os_abi::DisplayScaleMetrics::new(2560, 1600).compute_layout(true);
    let mr = layout.quick_menu_rect;
    let cr = layout.console_window_rect;
    let (mx0, my0, mx1, my1) = (
        u32::from(mr.x),
        u32::from(mr.y),
        u32::from(mr.x + mr.width),
        u32::from(mr.y + mr.height),
    );
    // Upper-center Terminal ROI strictly disjoint from bottom-left Quick Menu so Quick Menu
    // pixels can never false-pass Terminal open (and `"exit\n"` `'e'` can never trigger LeaveDesktop).
    let (tx0, ty0, tx1, ty1) = (
        u32::from(cr.x),
        u32::from(cr.y),
        u32::from(cr.x + cr.width),
        u32::from((cr.y + cr.height).min(mr.y)),
    );

    // 1. Open Win+X Quick Menu and verify it actually painted in `quick_menu_rect`.
    let mut menu_diff = 0u64;
    for attempt in 0..2 {
        sess.send_keys("meta_l-x", 90, 650 + attempt * 350)?;
        for _ in 0..6 {
            let p_menu = sess.screendump("m16b_menu")?;
            menu_diff = sample_diff_box(&p_desk, &p_menu, mx0, my0, mx1, my1, 2);
            if menu_diff >= 400 {
                break;
            }
            sess.com1.drain(Duration::from_millis(350));
        }
        if menu_diff >= 400 {
            break;
        }
    }
    if menu_diff < 400 {
        return Err(
            ModeError::msg(format!("Mode 16B Quick Menu did not paint ({menu_diff})"))
                .with_bundle(sess.vm.bundle_dir.clone()),
        );
    }

    // 2. Launch windowed Terminal `[I]` and verify center ROI painted (strictly disjoint from menu).
    sess.send_keys("i", 90, 1400)?;
    let mut diff_px = 0u64;
    for _ in 0..10 {
        let p_term = sess.screendump("m16b_term")?;
        diff_px = sample_diff_box(&p_desk, &p_term, tx0, ty0, tx1, ty1, 4);
        if diff_px >= 3_000 {
            break;
        }
        sess.com1.drain(Duration::from_millis(500));
    }
    if diff_px < 3_000 {
        return Err(
            ModeError::msg(format!("Mode 16B Terminal did not paint ({diff_px})"))
                .with_bundle(sess.vm.bundle_dir.clone()),
        );
    }

    // 3. Exit Terminal over COM1 and wait deterministically for 2560x1600 Desktop repaint
    // before sending Tier 7 T2 Halt keys (avoids 4.1M-pixel software-render races under TCG).
    let mut residual = u64::MAX;
    for attempt in 0..2 {
        sess.send_ser("exit\n", 1200 + attempt * 400)?;
        for _ in 0..10 {
            let p_back = sess.screendump("m16b_back")?;
            residual = sample_diff_box(&p_desk, &p_back, tx0, ty0, tx1, ty1, 4);
            if residual < 1_000 {
                break;
            }
            sess.com1.drain(Duration::from_millis(450));
        }
        if residual < 1_000 {
            break;
        }
    }
    if residual >= 1_000 {
        return Err(ModeError::msg(format!(
            "Mode 16B Desktop did not repaint after Terminal exit (residual={residual})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }
    let (bundle, dir) = sess.t2_halt_and_audit("meta_l-x", 18)?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 16B", &dir)?;
    Ok((
        bundle.audit.total_frames,
        dir,
        format!("2560x1600 nb={nb} diff={diff_px}"),
    ))
}

/// Mode 17: M10-B1 EnterDesktop Anti-Freeze & Strict Boot Regression on virtio-vga 1920x1080.
pub fn run_mode_17(cfg: &ModeRunConfig) -> ModeResult {
    let spec = QemuLaunchSpec::desktop_1080p_ci(cfg.os_root.clone(), "mode17", cfg.force_tcg);
    let mut sess = InteractiveSession::launch(&spec, 1920, 1080)?;
    sess.wait_ready(24)?;
    sess.com1.drain(Duration::from_millis(1000));

    let mut p_boot = sess.screendump("m17_boot")?;
    let mut nb = non_black_sampled(&p_boot, 48);
    for _ in 0..12 {
        if nb >= 30_000 {
            break;
        }
        sess.com1.drain(Duration::from_millis(450));
        p_boot = sess.screendump("m17_boot")?;
        nb = non_black_sampled(&p_boot, 48);
    }
    if nb < 30_000 {
        return Err(
            ModeError::msg(format!("Mode 17 boot desktop mostly black ({nb})"))
                .with_bundle(sess.vm.bundle_dir.clone()),
        );
    }

    // 1. Exit Desktop [E] -> display.info -> session.enter-desktop
    sess.send_keys("meta_l-x", 90, 450)?;
    sess.send_keys("e", 90, 1300)?;
    sess.send_ser("display.info\n", 900)?;
    let p_cons = sess.screendump("m17_cons")?;
    sess.send_ser("session.enter-desktop\n", 1600)?;

    let mut p_reenter = sess.screendump("m17_reenter")?;
    let mut reenter_diff = sample_diff_box(&p_cons, &p_reenter, 0, 0, 1920, 1080, 4);
    for _ in 0..10 {
        if reenter_diff >= 10_000 {
            break;
        }
        sess.com1.drain(Duration::from_millis(450));
        p_reenter = sess.screendump("m17_reenter")?;
        reenter_diff = sample_diff_box(&p_cons, &p_reenter, 0, 0, 1920, 1080, 4);
    }
    if reenter_diff < 10_000 {
        return Err(ModeError::msg(format!(
            "Mode 17 EnterDesktop did not repaint (diff={reenter_diff})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }

    // 2. Click [GateOS] badge (960, 1052) -> Tier 5 Quick Menu MUST open
    sess.send_click(960, 1052, 220, 650)?;
    let mut menu_diff = 0u64;
    for _ in 0..8 {
        let p_menu = sess.screendump("m17_menu")?;
        menu_diff = sample_diff_box(&p_reenter, &p_menu, 10, 760, 420, 1015, 2);
        if menu_diff >= 400 {
            break;
        }
        sess.com1.drain(Duration::from_millis(350));
    }
    if menu_diff < 400 {
        return Err(ModeError::msg(format!(
            "Mode 17 badge click after EnterDesktop failed (diff={menu_diff})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }

    // 3. Launch windowed Terminal [I], run sys.status, exit, T2 Halt
    sess.send_keys("i", 90, 1100)?;
    sess.send_ser("sys.status\n", 800)?;
    let p_term = sess.screendump("m17_term")?;
    let term_diff = sample_diff_box(&p_reenter, &p_term, 260, 120, 1600, 880, 4);
    if term_diff < 5_000 {
        return Err(ModeError::msg(format!(
            "Mode 17 Terminal did not open after EnterDesktop (diff={term_diff})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }
    sess.send_ser("exit\n", 1200)?;

    let (bundle, dir) = sess.t2_halt_and_audit("meta_l-x", 12)?;
    if bundle.com1_text.contains("failed to load Boot0001") {
        return Err(
            ModeError::msg("Mode 17 OVMF hit Boot0001 timeout despite strict=on").with_bundle(dir),
        );
    }
    assert_no_trap_and_gos1_clean(&bundle, "Mode 17", &dir)?;
    let has_badge = exec_events(&bundle).any(|e| {
        e.event_kind == TraceEventKind::PointerClickHit as u8
            && ((e.code >> 8) & 0xFF) == 2
            && e.arg1 == 3
    });
    if !has_badge {
        return Err(
            ModeError::msg("Mode 17 missing post-EnterDesktop PointerClickHit").with_bundle(dir),
        );
    }
    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!("EnterDesktop reenter={reenter_diff} menu={menu_diff} term={term_diff}"),
        cleanup_dirs: vec![dir],
    })
}

fn check_wallpaper_aa(img: &PpmImage) -> (u32, usize) {
    let w = img.width as usize;
    let mut aa_steps = 0u32;
    let mut seen = [false; 256];
    for sx in (360..1160).step_by(32) {
        let mut prev: Option<u32> = None;
        for sy in 120..620 {
            let p = (sy * w + sx) * 3;
            let lum = (u32::from(img.rgb[p]) * 213
                + u32::from(img.rgb[p + 1]) * 715
                + u32::from(img.rgb[p + 2]) * 72)
                / 1000;
            seen[lum.min(255) as usize] = true;
            if let Some(pl) = prev {
                let d = lum.abs_diff(pl);
                if (3..=42).contains(&d) {
                    aa_steps += 1;
                }
            }
            prev = Some(lum);
        }
    }
    let distinct = seen.iter().filter(|&&b| b).count();
    (aa_steps, distinct)
}

type CursorWaitResult = (PpmImage, u64, (u32, u32, u32, u32));

fn wait_cursor(
    sess: &mut InteractiveSession,
    base: &PpmImage,
    tx: u32,
    ty: u32,
    roi: (u32, u32, u32, u32),
    tag: &str,
) -> Result<CursorWaitResult, ModeError> {
    sess.send_abs(tx, ty, 350)?;
    let mut img = sess.screendump(tag)?;
    let (mut cnt, mut bbox) = diff_bbox(base, &img, roi.0, roi.1, roi.2, roi.3);
    for _ in 0..6 {
        if cnt >= 60 && (bbox.0 + 1).abs_diff(tx) <= 1 && (bbox.1 + 1).abs_diff(ty) <= 1 {
            break;
        }
        sess.com1.drain(Duration::from_millis(300));
        img = sess.screendump(tag)?;
        (cnt, bbox) = diff_bbox(base, &img, roi.0, roi.1, roi.2, roi.3);
    }
    Ok((img, cnt, bbox))
}
