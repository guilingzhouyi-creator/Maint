//! Desktop, Cursor, VirtIO-GPU 2D, and Z-Order QEMU CI Modes:
//! - Mode 7: Desktop Shell 1080p + T2 ttl=0 + Deny Restoration + Exit + Roundtrip + Atomic Replace
//! - Mode 10: Full-Stack 5-Daemon Desktop 720p + SYSD-Exclusive Layer 2 T2 Halt
//! - Mode 11: 200Hz PS/2 AA Shadowed Cursor Zero-Ghosting + 5-Daemon Runtime
//! - Mode 13: VirtIO-GPU 2D + VirtIO-Input + Smooth AA Cursor Zero-Ghosting
//! - Mode 14: M5 Pixel-Accurate Z-Order (Tier 5 SystemPopup > Tier 1 Terminal zero bleed-through)

use std::time::Duration;

use os_abi::gos1::Gos1Kind;

use crate::engine::audit::EXIT_CLEAN;
use crate::modes::{
    InteractiveSession, ModeError, ModePass, ModeResult, ModeRunConfig, assert_com1_markers,
    assert_no_trap_and_gos1_clean, find_r1_spawn_code, pixel_rgb, rect_diff_px,
};
use crate::runtime::qemu_runner::{DiskBackend, DisplayBackend, InputBackend, QemuLaunchSpec};

/// Mode 7: Desktop Shell 1920x1080 lifecycle + T2 ttl=0 + zero-ghost deny/exit + roundtrip + replace.
pub fn run_mode_7(cfg: &ModeRunConfig) -> ModeResult {
    let mut spec = QemuLaunchSpec::default_for(cfg.os_root.clone(), "mode07", false);
    spec.bootmode_cfg = Some("DESKTOP 1920x1080 DEV\n".to_owned());
    spec.include_daemons = true;
    spec.com1_interactive = true;
    spec.display = DisplayBackend::Bochs {
        width: 1920,
        height: 1080,
        vgamem_mb: None,
    };
    spec.input = InputBackend::VirtioKbdMouse;
    spec.force_tcg = cfg.force_tcg;

    let mut sess = InteractiveSession::launch(&spec, 1920, 1080)?;
    sess.wait_ready(18)?;
    sess.com1.drain(Duration::from_millis(800));

    let mut p_desk = sess.screendump("m07_desk")?;
    for _ in 0..12 {
        let top = pixel_rgb(&p_desk, 10, 8);
        let bar = pixel_rgb(&p_desk, 1010, 1058);
        if (top[0] | top[1] | top[2]) != 0 && (bar[0] | bar[1] | bar[2]) != 0 {
            break;
        }
        sess.com1.drain(Duration::from_millis(350));
        p_desk = sess.screendump("m07_desk")?;
    }

    // 1. Open Quick Menu -> windowed Console [I]
    sess.send_keys("alt-x", 70, 400)?;
    sess.send_keys("i", 70, 900)?;
    let p_win = sess.screendump("m07_win")?;

    // 2. Run production IDL commands inside windowed Console
    for cmd in [
        "sys.status\n",
        "mem.monitor\n",
        "display.info |> compact\n",
        "settings.get\n",
        "settings.set --profile dev --compact on\n",
        "input.status\n",
        "drv.list\n",
        "audit.tail --limit 6\n",
        "desktop.bar --visible off\n",
        "desktop.bar --visible on\n",
        "session.status\n",
    ] {
        sess.send_ser(cmd, 450)?;
    }
    let p_pre_t2 = sess.screendump("m07_pre_t2")?;

    // 2b. Layer 2 T2 modal ttl=0 persistence (>3.2s) + Deny exact pixel restore
    sess.send_ser("power.halt\n", 600)?;
    let p_t2_open = sess.screendump("m07_t2_open")?;
    sess.com1.drain(Duration::from_millis(3200));
    let p_t2_still = sess.screendump("m07_t2_still")?;
    sess.send_keys("d", 70, 700)?;
    let pre_corner = pixel_rgb(&p_pre_t2, 12, 12);
    let mut p_post_deny = sess.screendump("m07_post_deny")?;
    for _ in 0..9 {
        if pixel_rgb(&p_post_deny, 12, 12) == pre_corner {
            break;
        }
        sess.com1.drain(Duration::from_millis(350));
        p_post_deny = sess.screendump("m07_post_deny")?;
    }

    sess.send_ser("settings.set --profile prod --compact off\n", 450)?;
    sess.send_ser("exit\n", 1200)?;
    let mut p_after_exit = sess.screendump("m07_after_exit")?;
    for _ in 0..12 {
        if pixel_rgb(&p_after_exit, 1010, 1058) == pixel_rgb(&p_desk, 1010, 1058)
            && pixel_rgb(&p_after_exit, 10, 8) == pixel_rgb(&p_desk, 10, 8)
            && pixel_rgb(&p_after_exit, 10, 248) == pixel_rgb(&p_desk, 10, 248)
        {
            break;
        }
        sess.com1.drain(Duration::from_millis(350));
        p_after_exit = sess.screendump("m07_after_exit")?;
    }

    // 3. Exit Desktop [E] -> fullscreen System Console + T2 modal verify
    sess.send_keys("meta_l-x", 70, 400)?;
    sess.send_keys("e", 70, 900)?;
    for cmd in [
        "session.status\n",
        "approval.list\n",
        "notify.list\n",
        "diag.log\n",
        "exit\n",
    ] {
        sess.send_ser(cmd, 480)?;
    }
    let p_syscon = sess.screendump("m07_syscon")?;
    sess.send_ser("power.halt\n", 600)?;
    let p_syscon_t2 = sess.screendump("m07_syscon_t2")?;
    sess.send_keys("d", 70, 700)?;
    let p_syscon_post = sess.screendump("m07_syscon_post")?;

    // 4. Bidirectional roundtrip + reopen + idle HLT + 2nd-terminal atomic replace
    sess.send_ser("session.enter-desktop\n", 1000)?;
    sess.send_keys("meta_l-x", 70, 400)?;
    sess.send_keys("e", 70, 900)?;
    sess.send_ser("session.enter-desktop\n", 1000)?;
    sess.send_keys("alt-x", 70, 400)?;
    sess.send_keys("i", 70, 900)?;
    let p_reopen_pre = sess.screendump("m07_reopen_pre")?;
    sess.com1.drain(Duration::from_millis(1500));
    for cmd in [
        "\n\n\n",
        "sys.status\n",
        "mem.monitor\n",
        "proc.list\n",
        "diag.log --source dag\n",
    ] {
        sess.send_ser(cmd, 480)?;
    }
    let p_reopen_post = sess.screendump("m07_reopen_post")?;

    sess.send_keys("meta_l-x", 70, 400)?;
    sess.send_keys("i", 70, 900)?;
    let p_replace_pre = sess.screendump("m07_replace_pre")?;
    for cmd in ["sys.status\n", "mem.monitor\n", "diag.log --source trace\n"] {
        sess.send_ser(cmd, 480)?;
    }
    let p_replace_post = sess.screendump("m07_replace_post")?;
    sess.send_ser("exit\n", 900)?;

    let (bundle, dir) = sess.t2_halt_and_audit("meta_l-x", 12)?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 7", &dir)?;

    if p_desk.width != 1920 || p_desk.height != 1080 || p_desk == p_win {
        return Err(
            ModeError::msg("Mode 7 windowed console did not mutate 1080p GOP").with_bundle(dir),
        );
    }
    if p_pre_t2 == p_win
        || p_t2_open == p_pre_t2
        || p_t2_still != p_t2_open
        || p_post_deny == p_t2_open
    {
        return Err(
            ModeError::msg("Mode 7 T2 modal lifecycle/ttl=0/deny assertion failed")
                .with_bundle(dir),
        );
    }
    let open_corner = pixel_rgb(&p_t2_open, 12, 12);
    let post_corner = pixel_rgb(&p_post_deny, 12, 12);
    if open_corner == pre_corner || post_corner != pre_corner {
        return Err(ModeError::msg(format!(
            "Mode 7 T2 dim veil mismatch: pre={pre_corner:?} open={open_corner:?} post={post_corner:?}"
        ))
        .with_bundle(dir));
    }
    if pixel_rgb(&p_after_exit, 10, 8) != pixel_rgb(&p_desk, 10, 8)
        || pixel_rgb(&p_after_exit, 10, 248) != pixel_rgb(&p_desk, 10, 248)
        || pixel_rgb(&p_after_exit, 1010, 1058) != pixel_rgb(&p_desk, 1010, 1058)
    {
        return Err(
            ModeError::msg("Mode 7 stray banner/pill ghost after console exit").with_bundle(dir),
        );
    }
    if p_syscon_t2 == p_syscon || p_syscon_post == p_syscon_t2 {
        return Err(
            ModeError::msg("Mode 7 fullscreen SysCon T2 modal check failed").with_bundle(dir),
        );
    }
    if p_reopen_pre == p_desk
        || p_reopen_post == p_reopen_pre
        || p_replace_pre == p_desk
        || p_replace_post == p_replace_pre
    {
        return Err(
            ModeError::msg("Mode 7 roundtrip reopen or atomic replace froze").with_bundle(dir),
        );
    }
    let top_sc = pixel_rgb(&p_syscon, 10, 8);
    if top_sc[0] > 60 || top_sc[1] > 60 || top_sc[2] > 80 {
        return Err(ModeError::msg(format!(
            "Mode 7 standalone SysCon top-row banner RGB={top_sc:?}"
        ))
        .with_bundle(dir));
    }

    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: "1080p Desktop lifecycle + T2 ttl=0 + zero-ghost + roundtrip + atomic replace"
            .to_owned(),
        cleanup_dirs: vec![dir],
    })
}

/// Mode 10: Full-Stack 5-Daemon Cutover + BLKDRV + Desktop 1280x720 + Layer 2 T2 Halt.
pub fn run_mode_10(cfg: &ModeRunConfig) -> ModeResult {
    let mut spec = QemuLaunchSpec::default_for(cfg.os_root.clone(), "mode10", false);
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
    spec.force_tcg = cfg.force_tcg;

    let mut sess = InteractiveSession::launch(&spec, 1280, 720)?;
    sess.wait_ready(20)?;
    sess.com1.drain(Duration::from_millis(800));
    let p_desk = sess.screendump("m10_desk")?;
    sess.send_keys("meta_l-x", 70, 400)?;
    sess.send_keys("u", 70, 600)?;
    let p_t2 = sess.screendump("m10_t2")?;
    sess.send_halt_confirm_key("a", 70, 600)?;
    let (bundle, dir) = sess.wait_exit_and_audit(33, 12)?;

    assert_com1_markers(
        &bundle,
        &[
            "OS_BOOT_UEFI_H0_OK",
            "OS_BOOT_UEFI_BLKDRV_LOADED",
            "OS_KERNEL_GEX2_N=09",
            "OS_KERNEL_VTD_DMA_ENFORCED_OK",
            "OS_KERNEL_BLKDRV_BOUND_OK",
            "OS_KERNEL_INTERACTIVE_READY",
            "OS_SYSD_HALT_AUTHORIZED",
            "OS_USER_CONSOLE_HALT_REQ",
        ],
        &dir,
    )?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 10", &dir)?;
    if p_desk == p_t2 {
        return Err(ModeError::msg("Mode 10 Layer 2 T2 modal did not render").with_bundle(dir));
    }
    for (code, name) in [
        (0xD006, "LOGD"),
        (0xD007, "STORAGED"),
        (0xD00A, "COMPD"),
        (0xD00B, "COMPD_OVERLAY_DENIED"),
        (0xD00D, "DEVMGRD"),
        (0xD00E, "FONTD"),
    ] {
        if find_r1_spawn_code(&bundle, code).is_none() {
            return Err(
                ModeError::msg(format!("Mode 10 missing GOS1 0x{code:04X} ({name})"))
                    .with_bundle(dir),
            );
        }
    }
    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: "5-daemon cutover + BLKDRV + 720p Desktop + Layer 2 T2 Halt".to_owned(),
        cleanup_dirs: vec![dir],
    })
}

/// Mode 11: Live 200Hz PS/2 AA Shadowed Cursor Motion + Zero-Ghosting Proof + 5-Daemon Runtime.
pub fn run_mode_11(cfg: &ModeRunConfig) -> ModeResult {
    run_rel_cursor_mode(cfg, "mode11", false)
}

/// Mode 13: VirtIO-GPU 2D + VirtIO-Input (Keyboard/Mouse) + 5-Daemon Runtime + AA Cursor Zero-Ghosting.
pub fn run_mode_13(cfg: &ModeRunConfig) -> ModeResult {
    run_rel_cursor_mode(cfg, "mode13", true)
}

fn run_rel_cursor_mode(cfg: &ModeRunConfig, label: &str, virtio_gpu: bool) -> ModeResult {
    let mut spec = QemuLaunchSpec::default_for(cfg.os_root.clone(), label, false);
    spec.bootmode_cfg = Some("DESKTOP 1280x720 DEV\n".to_owned());
    spec.include_blkdrv = true;
    spec.include_daemons = true;
    spec.enable_iommu = true;
    spec.com1_interactive = true;
    spec.display = if virtio_gpu {
        DisplayBackend::BochsPlusVirtioGpu {
            width: 1280,
            height: 720,
        }
    } else {
        DisplayBackend::Bochs {
            width: 1280,
            height: 720,
            vgamem_mb: Some(32),
        }
    };
    spec.input = if virtio_gpu {
        InputBackend::VirtioKbdMouse
    } else {
        InputBackend::None
    };
    spec.disk = DiskBackend::VirtioBlk {
        path: None,
        iommu: true,
    };
    spec.force_tcg = cfg.force_tcg;

    let mut sess = InteractiveSession::launch(&spec, 1280, 720)?;
    sess.wait_ready(20)?;
    sess.com1.drain(Duration::from_millis(700));
    let p0 = sess.screendump(&format!("{label}_idle"))?;
    let (dx1, dy1, dx2, dy2) = if virtio_gpu {
        (36, 22, 130, 85)
    } else {
        (24, 16, 110, 70)
    };
    sess.send_rel(dx1, dy1, 500)?;
    let p1 = sess.screendump(&format!("{label}_m1"))?;
    sess.send_rel(dx2, dy2, 500)?;
    let p2 = sess.screendump(&format!("{label}_m2"))?;

    let (bundle, dir) = sess.t2_halt_and_audit("meta_l-x", 12)?;
    assert_no_trap_and_gos1_clean(&bundle, label, &dir)?;

    let mut diff1_idx = Vec::new();
    let mut diff2_cnt = 0usize;
    for i in (0..p0.rgb.len()).step_by(3) {
        if p0.rgb[i..i + 3] != p1.rgb[i..i + 3] {
            diff1_idx.push(i);
        }
        if p0.rgb[i..i + 3] != p2.rgb[i..i + 3] {
            diff2_cnt += 1;
        }
    }
    if diff1_idx.len() < 60 || diff2_cnt < 60 {
        return Err(ModeError::msg(format!(
            "{label}: AA cursor did not render visibly (px1={}, px2={diff2_cnt})",
            diff1_idx.len()
        ))
        .with_bundle(dir));
    }
    let ghosts = diff1_idx
        .iter()
        .filter(|&&i| p2.rgb[i..i + 3] != p0.rgb[i..i + 3])
        .count();
    if ghosts != 0 {
        return Err(ModeError::msg(format!(
            "{label}: left {ghosts} cursor ghost pixels after move"
        ))
        .with_bundle(dir));
    }
    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!("AA cursor px1={} px2={diff2_cnt} ghosts=0", diff1_idx.len()),
        cleanup_dirs: vec![dir],
    })
}

/// Mode 14: M5 Pixel-Accurate Z-Order Proof (Tier 5 > Tier 1 zero bleed-through + COM2 `GOS1`).
pub fn run_mode_14(cfg: &ModeRunConfig) -> ModeResult {
    let mut spec = QemuLaunchSpec::default_for(cfg.os_root.clone(), "mode14", false);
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
    spec.force_tcg = cfg.force_tcg;

    let mut sess = InteractiveSession::launch(&spec, 1280, 720)?;
    sess.wait_ready(20)?;
    sess.com1.drain(Duration::from_millis(800));

    // 1. Launch windowed Terminal (Tier 1)
    sess.send_keys("meta_l-x", 70, 400)?;
    sess.send_keys("i", 70, 900)?;
    let p_term = sess.screendump("m14_term")?;

    // 2. Open Tier 5 SystemPopup overlapping Terminal corner (128..250, 546..608)
    sess.send_keys("meta_l-x", 70, 500)?;
    let p_pop = sess.screendump("m14_pop")?;

    // 3. Focus Terminal via Alt+Tab while SystemPopup stays open, run `help`
    sess.send_keys("alt-tab", 70, 400)?;
    for k in ["h", "e", "l", "p", "ret"] {
        sess.send_keys(k, 50, 140)?;
    }
    sess.com1.drain(Duration::from_millis(700));
    let p_type = sess.screendump("m14_type")?;

    // 4. Close Tier 5 SystemPopup -> EXPOSE_DAMAGE restores cleanly
    sess.send_keys("meta_l-x", 70, 700)?;
    let p_close = sess.screendump("m14_close")?;

    // 5. Tier 7 T2 modal preempts everything -> approve halt
    sess.send_keys("meta_l-x", 70, 400)?;
    sess.send_keys("u", 70, 600)?;
    let p_t2 = sess.screendump("m14_t2")?;
    sess.send_halt_confirm_key("a", 70, 600)?;
    let (bundle, dir) = sess.wait_exit_and_audit(33, 12)?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 14", &dir)?;

    let popup_over_term = rect_diff_px(&p_term, &p_pop, 128, 546, 250, 608);
    let term_painted = rect_diff_px(&p_pop, &p_type, 260, 100, 900, 500);
    let app_bleed_px = rect_diff_px(&p_pop, &p_type, 128, 546, 250, 608);
    let backdrop_ghosts = rect_diff_px(&p_term, &p_close, 10, 546, 126, 672);
    let term_restored = rect_diff_px(&p_pop, &p_close, 128, 546, 250, 608);

    if popup_over_term < 500
        || term_painted < 200
        || app_bleed_px != 0
        || backdrop_ghosts != 0
        || term_restored < 500
        || p_close == p_t2
    {
        return Err(ModeError::msg(format!(
            "Mode 14 Z-order failed: popup={popup_over_term} term={term_painted} bleed={app_bleed_px} ghosts={backdrop_ghosts} restored={term_restored}"
        ))
        .with_bundle(dir));
    }

    let mem_ledger = bundle.audit.counts_by_kind[Gos1Kind::MemLedger as usize];
    let exec_cnt = bundle.audit.counts_by_kind[Gos1Kind::ExecEvent as usize];
    if mem_ledger < 3 || exec_cnt < 4 {
        return Err(ModeError::msg(format!(
            "Mode 14 COM2 GOS1 too sparse: mem_ledger={mem_ledger} exec={exec_cnt}"
        ))
        .with_bundle(dir));
    }
    for (code, name) in [
        (0xD006, "LOGD"),
        (0xD007, "STORAGED"),
        (0xD00A, "COMPD"),
        (0xD00B, "COMPD_OVERLAY_DENIED"),
    ] {
        if find_r1_spawn_code(&bundle, code).is_none() {
            return Err(
                ModeError::msg(format!("Mode 14 missing GOS1 0x{code:04X} ({name})"))
                    .with_bundle(dir),
            );
        }
    }
    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!(
            "Z-order popup={popup_over_term}px bleed=0 ghosts=0 mem_ledger={mem_ledger} exec={exec_cnt}"
        ),
        cleanup_dirs: vec![dir],
    })
}
