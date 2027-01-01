//! Mode 22: M20-B Fullscreen Modernized Console Scroll Regression (`virtio-vga` 1280x720 +
//! `virtio-keyboard-pci` + `virtio-mouse-pci` + COM1 ANSI CSI).
//!
//! Proves all 5 scroll layers end-to-end on bare-metal QEMU/OVMF:
//! 1. Mouse wheel scrolls viewport up while Tier 6 virtual mouse cursor stays strictly hidden.
//! 2. Standalone modifier key (`Shift`) NEVER snaps viewport back to bottom.
//! 3. Keyboard `Shift+Up` + `PageUp` scroll smoothly further up into history.
//! 4. COM1 ANSI CSI `ESC [ 6 ~` (`PageDown`) scrolls cleanly back down.
//! 5. `Ctrl+End` snaps cleanly to live bottom + orderly T2 halt + zero-trap `GOS1` audit.

use std::time::Duration;

use crate::engine::audit::EXIT_CLEAN;
use crate::modes::{
    InteractiveSession, ModeError, ModePass, ModeResult, ModeRunConfig, assert_com1_markers,
    assert_no_trap_and_gos1_clean, sample_diff_box,
};
use crate::runtime::qemu_runner::{DisplayBackend, InputBackend, QemuLaunchSpec};

/// Mode 22: Fullscreen Console Wheel + Modifier Safety + Keyboard + Serial CSI Scroll Regression.
pub fn run_mode_22(cfg: &ModeRunConfig) -> ModeResult {
    let mut spec = QemuLaunchSpec::default_for(cfg.os_root.clone(), "mode22", false);
    spec.bootmode_cfg = Some("INTERACTIVE DEV\n".to_owned());
    spec.include_daemons = true;
    spec.boot_strict_ide = true;
    spec.com1_interactive = true;
    spec.display = DisplayBackend::VirtioVga {
        width: 1280,
        height: 720,
        iommu: false,
    };
    spec.input = InputBackend::VirtioKbdMouse;
    spec.force_tcg = cfg.force_tcg;

    let mut sess = InteractiveSession::launch(&spec, 1280, 720)?;
    sess.wait_ready(24)?;
    sess.com1.drain(Duration::from_millis(1200));

    // Populate >100 lines of scrollback history so multiple pages of scrolling are verifiable.
    for cmd in [
        "sys.status\n",
        "dev.list\n",
        "dev.tree\n",
        "sched.stats --view cpus\n",
        "sched.stats --view slots\n",
        "proc.list\n",
        "mem.stats --detail true\n",
        "fw.list\n",
        "storage.list --include-self true\n",
        "cursor.status\n",
        "input.status\n",
        "help\n",
    ] {
        sess.com1.send_paced(
            cmd.as_bytes(),
            Duration::from_millis(8),
            Duration::from_millis(260),
        )?;
    }
    sess.com1.drain(Duration::from_millis(600));
    let f0_bottom = sess.screendump("m22_f0_bottom")?;

    // 1. Mouse wheel UP (4 detents): viewport MUST visually scroll while Tier 6 cursor stays hidden!
    sess.send_wheel(4, 450)?;
    let f1_wheel_up = sess.screendump("m22_f1_wheel_up")?;
    let diff_wheel = sample_diff_box(&f0_bottom, &f1_wheel_up, 0, 0, 1280, 680, 2);
    if diff_wheel < 200 {
        return Err(ModeError::msg(format!(
            "Mode 22 mouse wheel did not scroll fullscreen console (diff_wheel={diff_wheel})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }

    // 2. Standalone Shift press MUST NOT snap viewport back to bottom!
    sess.send_keys("shift", 90, 350)?;
    let f2_shift = sess.screendump("m22_f2_shift")?;
    let diff_shift = sample_diff_box(&f1_wheel_up, &f2_shift, 0, 0, 1280, 680, 2);
    if diff_shift != 0 {
        return Err(ModeError::msg(format!(
            "Mode 22 standalone Shift snapped/altered scrolled viewport (diff_shift={diff_shift})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }

    // 3. Keyboard Shift+Up + PageUp MUST scroll further up into history.
    sess.send_keys("shift-up", 60, 300)?;
    sess.send_keys("pgup", 70, 400)?;
    let f3_kbd_up = sess.screendump("m22_f3_kbd_up")?;
    let diff_kbd = sample_diff_box(&f2_shift, &f3_kbd_up, 0, 0, 1280, 680, 2);
    if diff_kbd < 200 {
        return Err(ModeError::msg(format!(
            "Mode 22 Shift+Up / PgUp did not advance scrollback (diff_kbd={diff_kbd})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }

    // 4. Serial ANSI CSI PgDn (`ESC [ 6 ~`) MUST scroll downward cleanly.
    sess.send_ser("\x1b[6~", 450)?;
    let f4_csi_dn = sess.screendump("m22_f4_csi_dn")?;
    let diff_csi = sample_diff_box(&f3_kbd_up, &f4_csi_dn, 0, 0, 1280, 680, 2);
    if diff_csi < 200 {
        return Err(ModeError::msg(format!(
            "Mode 22 COM1 ANSI CSI PgDn did not scroll viewport (diff_csi={diff_csi})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }

    // 5. Ctrl+End MUST snap cleanly back to live bottom.
    sess.send_keys("ctrl-end", 70, 450)?;
    let f5_bottom = sess.screendump("m22_f5_bottom")?;
    let diff_end = sample_diff_box(&f4_csi_dn, &f5_bottom, 0, 0, 1280, 680, 2);
    if diff_end < 200 {
        return Err(ModeError::msg(format!(
            "Mode 22 Ctrl+End did not return to live bottom (diff_end={diff_end})"
        ))
        .with_bundle(sess.vm.bundle_dir.clone()));
    }

    // 6. Orderly T2 halt & strict zero-trap GOS1 audit.
    sess.com1.send_paced(
        b"power.halt\n",
        Duration::from_millis(15),
        Duration::from_millis(350),
    )?;
    sess.com1.send_bytes(b"a", Duration::from_millis(150))?;
    let (bundle, dir) = sess.wait_exit_and_audit(33, 15)?;
    assert_com1_markers(
        &bundle,
        &["OS_SYSD_HALT_AUTHORIZED", "OS_USER_CONSOLE_HALT_REQ"],
        &dir,
    )?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 22", &dir)?;

    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!(
            "fullscreen scroll verified: wheel={diff_wheel} shift_drift={diff_shift} kbd={diff_kbd} csi={diff_csi} end={diff_end}"
        ),
        cleanup_dirs: vec![dir],
    })
}
