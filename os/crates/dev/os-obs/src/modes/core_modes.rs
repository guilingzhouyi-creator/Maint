//! Core headless & storage/SMP QEMU CI Modes:
//! - Mode 1: Dual-CPL3 Selfcheck (`SYSD.ELF` + `CONSOLE.ELF`)
//! - Mode 2: Interactive Dual-CPL3 Console + Typed Pipelines + T2 Modal + SlateDark GOP
//! - Mode 4+5: Intel VT-d + Isolated CPL3 `BLKDRV.ELF` VirtIO-Blk 3-Boot Persistence + #PF Recovery
//! - Mode 6: Real SMP (`-smp 2`) AP Bring-Up + Vector `0xFE` TLB Shootdown + Work-Stealing
//! - Mode 8: `GEX2` Catalog + Isolated `LOGD.ELF` & `COMPD.ELF` 5-Step Single-Writer Cutover
//! - Mode 9: Physical `BLKDRV` Transfer + Isolated `STORAGED.ELF` 2-Boot Cutover & Cold Persistence
//! - Mode 12: Intel VT-d + Isolated CPL3 `BLKDRV.ELF` PCIe NVMe 3-Boot Persistence + #PF Recovery

use std::fs::File;
use std::time::Duration;

use crate::engine::audit::EXIT_CLEAN;
use crate::modes::{
    InteractiveSession, ModeError, ModePass, ModeResult, ModeRunConfig, assert_com1_markers,
    assert_fault_injection_boot_clean, assert_no_trap_and_gos1_clean, find_r1_spawn_code,
    run_batch_boot,
};
use crate::runtime::qemu_runner::{DiskBackend, DisplayBackend, InputBackend, QemuLaunchSpec};

/// Mode 1: Headless Dual-CPL3 Selfcheck (`SYSD.ELF` + `CONSOLE.ELF` -> exit 33).
pub fn run_mode_1(cfg: &ModeRunConfig) -> ModeResult {
    let mut spec = QemuLaunchSpec::default_for(cfg.os_root.clone(), "mode01", false);
    spec.force_tcg = cfg.force_tcg;
    let (bundle, dir) = run_batch_boot(&spec, 25, 33)?;
    assert_com1_markers(
        &bundle,
        &[
            "OS_BOOT_UEFI_H0_OK",
            "OS_BOOT_UEFI_ELF_LOADED",
            "OS_BOOT_UEFI_SYSD_LOADED",
            "OS_BOOT_UEFI_CONSOLE_LOADED",
            "OS_BOOT_UEFI_PT_AUDITED",
            "OS_KERNEL_CPL3_SYSCALL_OK",
            "OS_KERNEL_ACPI_PCIE_OK",
            "OS_KERNEL_DUAL_CPL3_LAUNCH",
            "OS_KERNEL_RING2_ESCALATION_BLOCKED",
            "OS_KERNEL_WATCHDOG_RERENDER_OK",
            "OS_KERNEL_TIMER_PREEMPT_OK",
            "OS_KERNEL_USER_CONSOLE_LAUNCH",
            "OS_USER_CONSOLE_SELFCHECK_OK",
            "OS_KERNEL_LOOP_OK",
        ],
        &dir,
    )?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 1", &dir)?;
    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: "14/14 selfcheck markers + GOS1 clean".to_owned(),
        cleanup_dirs: vec![dir],
    })
}

/// Mode 2: Interactive Dual-CPL3 Console + IDL Pipelines + Non-Halt T2 + Approved Halt + GOP Proof.
pub fn run_mode_2(cfg: &ModeRunConfig) -> ModeResult {
    let mut spec = QemuLaunchSpec::default_for(cfg.os_root.clone(), "mode02", false);
    spec.bootmode_cfg = Some("INTERACTIVE DEV\n".to_owned());
    spec.com1_interactive = true;
    spec.display = DisplayBackend::Std;
    spec.force_tcg = cfg.force_tcg;

    let mut sess = InteractiveSession::launch(&spec, 1280, 720)?;
    sess.wait_ready(18)?;
    sess.com1.drain(Duration::from_millis(800));

    let cmds = [
        "sys.status\n",
        "dev.list\n",
        "dev.list |> where bus == pcie\n",
        "dev.tree\n",
        "sched.stats --view cpus\n",
        "sched.stats --view slots\n",
        "proc.list\n",
        "mem.stats --detail true\n",
        "fw.list\n",
        "gov.policy.inspect --section isolation\n",
        "rescue.diag\n",
        "idl.inspect --name dev.list\n",
        "storage.list --include-self true\n",
        "storage.list --parent-id 2\n",
        "storage.mount --volume-id 10 --target /mnt/data --mode ro\n",
        "workspace.activate --name build-only\n",
        "jobs.list\n",
    ];
    for c in cmds {
        sess.com1.send_paced(
            c.as_bytes(),
            Duration::from_millis(10),
            Duration::from_millis(180),
        )?;
    }

    // Non-blocking T2 approval modal: deny first ('d'), then approve ('a'), OS stays alive!
    sess.com1.send_paced(
        b"storage.disk.format --device-id 1\n",
        Duration::from_millis(15),
        Duration::from_millis(250),
    )?;
    sess.com1.send_bytes(b"d", Duration::from_millis(250))?;
    if sess.vm.child.try_wait()?.is_some() {
        return Err(ModeError::msg("Denied T2 approval erroneously exited OS")
            .with_bundle(sess.vm.bundle_dir.clone()));
    }
    sess.com1.send_paced(
        b"storage.disk.format --device-id 1\n",
        Duration::from_millis(15),
        Duration::from_millis(250),
    )?;
    sess.com1.send_bytes(b"a", Duration::from_millis(350))?;
    if sess.vm.child.try_wait()?.is_some() {
        return Err(ModeError::msg("Non-halt T2 approval erroneously halted OS")
            .with_bundle(sess.vm.bundle_dir.clone()));
    }

    let img = sess.screendump("mode02_gop")?;
    sess.com1.send_paced(
        b"power.halt\n",
        Duration::from_millis(15),
        Duration::from_millis(250),
    )?;
    sess.com1.send_bytes(b"a", Duration::from_millis(100))?;

    let (bundle, dir) = sess.wait_exit_and_audit(33, 12)?;
    assert_com1_markers(
        &bundle,
        &[
            "OS_KERNEL_ACPI_PCIE_OK",
            "OS_KERNEL_DUAL_CPL3_LAUNCH",
            "OS_SYSD_HALT_AUTHORIZED",
            "OS_USER_CONSOLE_HALT_REQ",
        ],
        &dir,
    )?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 2", &dir)?;

    let total_px = u64::from(img.width) * u64::from(img.height);
    let (mut bg, mut fg, mut pink, mut blue, mut old_bar) = (0u64, 0u64, 0u64, 0u64, 0u64);
    for px in img.rgb.as_chunks::<3>().0 {
        match (px[0], px[1], px[2]) {
            (0x1E, 0x1E, 0x2E) => bg += 1,
            (0xCD, 0xD6, 0xF4) => fg += 1,
            (0xF5, 0xC2, 0xE7) => pink += 1,
            (0x89, 0xB4, 0xFA) => blue += 1,
            (0x16, 0x24, 0x36) => old_bar += 1,
            _ => {}
        }
    }
    if old_bar != 0 {
        return Err(ModeError::msg("Mode 2 detected legacy top bar pixels").with_bundle(dir));
    }
    if bg * 100 < total_px * 85 || fg <= 50 || pink <= 20 || blue <= 50 {
        return Err(ModeError::msg(format!(
            "Mode 2 SlateDark GOP pixel check failed: {}x{} bg={bg} fg={fg} pink={pink} blue={blue}",
            img.width, img.height
        ))
        .with_bundle(dir));
    }
    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!(
            "GOP {}x{} bg={bg} fg={fg} pink={pink} blue={blue}",
            img.width, img.height
        ),
        cleanup_dirs: vec![dir],
    })
}

/// Mode 4+5: Real Intel VT-d + Isolated CPL3 `BLKDRV.ELF` (VirtIO-Blk) 3-Boot Persistence + #PF Recovery.
pub fn run_mode_4_5(cfg: &ModeRunConfig) -> ModeResult {
    run_blkdrv_three_boot(cfg, "mode04", false)
}

/// Mode 12: Real Intel VT-d + Isolated CPL3 `BLKDRV.ELF` (PCIe NVMe) 3-Boot Persistence + #PF Recovery.
pub fn run_mode_12(cfg: &ModeRunConfig) -> ModeResult {
    run_blkdrv_three_boot(cfg, "mode12", true)
}

fn run_blkdrv_three_boot(cfg: &ModeRunConfig, label: &str, use_nvme: bool) -> ModeResult {
    let shared_dir =
        std::env::temp_dir().join(format!("gateos-obs-{label}-shared-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&shared_dir);
    let disk_path = shared_dir.join(if use_nvme { "nvme0.img" } else { "blk0.img" });
    let f = File::create(&disk_path)?;
    f.set_len(16 * 1024 * 1024)?;

    let boot_specs: &[(&str, &[&str])] = &[
        ("b1", &["OS_BLK_PERSIST_WRITE_OK"]),
        (
            "b2",
            &[
                "OS_BLK_PERSIST_RECOVER_OK",
                "OS_KERNEL_DRIVER_FAULT_CONTAINED",
                "OS_SYSD_DRIVER_RESTART_OK",
            ],
        ),
        (
            "b3",
            &["OS_BLK_PERSIST_RECOVER_OK", "OS_SYSD_DRIVER_RESTART_OK"],
        ),
    ];

    let mut total_frames = 0u64;
    let mut cleanup_dirs = vec![shared_dir];
    for &(tag, extra) in boot_specs {
        let mut spec =
            QemuLaunchSpec::default_for(cfg.os_root.clone(), &format!("{label}-{tag}"), false);
        spec.include_blkdrv = true;
        spec.enable_iommu = true;
        spec.display = DisplayBackend::Std;
        spec.input = InputBackend::None;
        spec.disk = if use_nvme {
            DiskBackend::Nvme {
                path: Some(disk_path.clone()),
                serial: "gateos0".to_owned(),
            }
        } else {
            DiskBackend::VirtioBlk {
                path: Some(disk_path.clone()),
                iommu: true,
            }
        };
        spec.force_tcg = cfg.force_tcg;

        let (bundle, dir) = run_batch_boot(&spec, 30, 33)?;
        assert_com1_markers(
            &bundle,
            &[
                "OS_BOOT_UEFI_BLKDRV_LOADED",
                "OS_KERNEL_ACPI_PCIE_OK",
                "OS_KERNEL_VTD_DENY_OK",
                "OS_KERNEL_VTD_DMA_ENFORCED_OK",
                "OS_KERNEL_BLKDRV_BOUND_OK",
                "OS_USER_CONSOLE_SELFCHECK_OK",
                "OS_KERNEL_LOOP_OK",
            ],
            &dir,
        )?;
        assert_com1_markers(&bundle, extra, &dir)?;
        if tag == "b1" {
            assert_no_trap_and_gos1_clean(&bundle, &format!("{label}/{tag}"), &dir)?;
        } else {
            // Boot #2/#3 intentionally inject a BLKDRV #PF fault (contained RESCUE_EVT expected).
            assert_fault_injection_boot_clean(&bundle, &format!("{label}/{tag}"), &dir)?;
        }
        total_frames += bundle.audit.total_frames;
        cleanup_dirs.push(dir);
    }

    Ok(ModePass {
        gos1_frames: total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!(
            "3-boot {} VT-d persistence + #PF containment & restart verified",
            if use_nvme { "NVMe" } else { "VirtIO-Blk" }
        ),
        cleanup_dirs,
    })
}

/// Mode 6: Real SMP Multi-Core (`-smp 2`, AP bring-up + Vector 0xFE TLB shootdown + work-stealing).
pub fn run_mode_6(cfg: &ModeRunConfig) -> ModeResult {
    let mut spec = QemuLaunchSpec::default_for(cfg.os_root.clone(), "mode06", false);
    spec.smp = 2;
    spec.force_tcg = cfg.force_tcg;
    let (bundle, dir) = run_batch_boot(&spec, 30, 33)?;
    assert_com1_markers(
        &bundle,
        &[
            "OS_KERNEL_ACPI_PCIE_OK",
            "OS_KERNEL_SMP_AP_ONLINE_OK",
            "OS_KERNEL_TLB_SHOOTDOWN_OK",
            "OS_KERNEL_SMP_STEAL_OK",
            "OS_USER_CONSOLE_SELFCHECK_OK",
            "OS_KERNEL_LOOP_OK",
        ],
        &dir,
    )?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 6", &dir)?;
    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: "SMP -smp 2 AP online + 0xFE TLB shootdown + work-stealing".to_owned(),
        cleanup_dirs: vec![dir],
    })
}

/// Mode 8: External RO Boot Image Catalog (`GEX2`) + Isolated `LOGD.ELF` & `COMPD.ELF` 5-Step Cutover.
pub fn run_mode_8(cfg: &ModeRunConfig) -> ModeResult {
    let mut spec = QemuLaunchSpec::default_for(cfg.os_root.clone(), "mode08", false);
    spec.include_daemons = true;
    spec.force_tcg = cfg.force_tcg;
    let (bundle, dir) = run_batch_boot(&spec, 30, 33)?;
    assert_com1_markers(
        &bundle,
        &[
            "OS_BOOT_UEFI_H0_OK",
            "OS_KERNEL_GEX2_N=09",
            "OS_KERNEL_DUAL_CPL3_LAUNCH",
            "OS_USER_CONSOLE_SELFCHECK_OK",
            "OS_KERNEL_LOOP_OK",
        ],
        &dir,
    )?;
    assert_no_trap_and_gos1_clean(&bundle, "Mode 8", &dir)?;

    let logd = find_r1_spawn_code(&bundle, 0xD006).ok_or_else(|| {
        ModeError::msg("Mode 8 missing GOS1 LOGD cutover 0xD006").with_bundle(dir.clone())
    })?;
    let new_gen = (logd.arg0 >> 16) & 0xFFFF;
    let r1 = logd.arg0 & 0xFFFF;
    let slot = (logd.arg1 >> 16) & 0xFFFF;
    let r3 = logd.arg1 & 0xFFFF;
    if new_gen != 2 || r1 < 1 || r3 < 1 || slot < 1 {
        return Err(ModeError::msg(format!(
            "Mode 8 invalid LOGD 0xD006 payload: gen={new_gen} r1={r1} slot={slot} r3={r3}"
        ))
        .with_bundle(dir));
    }

    let compd = find_r1_spawn_code(&bundle, 0xD00A).ok_or_else(|| {
        ModeError::msg("Mode 8 missing GOS1 COMPD cutover 0xD00A").with_bundle(dir.clone())
    })?;
    let c_gen = (compd.arg0 >> 16) & 0xFFFF;
    let c_ep = compd.arg0 & 0xFFFF;
    let c_slot = (compd.arg1 >> 16) & 0xFFFF;
    let c_stale = compd.arg1 & 0xFFFF;
    if c_gen != 2 || c_ep < 2 || c_slot < 1 || c_stale < 1 {
        return Err(ModeError::msg(format!(
            "Mode 8 invalid COMPD 0xD00A payload: gen={c_gen} ep={c_ep} slot={c_slot} stale={c_stale}"
        ))
        .with_bundle(dir));
    }
    if find_r1_spawn_code(&bundle, 0xD00B).is_none()
        || find_r1_spawn_code(&bundle, 0xD00C).is_none()
    {
        return Err(ModeError::msg("Mode 8 missing COMPD 0xD00B/0xD00C events").with_bundle(dir));
    }

    Ok(ModePass {
        gos1_frames: bundle.audit.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!("GEX2 + LOGD(slot={slot},gen=2) + COMPD(slot={c_slot},ep={c_ep}) verified"),
        cleanup_dirs: vec![dir],
    })
}

/// Mode 9: Physical `BLKDRV` Transfer + Isolated `STORAGED.ELF` 5-Step Cutover + 2-Boot Cold Persistence.
pub fn run_mode_9(cfg: &ModeRunConfig) -> ModeResult {
    let shared_dir =
        std::env::temp_dir().join(format!("gateos-obs-mode09-shared-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&shared_dir);
    let disk_path = shared_dir.join("blk0.img");
    let f = File::create(&disk_path)?;
    f.set_len(16 * 1024 * 1024)?;

    let mut total_frames = 0u64;
    let mut cleanup_dirs = vec![shared_dir];
    for (boot_idx, exp_media, exp_code) in [(1u8, 2u32, 0xD008u16), (2u8, 1u32, 0xD009u16)] {
        let mut spec =
            QemuLaunchSpec::default_for(cfg.os_root.clone(), &format!("mode09-b{boot_idx}"), false);
        spec.include_blkdrv = true;
        spec.include_daemons = true;
        spec.enable_iommu = true;
        spec.disk = DiskBackend::VirtioBlk {
            path: Some(disk_path.clone()),
            iommu: true,
        };
        spec.force_tcg = cfg.force_tcg;

        let (bundle, dir) = run_batch_boot(&spec, 35, 33)?;
        assert_com1_markers(
            &bundle,
            &[
                "OS_BOOT_UEFI_H0_OK",
                "OS_BOOT_UEFI_BLKDRV_LOADED",
                "OS_KERNEL_GEX2_N=09",
                "OS_KERNEL_VTD_DENY_OK",
                "OS_KERNEL_VTD_DMA_ENFORCED_OK",
                "OS_KERNEL_BLKDRV_BOUND_OK",
                "OS_USER_CONSOLE_SELFCHECK_OK",
                "OS_KERNEL_LOOP_OK",
            ],
            &dir,
        )?;
        assert_no_trap_and_gos1_clean(&bundle, &format!("Mode 9 Boot #{boot_idx}"), &dir)?;

        if find_r1_spawn_code(&bundle, 0xD006).is_none() {
            return Err(
                ModeError::msg(format!("Mode 9 Boot #{boot_idx} missing 0xD006")).with_bundle(dir),
            );
        }
        let sd = find_r1_spawn_code(&bundle, 0xD007).ok_or_else(|| {
            ModeError::msg(format!("Mode 9 Boot #{boot_idx} missing STORAGED 0xD007"))
                .with_bundle(dir.clone())
        })?;
        let new_gen = (sd.arg0 >> 16) & 0xFFFF;
        let media = sd.arg0 & 0xFFFF;
        let slot = (sd.arg1 >> 16) & 0xFFFF;
        let stale = sd.arg1 & 0xFFFF;
        if new_gen != 2 || media != exp_media || slot < 1 || stale < 1 {
            return Err(ModeError::msg(format!(
                "Mode 9 Boot #{boot_idx} invalid 0xD007: gen={new_gen} media={media} (exp {exp_media}) slot={slot} stale={stale}"
            ))
            .with_bundle(dir));
        }
        let chk = find_r1_spawn_code(&bundle, exp_code).ok_or_else(|| {
            ModeError::msg(format!("Mode 9 Boot #{boot_idx} missing 0x{exp_code:04X}"))
                .with_bundle(dir.clone())
        })?;
        if ((chk.arg0 >> 16) & 0xFFFF) != 2 || (chk.arg1 & 0xFFFF) != 0x7F {
            return Err(ModeError::msg(format!(
                "Mode 9 Boot #{boot_idx} invalid 0x{exp_code:04X} mask=0x{:02X} (exp 0x7F)",
                chk.arg1 & 0xFFFF
            ))
            .with_bundle(dir));
        }
        total_frames += bundle.audit.total_frames;
        cleanup_dirs.push(dir);
    }

    Ok(ModePass {
        gos1_frames: total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: "2-boot STORAGED cutover (0xD008 cold format -> 0xD009 reboot recover) mask=0x7F"
            .to_owned(),
        cleanup_dirs,
    })
}
