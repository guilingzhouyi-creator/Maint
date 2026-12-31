//! Ring 1 `SYSD.ELF` cold boot initialization sequence (compositor seed, fractal process root,
//! watchdog calibration, and optional block-backed settings/vault hydration).

#[cfg(feature = "dev-mode")]
use crate::storage;
use crate::{RING2_CONSOLE_CLIENT_PID, SysdRuntimeState};
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_DESKTOP_SHELL, CONSOLE_PORTAL_FLAG_DEV_MODE, CONSOLE_PORTAL_FLAG_SELFCHECK,
    ConsoleShmPortalHeader,
};
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_user_rt::{Ring1PortalView, sys_exit_console, sys_service_bind_channel};

#[cold]
#[inline(never)]
pub(crate) fn init_sysd_boot(
    portal: &mut Ring1PortalView,
    state: &mut SysdRuntimeState,
    hdr: &ConsoleShmPortalHeader,
) -> (bool, bool) {
    if state.init_default().is_err() {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }
    state.seed_boot_theme_id(hdr.theme_preset_id);
    let l0_rect = state.current_layout(hdr).canvas_rect;
    let selfcheck_mode =
        cfg!(feature = "dev-mode") && (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0;
    let desktop_boot = (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_DESKTOP_SHELL) != 0;
    state.boot_dev_mode = (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_DEV_MODE) != 0;
    state
        .session
        .init_boot(desktop_boot, selfcheck_mode, 1, RING2_CONSOLE_CLIENT_PID);
    let boot_ev = if selfcheck_mode {
        os_svc_procmgr::SESS_EV_BOOT_SELFCHECK
    } else if desktop_boot {
        os_svc_procmgr::SESS_EV_BOOT_DESKTOP
    } else {
        os_svc_procmgr::SESS_EV_BOOT_CONSOLE
    };
    state.dispatch_session_hsm(portal, hdr, boot_ev, 0);
    state.register_client_surface(
        portal,
        hdr,
        1,
        1,
        RING2_CONSOLE_CLIENT_PID,
        1,
        l0_rect,
        false,
        true,
        0,
    );
    let boot_domains_mask = portal
        .read_fast_status()
        .map_or(0, |status| status.attached_domains_mask);
    state.project_catalog_to_portal(portal, hdr, boot_domains_mask);
    let _ = sys_service_bind_channel(
        2,
        hdr.session_id.max(1),
        hdr.session_rights_mask,
        u16::from(hdr.session_max_tier),
    );
    let _ = state.try_cutover_logd_boot();
    if selfcheck_mode {
        #[cfg(feature = "dev-mode")]
        if !state.try_cutover_storaged_boot(true) {
            storage::blk_transport::run_boot_block_persistence_probe(
                portal,
                &mut state.storage.blk_store,
            );
        }
    } else if state.try_cutover_storaged_boot(false) {
        state.hydrate_runtime_from_storaged(portal, hdr);
    }
    let boot_clk = portal.read_clock_snapshot();
    state.clock_snapshot = boot_clk;
    state
        .watchdog
        .set_config(os_svc_governance::RenderWatchdogConfig::for_tsc_khz(
            u64::from(boot_clk.effective_tsc_khz()),
        ));
    let init_clock_commit = state
        .time_authority
        .init_from_boot(&boot_clk, state.config.settings.timezone_config());
    state.apply_clock_commit_to_ring0(portal, init_clock_commit);
    let _ = state.try_cutover_compd_boot(portal, hdr, selfcheck_mode);
    let _ = state.try_cutover_devmgrd_boot();
    let _ = state.try_cutover_fontd_boot();
    // Bring up isolated CPL3 `drv.input` (`INPUTDRV.ELF`, ASID=5) when VirtIO-Input hardware
    // is present on PCIe ECAM; silently stays on Ring 0 Tier-0 PS/2 when absent or selfcheck.
    if !selfcheck_mode {
        let spawned = os_user_rt::sys_proc_spawn_image(
            os_abi::boot_image_catalog::BOOT_IMAGE_ID_INPUTDRV,
            os_abi::operation_abi::ProcessRealm::DriverHost as u8,
            4,
            os_abi::display_abi::DirtyRect::ZERO,
        );
        if spawned != u64::MAX {
            state.hot.inputdrv_pid = (spawned & 0xFFFF) as u16;
            let slot = (spawned >> 16) & 0xFFFF;
            let _ = os_user_rt::sys_driver_grant_bind(
                slot,
                os_abi::blkdrv_shm::DRV_GRANT_CMD_STEP,
                0,
                0,
            );
            state.notify_devmgrd_driver_health(slot as u16, state.hot.inputdrv_pid, 0x01, 0);
        }
        // Bring up isolated CPL3 `drv.gpu` (`GPUDRV.ELF`, ASID=9) when VirtIO-GPU hardware
        // (`virtio-vga` or `virtio-gpu-pci`) is present; seamlessly stays on GOP ShadowScanout if absent.
        let gpu_spawned = os_user_rt::sys_proc_spawn_image(
            os_abi::boot_image_catalog::BOOT_IMAGE_ID_GPUDRV,
            os_abi::operation_abi::ProcessRealm::DriverHost as u8,
            8,
            os_abi::display_abi::DirtyRect::ZERO,
        );
        if gpu_spawned != u64::MAX {
            state.hot.gpudrv_pid = (gpu_spawned & 0xFFFF) as u16;
            let slot = (gpu_spawned >> 16) & 0xFFFF;
            let _ = os_user_rt::sys_driver_grant_bind(
                slot,
                os_abi::blkdrv_shm::DRV_GRANT_CMD_STEP,
                0,
                0,
            );
            state.notify_devmgrd_driver_health(slot as u16, state.hot.gpudrv_pid, 0x01, 0);
        }
        state.poll_input_transport_telemetry(portal);
    }
    (selfcheck_mode, desktop_boot)
}
