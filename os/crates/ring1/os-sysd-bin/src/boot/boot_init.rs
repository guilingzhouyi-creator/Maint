//! Ring 1 `SYSD.ELF` cold boot initialization sequence (compositor seed, fractal process root,
//! watchdog calibration, and optional block-backed settings/vault hydration).

use crate::{RING2_CONSOLE_CLIENT_PID, SysdRuntimeState, storage};
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_DESKTOP_SHELL, CONSOLE_PORTAL_FLAG_DEV_MODE, CONSOLE_PORTAL_FLAG_SELFCHECK,
    ConsoleShmPortalHeader,
};
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::{UI_FB_MIN_HEIGHT_PX, UI_FB_MIN_WIDTH_PX};
use os_abi::display_abi::DirtyRect;
use os_user_rt::{Ring1PortalView, sys_exit_console, sys_service_bind_channel};

#[cold]
#[inline(never)]
pub(crate) fn init_sysd_boot(
    portal: &mut Ring1PortalView,
    state: &mut SysdRuntimeState,
    hdr: ConsoleShmPortalHeader,
) -> (bool, bool) {
    if state.init_default().is_err() {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    }
    let preset =
        ConsoleThemePreset::from_u16(hdr.theme_preset_id).unwrap_or(ConsoleThemePreset::SlateDark);
    state.color_pipeline.set_preset(preset);
    state.active_theme_id = preset as u16;
    let l0_rect = DirtyRect {
        x: 0,
        y: 0,
        width: hdr.fb_width.max(UI_FB_MIN_WIDTH_PX) as u16,
        height: hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX) as u16,
    };
    let selfcheck_mode = (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0;
    let desktop_boot = (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_DESKTOP_SHELL) != 0;
    state.boot_dev_mode = (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_DEV_MODE) != 0;
    state
        .session
        .init_boot(desktop_boot, selfcheck_mode, 1, RING2_CONSOLE_CLIENT_PID);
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
    if selfcheck_mode {
        #[cfg(feature = "dev-mode")]
        storage::blk_transport::run_boot_block_persistence_probe(portal);
    } else if let Some(rep) = storage::blk_transport::probe_and_seed_online_volumes(
        portal,
        &mut state.volumes,
        &mut state.storage,
    ) {
        let cap = state.storage.blk_handle.total_4k_blocks();
        state
            .storage
            .sync_online_blk0(cap, rep.live_physical_bytes, rep.gen_epoch);
        if let Some(loaded) =
            storage::blk_transport::load_system_settings(portal, &mut state.storage)
        {
            state.apply_settings_blob(loaded);
            state.sync_desktop_and_mirror(
                portal,
                hdr,
                os_abi::client_mailbox::MAILBOX_EVENT_CONFIG_SYNC,
                None,
            );
        }
        let (dc, gc) = storage::diag_persist::load_persisted_vaults(
            portal,
            &mut state.storage,
            &mut state.persisted_diags,
            &mut state.persisted_dag,
        );
        state.persisted_diag_count = dc;
        state.persisted_dag_count = gc;
    }
    (selfcheck_mode, desktop_boot)
}
