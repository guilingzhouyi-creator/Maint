//! Ring 1 bare-metal session catalog projection, surface registration, and viewport layout
//! (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`, split from `session_spawn` / `session_focus`).

use os_abi::compositor_abi::{
    CompositorLayerKind, ConsoleShmPortalHeader, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SurfaceLayerDesc,
};
use os_abi::constants::*;
use os_abi::display_abi::DirtyRect;
use os_abi::ports::SurfaceAppearancePort;
use os_svc_bus::project_registry_to_view_checked;
use os_user_rt::*;

use crate::SysdRuntimeState;

impl SysdRuntimeState {
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn reset_focused_watchdog_grace(&mut self) {
        if let Some((slot, pid, gen_id, _)) = self.focused_watchdog_client() {
            self.watchdog
                .reset_client_grace(slot, pid, gen_id, os_user_rt::user_monotonic_ticks());
        }
    }

    /// Mirror Ring 1 session state, hotkey mask, and viewport scaling into Domain B -> Domain A.
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn sync_session_mirror(&self, portal: &mut Ring1PortalView) {
        let (hk, lo, pids, sc_lo, sc_hi) = self.session.pack_domain_b_mirror();
        portal.with_regions(|r| {
            r.surface_leases
                .publish_session_mirror(hk, lo, pids, sc_lo, sc_hi);
        });
    }

    /// Project capability-scoped IDL catalog into `target_portal`.
    pub(crate) fn project_catalog_to_portal(
        &self,
        target_portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        domains_mask: u32,
    ) {
        target_portal.with_regions(|r| {
            let _ = project_registry_to_view_checked(
                &self.registry,
                hdr.session_max_tier,
                hdr.session_rights_mask,
                domains_mask,
                |dom, op| {
                    self.query_routes.resolve(dom, op).is_some()
                        || self.handler_routes.resolve(dom, op).is_some()
                        || self.t2_routes.has_route(dom, op)
                },
                r.catalog,
            );
        });
    }

    /// Shared compositor + partition + lease + watchdog registration for boot & spawned clients.
    // ALLOW_REASON: bare-metal surface registration passes flat scalar metadata without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub(crate) fn register_client_surface(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        sid: u32,
        slot_idx: u16,
        pid: u16,
        gen_id: u32,
        rect: DirtyRect,
        is_windowed: bool,
        is_backdrop: bool,
        sync_ev: u32,
    ) {
        let z = if is_windowed {
            CompositorLayerKind::Layer1FloatingPopover
        } else {
            CompositorLayerKind::Layer0ClientFullscreen
        };
        let layer = Self::make_layer_desc(
            hdr,
            sid,
            u32::from(DOMAIN_CONSOLE),
            z,
            rect,
            (u32::from(rect.width), u32::from(rect.height)),
            u16::from(!is_windowed) * SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
            1,
        );
        let _ = self
            .compositor
            .scene_mut()
            .upsert_layer_for_pid(layer, pid, is_windowed);
        let pkind = if is_backdrop {
            os_svc_compositor::PartitionKind::DesktopBackdrop
        } else {
            os_svc_compositor::PartitionKind::ClientWindow
        };
        let surf_pg = (hdr.surface_bytes >> 12) as u16;
        let _ = self
            .partitions
            .upsert_partition(pkind, pid, slot_idx, rect, surf_pg);
        if !is_backdrop {
            os_abi::ports::RenderBufferGcPort::record_surface_alloc(
                &mut self.partitions,
                slot_idx,
                surf_pg,
            );
        }
        self.publish_compositor_leases(portal, self.pending_modal.active);
        self.watchdog
            .reset_client_grace(slot_idx, pid, gen_id, os_user_rt::user_monotonic_ticks());
        self.sync_desktop_and_mirror(portal, hdr, sync_ev, None);
    }

    // ALLOW_REASON: bare-metal layer descriptor constructor packs scalar geometry without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn make_layer_desc(
        hdr: &ConsoleShmPortalHeader,
        surface_id: u32,
        owner_domain_id: u32,
        z: CompositorLayerKind,
        clip_rect: DirtyRect,
        dims: (u32, u32),
        flags: u16,
        generation: u64,
    ) -> SurfaceLayerDesc {
        SurfaceLayerDesc {
            magic: 0,
            abi_version: 0,
            z_layer: z as u8,
            visible: 1,
            surface_id,
            owner_domain_id,
            clip_rect,
            shm_va_or_phys: hdr.portal_user_va,
            width: dims.0,
            height: dims.1,
            stride_pixels: hdr.fb_stride_pixels.max(dims.0),
            pixel_format: hdr.pixel_format,
            flags,
            generation,
            reserved0: 0,
            crc32c: 0,
        }
        .seal()
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn compute_display_layout(
        m: os_abi::display_scale::DisplayScaleMetrics,
        bottom_bar_visible: bool,
    ) -> os_abi::display_scale::DesktopViewportLayout {
        m.compute_layout(bottom_bar_visible)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn current_layout(
        &self,
        hdr: &ConsoleShmPortalHeader,
    ) -> os_abi::display_scale::DesktopViewportLayout {
        let fb_w = hdr.fb_width.max(UI_FB_MIN_WIDTH_PX) as u16;
        let fb_h = hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX) as u16;
        Self::compute_display_layout(
            self.session.config.scale_metrics(fb_w, fb_h),
            self.session.config.bottom_bar_visible,
        )
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn publish_appearance_to_mailbox(
        &self,
        mb: &os_abi::client_mailbox::ClientControlMailbox,
    ) {
        self.config.publish_to_mailbox(
            mb,
            self.partitions.compositor_capabilities(),
            self.partitions.is_trusted_modal_exclusive(),
        );
    }
}
