//! Ring 1 bare-metal session catalog projection, surface registration, and viewport layout
//! (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`, split from `session_spawn` / `session_focus`).

use os_abi::compositor_abi::{CompositorZTier, ConsoleShmPortalHeader};
use os_abi::constants::*;
use os_abi::display_abi::DirtyRect;
use os_abi::operation_abi::ProcessRealm;
use os_abi::ports::SurfaceAppearancePort;
use os_svc_bus::project_registry_to_view_checked;
use os_user_rt::*;

use crate::SysdRuntimeState;

impl SysdRuntimeState {
    #[cold]
    #[inline(never)]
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
    #[cold]
    #[inline(never)]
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
        let (z, realm) = if is_windowed {
            (
                CompositorZTier::AppNormalWindow,
                ProcessRealm::UserApplication,
            )
        } else {
            (CompositorZTier::DesktopBackdrop, ProcessRealm::UserSession)
        };
        let surf_pg = (hdr.surface_bytes >> 12) as u16;
        let meta = u64::from(pid) | (u64::from(slot_idx) << 16) | (u64::from(gen_id) << 32);
        self.register_one_layer(hdr, sid, z, rect, meta, realm as u8, surf_pg);
        if is_backdrop && self.session.config.bottom_bar_visible {
            let bar_rect = self.current_layout(hdr).bottom_bar_rect;
            if !bar_rect.is_empty() {
                self.register_one_layer(
                    hdr,
                    sid.wrapping_add(100),
                    CompositorZTier::SystemBarDock,
                    bar_rect,
                    meta,
                    realm as u8,
                    0,
                );
            }
        }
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

    // ALLOW_REASON: internal bare-metal layer registration helper packs scalar IDs in `meta`.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn register_one_layer(
        &mut self,
        hdr: &ConsoleShmPortalHeader,
        sid: u32,
        z: CompositorZTier,
        rect: DirtyRect,
        meta: u64,
        owner_realm: u8,
        surf_pg: u16,
    ) {
        let pid = meta as u16;
        let slot_idx = (meta >> 16) as u16;
        let gen_id = (meta >> 32) as u32;
        let pkind = os_svc_compositor::PartitionKind::from_z_tier(z);
        if self.compd_cutover.is_active_new_writer() {
            let pr = os_abi::syscall_abi::pack_dirty_rect_u64(rect);
            let is_shell = z.is_system_shell_tier();
            let op = if is_shell {
                os_abi::daemon_portal::COMPD_OP_SET_SHELL_LAYER
            } else {
                os_abi::daemon_portal::COMPD_OP_UPSERT_LAYER
            };
            let is_win = z == CompositorZTier::AppNormalWindow;
            let a0 = u64::from(sid)
                | (u64::from(z as u8) << 32)
                | (u64::from(is_shell) << 40)
                | (u64::from(owner_realm) << 48);
            let a1 = if is_shell {
                meta
            } else {
                u64::from(pid)
                    | (u64::from(slot_idx) << 16)
                    | (u64::from(is_win) << 32)
                    | (u64::from(surf_pg) << 48)
            };
            let _ = self.compd_active(op, &[a0, a1, pr, hdr.portal_user_va, u64::from(gen_id)]);
        }
        let _ = self
            .partitions
            .upsert_partition(pkind, pid, slot_idx, rect, surf_pg);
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

    #[cold]
    #[inline(never)]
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
