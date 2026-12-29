//! Authoritative Z-order hit-testing, `SystemPopup` (`Tier 5`) lifecycle, and pointer click
//! arbitration for Ring 1 `SYSD.ELF` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::client_mailbox::{
    MAILBOX_EVENT_CONFIG_SYNC, MAILBOX_EVENT_EXPOSE_DAMAGE, MAILBOX_EVENT_FOCUS_CHANGED,
};
use os_abi::compositor_abi::{CompositorZTier, ConsoleShmPortalHeader};
use os_abi::daemon_portal::{COMPD_OP_HIT_TEST, COMPD_OP_SET_SHELL_LAYER};
use os_abi::display_abi::DirtyRect;
use os_abi::syscall_abi::pack_dirty_rect_u64;
use os_svc_compositor::LayerHitResult;
use os_user_rt::Ring1PortalView;

use crate::SysdRuntimeState;

impl SysdRuntimeState {
    /// Authoritative Z-order topmost spatial hit-test (`T7/T8` modal -> `COMPD` -> local fallback).
    #[cold]
    #[inline(never)]
    pub fn hit_test_pointer_topmost(&mut self, px: u16, py: u16) -> Option<LayerHitResult> {
        if self.pending_modal.active {
            return Some(LayerHitResult {
                surface_id: 2,
                owner_pid: 0,
                owner_gen: 0,
                z_tier: CompositorZTier::TrustedApprovalModal,
                sub_order: 0,
                local_x: px,
                local_y: py,
            });
        }
        if self.compd_cutover.is_active_new_writer() {
            let g = self.compd_cutover.new_write_gen;
            let r = self
                .compd_simple(
                    COMPD_OP_HIT_TEST,
                    g,
                    &[u64::from(px) | (u64::from(py) << 16)],
                )
                .ok()?;
            if r[0] == 0 {
                return None;
            }
            return Some(LayerHitResult {
                surface_id: r[0] as u32,
                owner_pid: r[1] as u16,
                owner_gen: (r[1] >> 32) as u32,
                z_tier: CompositorZTier::from_u8(r[2] as u8)?,
                sub_order: (r[2] >> 8) as u8,
                local_x: r[3] as u16,
                local_y: (r[3] >> 16) as u16,
            });
        }
        self.compositor.scene().hit_test_topmost(px, py)
    }

    /// Synchronize the bottom-left `SystemPopup` (`Tier 5`) layer in `COMPD`
    /// and republish Ring 0 Domain B `SurfaceLease` occluders immediately.
    #[cold]
    #[inline(never)]
    pub(crate) fn sync_quick_menu_layer(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        open: bool,
    ) -> Option<DirtyRect> {
        if !self.session.desktop.active {
            return None;
        }
        let d = self.session.desktop;
        let sid = d.surface_id.max(1).wrapping_add(200);
        let rect = self.current_layout(hdr).quick_menu_rect;
        self.hot.quick_menu_epoch = self.hot.quick_menu_epoch.wrapping_add(1).max(1);
        let a0 = u64::from(sid)
            | (u64::from(CompositorZTier::SystemPopup as u8) << 32)
            | (u64::from(open) << 40);
        let a1 = u64::from(d.pid) | (u64::from(d.slot_idx) << 16) | (u64::from(d.generation) << 32);
        let _ = self.compd_active(
            COMPD_OP_SET_SHELL_LAYER,
            &[a0, a1, pack_dirty_rect_u64(rect), hdr.portal_user_va],
        );
        self.publish_compositor_leases(portal, self.pending_modal.active);
        (!open && !rect.is_empty()).then_some(rect)
    }

    /// Unified Z-order pointer click arbitration: `T7/T8` modal exclusive -> `T5/T4/T3` system shell
    /// -> clicking an app window outside an open `SystemPopup` dismisses popup + restores damage.
    #[cold]
    #[inline(never)]
    pub fn route_pointer_click_focus(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        px: u16,
        py: u16,
    ) -> Option<LayerHitResult> {
        let hit = self.hit_test_pointer_topmost(px, py)?;
        if hit.z_tier.is_trusted_tcb_tier() {
            return Some(hit);
        }
        let mut exposed = None;
        let mut focus_target: Option<(u16, u16)> = None;
        if hit.z_tier.is_system_shell_tier() {
            if hit.z_tier == CompositorZTier::SystemBarDock && self.session.desktop.active {
                let lay = self.current_layout(hdr);
                let s = lay.scale_factor.clamp(1, 2);
                let br = lay.bottom_bar_rect;
                let bw = 108u16.saturating_mul(s);
                let tw =
                    bw.saturating_add(u16::from(self.session.active_console().is_some()) * 150 * s);
                let bx = br.x.saturating_add(if br.width <= 640 {
                    8 * s
                } else {
                    br.width.saturating_sub(tw) / 2
                });
                if px >= bx && px < bx.saturating_add(bw) {
                    self.handle_global_hotkey(portal, hdr, os_abi::constants::HOTKEY_ID_QUICK_MENU);
                    return Some(hit);
                }
            }
            if self.session.desktop.active && self.session.focused_pid != self.session.desktop.pid {
                focus_target = Some((self.session.desktop.slot_idx, self.session.desktop.pid));
            }
        } else {
            if self.session.quick_menu_open {
                self.session.quick_menu_open = false;
                exposed = self.sync_quick_menu_layer(portal, hdr, false);
            }
            if hit.z_tier.is_app_tier()
                && let Some(c) = self.session.find_client_by_pid(hit.owner_pid)
                && (hit.owner_gen == 0 || c.generation == hit.owner_gen)
            {
                focus_target = Some((c.slot_idx, c.pid));
            } else if hit.z_tier == CompositorZTier::DesktopBackdrop
                && self.session.desktop.active
                && self.session.focused_pid != self.session.desktop.pid
            {
                focus_target = Some((self.session.desktop.slot_idx, self.session.desktop.pid));
            }
        }
        if let Some((slot, pid)) = focus_target {
            self.apply_single_focus(
                portal,
                hdr,
                slot,
                pid,
                MAILBOX_EVENT_FOCUS_CHANGED | MAILBOX_EVENT_CONFIG_SYNC,
                exposed,
                true,
            );
        } else if exposed.is_some() {
            self.sync_desktop_and_mirror(
                portal,
                hdr,
                MAILBOX_EVENT_EXPOSE_DAMAGE | MAILBOX_EVENT_FOCUS_CHANGED,
                exposed,
            );
        }
        Some(hit)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn route_packed_click_xy(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        click_xy: u32,
    ) {
        let ax = click_xy & 0x7FFF;
        let ay = (click_xy >> 16) & 0x7FFF;
        let px = ((ax * hdr.fb_width.saturating_sub(1) + 16_383) / 32_767) as u16;
        let py = ((ay * hdr.fb_height.saturating_sub(1) + 16_383) / 32_767) as u16;
        let _ = self.route_pointer_click_focus(portal, hdr, px, py);
    }
}
