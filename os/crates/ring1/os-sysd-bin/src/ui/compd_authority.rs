//! Authoritative Z-order hit-testing, `SystemPopup` (`Tier 5`) lifecycle, and pointer click
//! arbitration for Ring 1 `SYSD.ELF` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::client_mailbox::{
    MAILBOX_EVENT_CONFIG_SYNC, MAILBOX_EVENT_EXPOSE_DAMAGE, MAILBOX_EVENT_FOCUS_CHANGED,
};
use os_abi::compositor_abi::{CompositorZTier, ConsoleShmPortalHeader};
use os_abi::daemon_portal::{COMPD_OP_HIT_TEST, COMPD_OP_SET_SHELL_LAYER};
use os_abi::diag_site::{
    DiagSiteId, FocusSwitchReason, MenuSyncSource, PointerClickOutcome, TelemetryOriginId,
    UiHitTargetKind, pack_pointer_click_code,
};
use os_abi::display_abi::DirtyRect;
use os_abi::ports::LogSeverity;
use os_abi::syscall_abi::pack_dirty_rect_u64;
use os_abi::trace_log::TraceEventKind;
use os_svc_compositor::LayerHitResult;
use os_user_rt::Ring1PortalView;

use crate::SysdRuntimeState;
use crate::storage::trace_sink::{trace_meta, trace_origin_site, trace_pid_code, trace_u64_pair};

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

    #[cold]
    #[inline(never)]
    fn emit_pointer_click_trace(
        &mut self,
        hit: &LayerHitResult,
        target: UiHitTargetKind,
        outcome: PointerClickOutcome,
        px: u16,
        py: u16,
        blocked: bool,
    ) -> u32 {
        let slot = self
            .session
            .find_client_by_pid(hit.owner_pid)
            .map_or(0u8, |c| c.slot_idx as u8);
        let site = if blocked {
            DiagSiteId::R1PointerClickBlockedModal
        } else {
            DiagSiteId::R1PointerClickHit
        };
        self.emit_trace_with_site(
            trace_meta(
                TraceEventKind::PointerClickHit,
                if blocked {
                    LogSeverity::Warn
                } else {
                    LogSeverity::Info
                },
                slot,
            ),
            trace_pid_code(
                hit.owner_pid,
                pack_pointer_click_code(hit.z_tier as u8, target),
            ),
            trace_u64_pair(u32::from(px) | (u32::from(py) << 16), outcome as u32),
            u64::from(hit.owner_gen),
            trace_origin_site(TelemetryOriginId::SysGovernance, site),
        )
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
            let _ = self.emit_pointer_click_trace(
                &hit,
                UiHitTargetKind::TrustedModal,
                PointerClickOutcome::ModalBlocked,
                px,
                py,
                true,
            );
            return Some(hit);
        }
        let mut target = if hit.z_tier.is_app_tier() {
            UiHitTargetKind::AppWindow
        } else {
            UiHitTargetKind::DesktopBackdrop
        };
        let mut dismiss_menu = false;
        let mut focus_target: Option<(u16, u16)> = None;
        if hit.z_tier.is_system_shell_tier() {
            if hit.z_tier == CompositorZTier::SystemBarDock && self.session.desktop.active {
                let lay = self.current_layout(hdr);
                let has_term = u8::from(self.session.active_console().is_some());
                let zones = lay.bottom_bar_zones(has_term);
                if px >= zones.badge_rect.x && u32::from(px) < zones.badge_rect.right() {
                    let click_seq = self.emit_pointer_click_trace(
                        &hit,
                        UiHitTargetKind::GateOSBadge,
                        PointerClickOutcome::MenuToggled,
                        px,
                        py,
                        false,
                    );
                    let _ = self.set_quick_menu_open(
                        portal,
                        hdr,
                        !self.session.quick_menu_open,
                        MenuSyncSource::PointerBadgeClick,
                        click_seq,
                        true,
                    );
                    return Some(hit);
                }
                if !zones.pill_rect.is_empty()
                    && px >= zones.pill_rect.x
                    && u32::from(px) < zones.pill_rect.right()
                {
                    target = UiHitTargetKind::TerminalPill;
                }
                if self.session.quick_menu_open {
                    dismiss_menu = true;
                }
            } else if hit.z_tier == CompositorZTier::SystemPopup && self.session.desktop.active {
                let lay = self.current_layout(hdr);
                target = match lay.hit_test_quick_menu_item(px, py) {
                    Some(0) => UiHitTargetKind::QuickMenuItem0,
                    Some(1) => UiHitTargetKind::QuickMenuItem1,
                    Some(2) => UiHitTargetKind::QuickMenuItem2,
                    _ => UiHitTargetKind::DesktopBackdrop,
                };
            }
            if self.session.desktop.active && self.session.focused_pid != self.session.desktop.pid {
                focus_target = Some((self.session.desktop.slot_idx, self.session.desktop.pid));
            }
        } else {
            if self.session.quick_menu_open {
                dismiss_menu = true;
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
        let outcome = if dismiss_menu {
            PointerClickOutcome::MenuDismissed
        } else if focus_target.is_some_and(|(_, pid)| pid != self.session.focused_pid) {
            PointerClickOutcome::FocusSwitched
        } else {
            PointerClickOutcome::FocusKept
        };
        let click_seq = self.emit_pointer_click_trace(&hit, target, outcome, px, py, false);
        let exposed = if dismiss_menu {
            self.set_quick_menu_open(
                portal,
                hdr,
                false,
                MenuSyncSource::OutsideClickDismiss,
                click_seq,
                false,
            )
        } else {
            None
        };
        if let Some((slot, pid)) = focus_target {
            let desktop_ev = MAILBOX_EVENT_FOCUS_CHANGED
                | MAILBOX_EVENT_CONFIG_SYNC
                | if exposed.is_some() {
                    MAILBOX_EVENT_EXPOSE_DAMAGE
                } else {
                    0
                };
            self.apply_single_focus(
                portal,
                hdr,
                slot,
                pid,
                desktop_ev,
                exposed,
                true,
                FocusSwitchReason::PointerClick,
                click_seq,
            );
            // When dismissing Tier 5 SystemPopup onto a child window, wake Desktop for one frame
            // to erase exposed backdrop pixels outside the child before restoring child focus.
            if exposed.is_some()
                && self.session.desktop.active
                && slot != self.session.desktop.slot_idx
            {
                self.hot.expose_restore_slot = slot;
                let _ = os_user_rt::sys_proc_set_focus(u64::from(self.session.desktop.slot_idx));
            }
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
