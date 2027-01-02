//! Ring 1 single-focus mailbox arbitration, desktop mirror sync, pending session action execution,
//! and `Win+X` / `Alt+Tab` global hotkey dispatcher (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`).

//! # Consolidated Domain Module (`session_focus`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `session_runtime`, `boot_init`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`session_focus`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `session_runtime`, `boot_init`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::boot_image_catalog::{BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP};
use os_abi::client_mailbox::*;
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::constants::{HOTKEY_ID_FOCUS_CYCLE, HOTKEY_ID_QUICK_MENU};
use os_abi::diag_site::{DiagSiteId, FocusSwitchReason, MenuSyncSource, TelemetryOriginId};
use os_abi::display_abi::DirtyRect;
use os_abi::ports::LogSeverity;
use os_abi::trace_log::TraceEventKind;
use os_user_rt::*;

use crate::SysdRuntimeState;
use crate::providers::session_provider::PendingSessionAction;
use crate::storage::trace_sink::{trace_meta, trace_origin_site, trace_pid_code, trace_u64_pair};

impl SysdRuntimeState {
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn sync_desktop_and_mirror(
        &self,
        primary_portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        event_bits: u32,
        expose: Option<DirtyRect>,
    ) {
        self.sync_desktop_mailbox(primary_portal, hdr, event_bits, expose);
        self.sync_session_mirror(primary_portal);
    }

    /// Notify Desktop Shell mailbox about config/child-window/expose-damage changes (0 syscalls).
    pub(crate) fn sync_desktop_mailbox(
        &self,
        primary_portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        event_bits: u32,
        expose: Option<DirtyRect>,
    ) {
        if !self.session.desktop.active {
            return;
        }
        let lay = self.current_layout(hdr);
        let wflags = (u16::from(self.session.config.bottom_bar_visible)
            * MAILBOX_WIN_FLAG_BAR_VISIBLE)
            | (u16::from(self.session.focused_pid == self.session.desktop.pid)
                * MAILBOX_WIN_FLAG_FOCUSED);
        let child_pid = self.session.active_console().map_or(0, |c| c.pid);
        let dslot = self.session.desktop.slot_idx;
        let mut dyn_view = None;
        let Some(target) = self.open_client_portal(primary_portal, dslot, &mut dyn_view) else {
            return;
        };
        let has_gop =
            (hdr.boot_mode_flags & os_abi::compositor_abi::CONSOLE_PORTAL_FLAG_HAS_GOP) != 0;
        let shell_flags = (u32::from(self.session.quick_menu_open) * SHELL_STATE_QUICK_MENU_OPEN)
            | (u32::from(has_gop) * SHELL_STATE_HW_CURSOR_ACTIVE)
            | (u32::from(self.notify_snapshot_count > 0) * SHELL_STATE_TOAST_VISIBLE);
        let menu_ep = self.hot.quick_menu_epoch;
        target.with_regions(|r| {
            self.publish_appearance_to_mailbox(r.mailbox);
            r.mailbox.publish_shell_state(shell_flags, menu_ep);
            r.mailbox.update_window_state(
                lay.canvas_rect,
                wflags,
                lay.scale_factor * 100,
                child_pid,
            );
            if event_bits != 0 {
                r.mailbox.post_event(event_bits, expose);
            }
        });
    }

    /// Single-writer Ring 1 state machine for Desktop `SystemPopup` (`Tier 5`) quick menu.
    /// Idempotent on redundant open/close requests; syncs `COMPD` Tier 5 occluders, mailbox
    /// `shell_state_word`, and emits causal `MenuStateSync` telemetry (`R1MenuStateSync`).
    #[cold]
    #[inline(never)]
    pub(crate) fn set_quick_menu_open(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        open: bool,
        source: MenuSyncSource,
        parent_seq: u32,
        sync_focus_and_mailbox: bool,
    ) -> Option<DirtyRect> {
        if !self.session.desktop.active || self.session.quick_menu_open == open {
            return None;
        }
        self.session.quick_menu_open = open;
        let menu_ev = if open {
            os_svc_procmgr::SESS_EV_OPEN_MENU
        } else if sync_focus_and_mailbox && self.session.active_console().is_some() {
            os_svc_procmgr::SESS_EV_CLOSE_MENU_EXPOSE
        } else {
            os_svc_procmgr::SESS_EV_CLOSE_MENU_DESKTOP
        };
        self.dispatch_session_hsm(portal, hdr, menu_ev, 0);
        let exposed = self.sync_quick_menu_layer(portal, hdr, open);
        let d = self.session.desktop;
        let (slot, pid) = if !sync_focus_and_mailbox {
            (d.slot_idx, self.session.focused_pid)
        } else if open {
            self.hot.expose_restore_slot = 0;
            (d.slot_idx, d.pid)
        } else if let Some(c) = self.session.active_console() {
            // Wake Desktop first to erase backdrop outside terminal, then restore focus to terminal.
            self.hot.expose_restore_slot = c.slot_idx;
            self.broadcast_clients_mailbox(
                portal,
                false,
                false,
                MAILBOX_EVENT_EXPOSE_DAMAGE | MAILBOX_EVENT_FOCUS_CHANGED,
                exposed,
            );
            (d.slot_idx, c.pid)
        } else {
            (d.slot_idx, d.pid)
        };
        let prev_pid = self.session.focused_pid;
        if sync_focus_and_mailbox {
            let _ = sys_proc_set_focus(u64::from(slot));
            self.session.focused_pid = pid;
        }
        let mseq = self.emit_trace_with_site(
            trace_meta(
                TraceEventKind::MenuStateSync,
                LogSeverity::Info,
                d.slot_idx as u8,
            ),
            trace_pid_code(d.pid, u16::from(open) | ((source as u16) << 8)),
            trace_u64_pair(
                self.hot.quick_menu_epoch,
                u32::from(self.session.focused_pid),
            ),
            trace_u64_pair(parent_seq, 0),
            trace_origin_site(
                TelemetryOriginId::SysGovernance,
                DiagSiteId::R1MenuStateSync,
            ),
        );
        if sync_focus_and_mailbox {
            if prev_pid != pid {
                let reason = if open {
                    FocusSwitchReason::MenuOverlay
                } else {
                    FocusSwitchReason::MenuRestore
                };
                self.emit_focus_switch_trace(slot, pid, prev_pid, reason, mseq);
            }
            let ev_bits = MAILBOX_EVENT_TOGGLE_QUICK_MENU
                | MAILBOX_EVENT_FOCUS_CHANGED
                | if exposed.is_some() {
                    MAILBOX_EVENT_EXPOSE_DAMAGE
                } else {
                    0
                };
            self.reset_focused_watchdog_grace();
            self.sync_desktop_and_mirror(portal, hdr, ev_bits, exposed);
        }
        exposed
    }

    #[cold]
    #[inline(never)]
    fn emit_focus_switch_trace(
        &mut self,
        slot_idx: u16,
        pid: u16,
        prev_pid: u16,
        reason: FocusSwitchReason,
        parent_seq: u32,
    ) {
        let _ = self.emit_trace_with_site(
            trace_meta(
                TraceEventKind::ConsoleFocusSwitch,
                LogSeverity::Info,
                slot_idx as u8,
            ),
            trace_pid_code(pid, reason as u16),
            trace_u64_pair(u32::from(prev_pid), u32::from(slot_idx)),
            trace_u64_pair(parent_seq, 0),
            trace_origin_site(
                TelemetryOriginId::SysGovernance,
                DiagSiteId::R1FocusArbitrated,
            ),
        );
    }

    /// Atomically assign Ring 0 + Ring 1 focus to `(slot_idx, pid)` and notify Desktop + consoles.
    // ALLOW_REASON: bare-metal focus arbitrator passes scalar slot/event params without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub(crate) fn apply_single_focus(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        slot_idx: u16,
        pid: u16,
        desktop_ev: u32,
        expose: Option<DirtyRect>,
        notify_consoles: bool,
        reason: FocusSwitchReason,
        parent_seq: u32,
    ) {
        let prev_pid = self.session.focused_pid;
        self.session.focused_pid = pid;
        if self.session.desktop.active {
            let focus_ev = if pid == self.session.desktop.pid {
                os_svc_procmgr::SESS_EV_FOCUS_DESKTOP
            } else {
                os_svc_procmgr::SESS_EV_FOCUS_APP
            };
            self.dispatch_session_hsm(portal, hdr, focus_ev, 0);
        }
        let _ = sys_proc_set_focus(u64::from(slot_idx));
        self.reset_focused_watchdog_grace();
        if prev_pid != pid {
            self.emit_focus_switch_trace(slot_idx, pid, prev_pid, reason, parent_seq);
        }
        if notify_consoles {
            let cev = MAILBOX_EVENT_FOCUS_CHANGED
                | if expose.is_some() {
                    MAILBOX_EVENT_EXPOSE_DAMAGE
                } else {
                    0
                };
            self.broadcast_clients_mailbox(portal, false, false, cev, expose);
        }
        self.sync_desktop_and_mirror(portal, hdr, desktop_ev, expose);
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn execute_pending_session_action(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
    ) {
        match core::mem::take(&mut self.pending_session_action) {
            PendingSessionAction::None => {}
            PendingSessionAction::LaunchConsole(mode) => {
                self.execute_launch_console(portal, hdr, mode);
            }
            PendingSessionAction::CloseClient {
                slot_idx,
                pid,
                generation,
            } => {
                if let Some(c) = self.session.find_client_by_pid(pid)
                    && c.slot_idx == slot_idx
                    && c.generation == generation
                    && !c.is_desktop
                {
                    let _ = os_user_rt::sys_proc_terminate_slot_gen(c.slot_idx, 0, c.generation);
                    self.reap_exited_client(portal, hdr, pid);
                }
            }
            PendingSessionAction::LeaveDesktop => {
                if self.session.desktop.active {
                    let dpid = self.session.desktop.pid;
                    let _ = os_user_rt::sys_proc_terminate_slot_gen(
                        self.session.desktop.slot_idx,
                        0,
                        self.session.desktop.generation,
                    );
                    self.reap_exited_client(portal, hdr, dpid);
                }
            }
            PendingSessionAction::EnterDesktop => {
                let prev_pid = self.session.focused_pid;
                if let Some((idx, _)) = self.session.active_console_with_idx()
                    && self.terminate_and_reap_console_slot(idx, 0).is_none()
                {
                    return;
                }
                self.publish_compositor_leases(portal, false);
                let packed =
                    self.spawn_client_image_with_hint(portal, hdr, BOOT_IMAGE_ID_DESKTOP, false, 0);
                if packed != 0 {
                    let pid = (packed & 0xFFFF) as u16;
                    let slot_idx = ((packed >> 16) & 0xFFFF) as u16;
                    self.dispatch_session_hsm(
                        portal,
                        hdr,
                        os_svc_procmgr::SESS_EV_ENTER_DESKTOP,
                        0,
                    );
                    self.session.focused_pid = prev_pid;
                    self.apply_single_focus(
                        portal,
                        hdr,
                        slot_idx,
                        pid,
                        MAILBOX_EVENT_CONFIG_SYNC | MAILBOX_EVENT_FOCUS_CHANGED,
                        None,
                        false,
                        FocusSwitchReason::Spawned,
                        0,
                    );
                } else {
                    self.session.focused_pid = 0;
                    self.sync_session_mirror(portal);
                    let fb_packed = self.spawn_client_image_with_hint(
                        portal,
                        hdr,
                        BOOT_IMAGE_ID_CONSOLE,
                        false,
                        0,
                    );
                    if fb_packed != 0 {
                        let pid = (fb_packed & 0xFFFF) as u16;
                        let slot_idx = ((fb_packed >> 16) & 0xFFFF) as u16;
                        self.apply_single_focus(
                            portal,
                            hdr,
                            slot_idx,
                            pid,
                            MAILBOX_EVENT_CONFIG_SYNC | MAILBOX_EVENT_FOCUS_CHANGED,
                            None,
                            true,
                            FocusSwitchReason::Spawned,
                            0,
                        );
                    }
                }
            }
            PendingSessionAction::SyncDesktopConfig => {
                self.broadcast_appearance_to_clients(portal, hdr);
            }
            PendingSessionAction::SetQuickMenu(mode) => {
                let target_open = match mode {
                    0 => false,
                    1 => true,
                    _ => !self.session.quick_menu_open,
                };
                let _ = self.set_quick_menu_open(
                    portal,
                    hdr,
                    target_open,
                    MenuSyncSource::DesktopIdlRequest,
                    0,
                    true,
                );
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn handle_global_hotkey(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        hotkey_id: u32,
    ) {
        if !self.session.desktop_alive() {
            return;
        }

        match hotkey_id {
            HOTKEY_ID_QUICK_MENU => {
                let next_open = !self.session.quick_menu_open;
                let hk_seq = self.emit_trace_with_site(
                    trace_meta(
                        TraceEventKind::HotkeyToggleMenu,
                        LogSeverity::Info,
                        self.session.desktop.slot_idx as u8,
                    ),
                    trace_pid_code(self.session.focused_pid, u16::from(next_open)),
                    u64::from(hotkey_id),
                    0,
                    trace_origin_site(
                        TelemetryOriginId::SysGovernance,
                        DiagSiteId::R1HotkeyDispatch,
                    ),
                );
                let _ = self.set_quick_menu_open(
                    portal,
                    hdr,
                    next_open,
                    MenuSyncSource::GlobalHotkey,
                    hk_seq,
                    true,
                );
            }
            HOTKEY_ID_FOCUS_CYCLE => {
                let prev_pid = self.session.focused_pid;
                let next_pid = sys_proc_set_focus(u64::MAX);
                if next_pid == 0 || next_pid == u64::MAX {
                    return;
                }
                let next_u16 = next_pid as u16;
                self.session.focused_pid = next_u16;
                let hk_seq = self.emit_trace_with_site(
                    trace_meta(TraceEventKind::HotkeyFocusCycle, LogSeverity::Info, 0),
                    trace_pid_code(next_u16, 0),
                    u64::from(hotkey_id),
                    0,
                    trace_origin_site(
                        TelemetryOriginId::SysGovernance,
                        DiagSiteId::R1HotkeyDispatch,
                    ),
                );
                if prev_pid != next_u16 {
                    let _ = self.emit_trace_with_site(
                        trace_meta(TraceEventKind::ConsoleFocusSwitch, LogSeverity::Info, 0),
                        trace_pid_code(next_u16, FocusSwitchReason::HotkeyCycle as u16),
                        trace_u64_pair(u32::from(prev_pid), 0),
                        trace_u64_pair(hk_seq, 0),
                        trace_origin_site(
                            TelemetryOriginId::SysGovernance,
                            DiagSiteId::R1FocusArbitrated,
                        ),
                    );
                }
                self.reset_focused_watchdog_grace();
                self.sync_desktop_and_mirror(portal, hdr, MAILBOX_EVENT_FOCUS_CHANGED, None);
            }
            _ => {}
        }
    }
}

// ── Consolidated Submodule: `session_runtime` ─────────────────────────────────────
/// Ring 1 bare-metal session catalog projection, surface registration, and viewport layout
/// (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`, split from `session_spawn` / `session_focus`).
pub mod session_runtime {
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
                self.watchdog.reset_client_grace(
                    slot,
                    pid,
                    gen_id,
                    os_user_rt::user_monotonic_ticks(),
                );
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
            self.watchdog.reset_client_grace(
                slot_idx,
                pid,
                gen_id,
                os_user_rt::user_monotonic_ticks(),
            );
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
}

// ── Consolidated Submodule: `boot_init` ─────────────────────────────────────
/// Ring 1 `SYSD.ELF` cold boot initialization sequence (compositor seed, fractal process root,
/// watchdog calibration, and optional block-backed settings/vault hydration).
pub mod boot_init {
    #[cfg(feature = "dev-mode")]
    use crate::storage;
    use crate::{RING2_CONSOLE_CLIENT_PID, SysdRuntimeState};
    use os_abi::compositor_abi::{
        CONSOLE_PORTAL_FLAG_DESKTOP_SHELL, CONSOLE_PORTAL_FLAG_DEV_MODE,
        CONSOLE_PORTAL_FLAG_SELFCHECK, ConsoleShmPortalHeader,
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
        state.refresh_domain_a_from_portal(portal);
        state.seed_boot_theme_id(hdr.theme_preset_id);
        let l0_rect = state.current_layout(hdr).canvas_rect;
        let selfcheck_mode = cfg!(feature = "dev-mode")
            && (hdr.boot_mode_flags & CONSOLE_PORTAL_FLAG_SELFCHECK) != 0;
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
        // Bring up isolated CPL3 `drv.input` (`INPUTDRV.ELF`, ASID=5) and `drv.gpu` (`GPUDRV.ELF`, ASID=9).
        if !selfcheck_mode {
            state.hot.inputdrv_pid =
                spawn_boot_driver(state, os_abi::boot_image_catalog::BOOT_IMAGE_ID_INPUTDRV, 4);
            state.hot.gpudrv_pid =
                spawn_boot_driver(state, os_abi::boot_image_catalog::BOOT_IMAGE_ID_GPUDRV, 8);
            state.poll_input_transport_telemetry(portal);
        }
        state.emit_gos1_boot_epoch(hdr);
        (selfcheck_mode, desktop_boot)
    }

    #[cold]
    #[inline(never)]
    fn spawn_boot_driver(state: &mut SysdRuntimeState, image_id: u16, slot_hint: u16) -> u16 {
        let spawned = os_user_rt::sys_proc_spawn_image(
            image_id,
            os_abi::operation_abi::ProcessRealm::DriverHost as u8,
            slot_hint,
            os_abi::display_abi::DirtyRect::ZERO,
        );
        if spawned == u64::MAX {
            return 0;
        }
        let pid = (spawned & 0xFFFF) as u16;
        let slot = (spawned >> 16) & 0xFFFF;
        let _ =
            os_user_rt::sys_driver_grant_bind(slot, os_abi::blkdrv_shm::DRV_GRANT_CMD_STEP, 0, 0);
        state.notify_devmgrd_driver_health(slot as u16, pid, 0x01, 0);
        pid
    }
}
