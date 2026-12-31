//! Ring 1 single-focus mailbox arbitration, desktop mirror sync, pending session action execution,
//! and `Win+X` / `Alt+Tab` global hotkey dispatcher (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`).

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
                let _ = self.emit_trace_with_site(
                    trace_meta(
                        TraceEventKind::ConsoleFocusSwitch,
                        LogSeverity::Info,
                        slot as u8,
                    ),
                    trace_pid_code(pid, reason as u16),
                    trace_u64_pair(u32::from(prev_pid), u32::from(slot)),
                    trace_u64_pair(mseq, 0),
                    trace_origin_site(
                        TelemetryOriginId::SysGovernance,
                        DiagSiteId::R1FocusArbitrated,
                    ),
                );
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
