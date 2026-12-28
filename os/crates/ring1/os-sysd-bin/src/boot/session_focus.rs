//! Ring 1 single-focus mailbox arbitration, desktop mirror sync, pending session action execution,
//! and `Win+X` / `Alt+Tab` global hotkey dispatcher (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::boot_image_catalog::BOOT_IMAGE_ID_DESKTOP;
use os_abi::client_mailbox::*;
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::constants::{HOTKEY_ID_FOCUS_CYCLE, HOTKEY_ID_QUICK_MENU};
use os_abi::display_abi::DirtyRect;
use os_abi::ports::LogSeverity;
use os_abi::trace_log::TraceEventKind;
use os_user_rt::*;

use crate::SysdRuntimeState;
use crate::providers::session_provider::PendingSessionAction;
use crate::storage::trace_sink::{trace_meta, trace_pid_code};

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
        let shell_flags = (u32::from(self.session.quick_menu_open) * SHELL_STATE_QUICK_MENU_OPEN)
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
    ) {
        self.session.focused_pid = pid;
        let _ = sys_proc_set_focus(u64::from(slot_idx));
        self.reset_focused_watchdog_grace();
        if notify_consoles {
            let cev = MAILBOX_EVENT_FOCUS_CHANGED
                | if expose.is_some() {
                    MAILBOX_EVENT_EXPOSE_DAMAGE
                } else {
                    0
                };
            self.broadcast_clients_mailbox(portal, false, false, cev, expose);
        }
        self.sync_desktop_and_mirror(
            portal,
            hdr,
            desktop_ev,
            if notify_consoles { None } else { expose },
        );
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
                    let _ = sys_proc_terminate_slot(c.slot_idx, 0);
                    self.reap_exited_client(portal, hdr, pid);
                }
            }
            PendingSessionAction::LeaveDesktop => {
                if self.session.desktop.active {
                    let dpid = self.session.desktop.pid;
                    let _ = sys_proc_terminate_slot(self.session.desktop.slot_idx, 0);
                    self.reap_exited_client(portal, hdr, dpid);
                }
            }
            PendingSessionAction::EnterDesktop => {
                if let Some((idx, _)) = self.session.active_console_with_idx()
                    && self.terminate_and_reap_console_slot(idx, 0).is_none()
                {
                    return;
                }
                let _ =
                    self.spawn_client_image_with_hint(portal, hdr, BOOT_IMAGE_ID_DESKTOP, false, 0);
            }
            PendingSessionAction::SyncDesktopConfig => {
                self.broadcast_appearance_to_clients(portal, hdr);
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
        let (ev, expose, tk, tslot, tpid, tcode) = match hotkey_id {
            HOTKEY_ID_QUICK_MENU => {
                self.session.quick_menu_open = !self.session.quick_menu_open;
                let exposed = self.sync_quick_menu_layer(portal, hdr, self.session.quick_menu_open);
                let (slot, pid) = if self.session.quick_menu_open {
                    self.hot.expose_restore_slot = 0;
                    (self.session.desktop.slot_idx, self.session.desktop.pid)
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
                    (self.session.desktop.slot_idx, c.pid)
                } else {
                    (self.session.desktop.slot_idx, self.session.desktop.pid)
                };
                let _ = sys_proc_set_focus(u64::from(slot));
                self.session.focused_pid = pid;
                let ev_bits = MAILBOX_EVENT_TOGGLE_QUICK_MENU
                    | MAILBOX_EVENT_FOCUS_CHANGED
                    | if exposed.is_some() {
                        MAILBOX_EVENT_EXPOSE_DAMAGE
                    } else {
                        0
                    };
                (
                    ev_bits,
                    exposed,
                    TraceEventKind::HotkeyToggleMenu,
                    slot as u8,
                    pid,
                    u16::from(self.session.quick_menu_open),
                )
            }
            HOTKEY_ID_FOCUS_CYCLE => {
                let next_pid = sys_proc_set_focus(u64::MAX);
                if next_pid == 0 || next_pid == u64::MAX {
                    return;
                }
                self.session.focused_pid = next_pid as u16;
                (
                    MAILBOX_EVENT_FOCUS_CHANGED,
                    None,
                    TraceEventKind::HotkeyFocusCycle,
                    0,
                    self.session.focused_pid,
                    0,
                )
            }
            _ => return,
        };
        let _ = self.emit_trace_packed(
            trace_meta(tk, LogSeverity::Info, tslot),
            trace_pid_code(tpid, tcode),
            u64::from(hotkey_id),
            0,
        );
        self.reset_focused_watchdog_grace();
        self.sync_desktop_and_mirror(portal, hdr, ev, expose);
    }
}
