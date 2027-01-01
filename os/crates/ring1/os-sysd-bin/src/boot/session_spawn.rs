//! Ring 1 authoritative client spawner, single-window terminal mutex, atomic in-place replacement
//! with immediate page-pool reclaim & slot reuse, and fail-closed focus rollback (`os-sysd-bin`).

use os_abi::boot_image_catalog::{BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP};
use os_abi::client_mailbox::*;
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::constants::MEM_COMPACT_ELEVATED_BUDGET_PAGES;
use os_abi::operation_abi::ProcessRealm;
use os_abi::ports::LogSeverity;
use os_abi::session_mux::ConsoleLaunchMode;
use os_abi::trace_log::TraceEventKind;
use os_svc_procmgr::ConsoleLaunchPlan;
use os_user_rt::*;

use crate::SysdRuntimeState;
use crate::storage::trace_sink::{trace_meta, trace_pid_code, trace_u64_pair};

impl SysdRuntimeState {
    #[inline(never)]
    pub(crate) fn spawn_client_image_with_hint(
        &mut self,
        primary_portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        image_id: u16,
        windowed: bool,
        preferred_slot: u16,
    ) -> u64 {
        // Tier 3 critical memory pressure (< 16 MiB): reject non-essential windowed spawns while
        // keeping SYSD, active console, and rescue/pinned pages protected.
        if self.mem_pressure_tier >= 3 && windowed {
            return 0;
        }
        let is_desktop = image_id == BOOT_IMAGE_ID_DESKTOP;
        let preferred_slot = if preferred_slot != 0 {
            preferred_slot
        } else if is_desktop {
            5
        } else {
            3
        };
        let cidx = if is_desktop {
            0
        } else {
            match self.session.find_free_console_slot() {
                Ok(i) => i,
                Err(_) => return 0,
            }
        };
        let lay = self.current_layout(hdr);
        let rect = if !is_desktop && windowed {
            lay.console_window_rect
        } else {
            lay.canvas_rect
        };
        let realm = if !is_desktop && windowed {
            ProcessRealm::UserApplication
        } else {
            ProcessRealm::UserSession
        };

        // Spawn Ring 2 client in Ring 0 with optional preferred slot reuse hint.
        let packed = sys_proc_spawn_image(image_id, realm as u8, preferred_slot, rect);
        if packed == u64::MAX {
            return 0;
        }
        let pid = (packed & 0xFFFF) as u16;
        let slot_idx = ((packed >> 16) & 0xFFFF) as u16;
        let instance_gen = ((packed >> 32) & 0xFFFF_FFFF) as u32;

        // Bind authenticated Ring 1 IPC channel and record activation lease; roll back on error.
        let bind_rc = sys_service_bind_channel(
            pid,
            hdr.session_id.max(1),
            hdr.session_rights_mask,
            u16::from(hdr.session_max_tier) | (u16::from(realm as u8) << 8),
        );
        if bind_rc == u64::MAX
            || (!is_desktop
                && windowed
                && !self.activation.activate_spawned_client(
                    image_id,
                    pid,
                    instance_gen,
                    hdr.session_id,
                    hdr.session_rights_mask,
                    user_monotonic_ticks(),
                ))
        {
            let _ = sys_proc_terminate_slot_gen(slot_idx, 1, instance_gen);
            if sys_proc_reap_slot(slot_idx, instance_gen) == u64::MAX {
                self.emit_reap_quarantine_fault(slot_idx, pid, instance_gen);
            }
            return 0;
        }

        // Register process in session controller and project initial catalog/appearance/viewport.
        let sid = if is_desktop {
            self.session
                .record_desktop_spawned(slot_idx, pid, instance_gen)
        } else {
            self.session
                .record_console_spawned(cidx, slot_idx, pid, instance_gen, windowed)
        };
        if (1..32).contains(&slot_idx) {
            self.mapped_secondary_slots_mask |= 1u32 << slot_idx;
        }
        let domains = primary_portal
            .read_fast_status()
            .map_or(0, |s| s.attached_domains_mask);
        let mut dv = None;
        let has_gop =
            (hdr.boot_mode_flags & os_abi::compositor_abi::CONSOLE_PORTAL_FLAG_HAS_GOP) != 0;
        let menu_ep = self.hot.quick_menu_epoch;
        let init_shell_flags = (u32::from(has_gop) * SHELL_STATE_HW_CURSOR_ACTIVE)
            | (u32::from(self.notify_snapshot_count > 0) * SHELL_STATE_TOAST_VISIBLE);
        if let Some(view) = self.open_client_portal(primary_portal, slot_idx, &mut dv) {
            self.project_catalog_to_portal(view, hdr, domains);
            view.with_regions(|r| {
                self.publish_appearance_to_mailbox(r.mailbox);
                let wf = MAILBOX_WIN_FLAG_FOCUSED
                    | if is_desktop {
                        u16::from(self.session.config.bottom_bar_visible)
                            * MAILBOX_WIN_FLAG_BAR_VISIBLE
                    } else {
                        u16::from(windowed) * MAILBOX_WIN_FLAG_WINDOWED
                    };
                r.mailbox
                    .init_viewport(pid, instance_gen, rect, wf, lay.scale_factor * 100);
                if is_desktop {
                    r.mailbox.publish_shell_state(init_shell_flags, menu_ep);
                }
            });
        }

        // Register compositor surface layer and emit causal GOS1 spawn event.
        self.register_client_surface(
            primary_portal,
            hdr,
            sid,
            slot_idx,
            pid,
            instance_gen,
            rect,
            !is_desktop && windowed,
            is_desktop,
            MAILBOX_EVENT_CONFIG_SYNC | MAILBOX_EVENT_FOCUS_CHANGED,
        );
        let _ = self.emit_trace_with_site(
            trace_meta(TraceEventKind::ProcSpawn, LogSeverity::Info, slot_idx as u8),
            trace_pid_code(pid, image_id),
            trace_u64_pair(u32::from(windowed), sid),
            u64::from(instance_gen),
            crate::storage::trace_sink::trace_origin_site(
                os_abi::diag_site::TelemetryOriginId::SysGovernance,
                os_abi::diag_site::DiagSiteId::R1ProcSpawn,
            ),
        );
        packed
    }

    /// Execute a windowed console launch under Ring 1 mutex + atomic replace + fail-closed focus recovery.
    #[cold]
    #[inline(never)]
    pub(crate) fn execute_launch_console(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        mode: ConsoleLaunchMode,
    ) {
        let plan = self.session.plan_console_launch(mode);
        self.session.launch_in_progress = true;
        if self.session.quick_menu_open {
            let _ = self.set_quick_menu_open(
                portal,
                hdr,
                false,
                os_abi::diag_site::MenuSyncSource::LaunchConsoleAutoClose,
                0,
                false,
            );
        }
        let (mut mode, mut err_code) = (0u8, 0u16);
        let mut diag_site = os_abi::diag_site::DiagSiteId::Unspecified;
        let mut pseq = 0u32;
        let (mut t_meta, mut t_pc, mut t_a, mut t_b) = (0u32, 0u32, 0u64, 0u64);
        let mut focus_target: Option<(u16, u16, Option<os_abi::display_abi::DirtyRect>)> = None;

        match plan {
            ConsoleLaunchPlan::FocusExisting(old) => {
                focus_target = Some((
                    old.slot_idx,
                    old.pid,
                    Some(self.current_layout(hdr).console_window_rect),
                ));
                mode = 1;
            }
            ConsoleLaunchPlan::ReplaceExisting { old, target_idx } => {
                let _ = self
                    .hsm
                    .dispatch_session(os_svc_procmgr::SESS_EV_BEGIN_REPLACE, 0);
                pseq = self.emit_trace_with_site(
                    trace_meta(
                        TraceEventKind::ConsoleReplaceBegin,
                        LogSeverity::Info,
                        old.slot_idx as u8,
                    ),
                    trace_pid_code(old.pid, 0),
                    u64::from(target_idx as u32),
                    u64::from(old.generation),
                    crate::storage::trace_sink::trace_origin_site(
                        os_abi::diag_site::TelemetryOriginId::SysGovernance,
                        os_abi::diag_site::DiagSiteId::R1ConsoleReplaceBegin,
                    ),
                );
                if let Some(freed) = self.terminate_and_reap_console_slot(target_idx, 10) {
                    if self.runtime_telem.pressure_level >= 1 {
                        let _ = sys_proc_compact_mem(MEM_COMPACT_ELEVATED_BUDGET_PAGES);
                    }
                    self.publish_compositor_leases(portal, false);
                    let spawned = self.spawn_client_image_with_hint(
                        portal,
                        hdr,
                        BOOT_IMAGE_ID_CONSOLE,
                        true,
                        old.slot_idx,
                    );
                    if spawned != 0 {
                        mode = 1;
                        let _ = self
                            .hsm
                            .dispatch_session(os_svc_procmgr::SESS_EV_END_REPLACE_APP, 0);
                        t_meta = trace_meta(
                            TraceEventKind::ConsoleReplaceDone,
                            LogSeverity::Info,
                            ((spawned >> 16) & 0xFF) as u8,
                        );
                        t_pc = trace_pid_code(spawned as u16, 0);
                        t_a = trace_u64_pair(freed as u32, u32::from(old.pid));
                        t_b = trace_u64_pair(pseq, (spawned >> 32) as u32);
                        diag_site = os_abi::diag_site::DiagSiteId::R1ConsoleReplaceDone;
                    } else {
                        let _ = self
                            .hsm
                            .dispatch_session(os_svc_procmgr::SESS_EV_END_REPLACE_DESKTOP, 0);
                        err_code = os_abi::error::KernelErrorCode::QuotaExceeded.as_u16();
                        diag_site = os_abi::diag_site::DiagSiteId::R1SessionSpawnReplaceFail;
                        let _ = self.emit_trace_with_site(
                            trace_meta(
                                TraceEventKind::MemQuotaReject,
                                LogSeverity::Warn,
                                old.slot_idx as u8,
                            ),
                            trace_pid_code(old.pid, err_code),
                            u64::from(BOOT_IMAGE_ID_CONSOLE),
                            trace_u64_pair(pseq, old.generation),
                            crate::storage::trace_sink::trace_origin_site(
                                os_abi::diag_site::TelemetryOriginId::SysGovernance,
                                os_abi::diag_site::DiagSiteId::R1MemQuotaReject,
                            ),
                        );
                    }
                } else {
                    let _ = self
                        .hsm
                        .dispatch_session(os_svc_procmgr::SESS_EV_END_REPLACE_DESKTOP, 0);
                    err_code = os_abi::error::KernelErrorCode::InvalidGeneration.as_u16();
                    diag_site = os_abi::diag_site::DiagSiteId::R1SessionSpawnInvalidGen;
                }
            }
            ConsoleLaunchPlan::SpawnFresh { .. } => {
                if self.spawn_client_image_with_hint(portal, hdr, BOOT_IMAGE_ID_CONSOLE, true, 0)
                    != 0
                {
                    mode = 1;
                } else {
                    err_code = os_abi::error::KernelErrorCode::QuotaExceeded.as_u16();
                    diag_site = os_abi::diag_site::DiagSiteId::R1SessionSpawnAllocFail;
                }
            }
            ConsoleLaunchPlan::Reject(err) => {
                err_code = err.as_u16();
                diag_site = os_abi::diag_site::DiagSiteId::R1SessionLaunchDenied;
            }
        }
        if mode == 0 {
            let fb = self
                .session
                .active_console()
                .or_else(|| self.session.desktop.active.then_some(self.session.desktop));
            let (fs, fp, fg) = fb.map_or((0, 0, 0), |c| (c.slot_idx, c.pid, c.generation));
            if fp != 0 {
                focus_target = Some((fs, fp, None));
            }
            t_meta = trace_meta(
                TraceEventKind::ConsoleLaunchDenied,
                LogSeverity::Warn,
                fs as u8,
            );
            t_pc = trace_pid_code(fp, err_code);
            t_a = 0;
            t_b = trace_u64_pair(pseq, fg);
        }
        if let Some((fs, fp, expose)) = focus_target {
            self.apply_single_focus(
                portal,
                hdr,
                fs,
                fp,
                MAILBOX_EVENT_FOCUS_CHANGED | MAILBOX_EVENT_CONFIG_SYNC,
                expose,
                true,
                os_abi::diag_site::FocusSwitchReason::LaunchFocusExisting,
                pseq,
            );
        }
        if t_meta != 0 {
            let _ = self.emit_trace_with_site(
                t_meta,
                t_pc,
                t_a,
                t_b,
                crate::storage::trace_sink::trace_origin_site(
                    os_abi::diag_site::TelemetryOriginId::SysGovernance,
                    diag_site,
                ),
            );
        }
        self.session.launch_in_progress = false;
    }
}
