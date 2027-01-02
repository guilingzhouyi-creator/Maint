//! Ring 1 authoritative client spawner, single-window terminal mutex, atomic in-place replacement
//! with immediate page-pool reclaim & slot reuse, and fail-closed focus rollback (`os-sysd-bin`).

//! # Consolidated Domain Module (`session_spawn`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `route_registry`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`session_spawn`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `route_registry`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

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
        // Refresh tier from live free-page telemetry so Tier 3 de-escalates cleanly after recovery.
        self.refresh_mem_pressure_tier();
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

// ── Consolidated Submodule: `route_registry` ─────────────────────────────────────
/// Declarative Ring 1 route tables, compile-time completeness invariants, and IDL catalog
/// inspection provider (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).
pub mod route_registry {
    use os_abi::ascii_fmt::{copy_ascii_at, write_hex32_upper, write_u64_dec};
    use os_abi::constants::{
        DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
        DOMAIN_IDL_REGISTRY, DOMAIN_INPUT, DOMAIN_MEMORY, DOMAIN_NS, DOMAIN_PROCMGR, DOMAIN_RESCUE,
        DOMAIN_SCHED, DOMAIN_STORAGE, DOMAIN_TIME, IDL_CONTRACT_LOCAL_RING2,
        IDL_CONTRACT_REQUIRES_APPROVAL, IDL_PARAM_REQUIRED, OP_COMPOSITOR_CURSOR_CONFIG,
        OP_COMPOSITOR_CURSOR_CONFLICTS, OP_COMPOSITOR_CURSOR_SIZE, OP_COMPOSITOR_CURSOR_STATUS,
        OP_COMPOSITOR_DESKTOP_BAR, OP_COMPOSITOR_DESKTOP_CONFIG, OP_COMPOSITOR_DESKTOP_MENU,
        OP_COMPOSITOR_DISPLAY_INFO, OP_COMPOSITOR_FOCUS_SWITCH, OP_COMPOSITOR_STATS,
        OP_CONSOLE_HELP, OP_CONSOLE_POWER_HALT, OP_CONSOLE_STATUS, OP_DEVMGR_BIND,
        OP_DEVMGR_DEV_INSPECT, OP_DEVMGR_DRV_LIST, OP_DEVMGR_PROBE, OP_DEVMGR_QUARANTINE,
        OP_DEVMGR_TREE, OP_FW_TELEMETRY_READ, OP_GOV_APPROVAL_DECIDE, OP_GOV_APPROVAL_LIST,
        OP_GOV_AUDIT_TAIL, OP_GOV_DIAG_LOG, OP_GOV_INSPECT, OP_GOV_NOTIFY_DISMISS,
        OP_GOV_NOTIFY_LIST, OP_GOV_SETTINGS_APPEARANCE, OP_GOV_SETTINGS_GET, OP_GOV_SETTINGS_RESET,
        OP_GOV_SETTINGS_SET, OP_GOV_SETTINGS_UX, OP_IDL_SCHEMA_INSPECT, OP_IDL_SCHEMA_LIST,
        OP_INPUT_DEVICE_STAT, OP_NS_STAT, OP_NS_WORKSPACE_ACTIVATE, OP_PROCMGR_INSPECT,
        OP_PROCMGR_MEM_MONITOR, OP_PROCMGR_MEM_STATS, OP_PROCMGR_PROC_INSPECT,
        OP_PROCMGR_PROC_TERMINATE, OP_PROCMGR_SCHED_POLICY, OP_PROCMGR_SCHED_STATS,
        OP_PROCMGR_SESSION_CLOSE_CLIENT, OP_PROCMGR_SESSION_ENTER_DESKTOP,
        OP_PROCMGR_SESSION_LAUNCH_CONSOLE, OP_PROCMGR_SESSION_LEAVE_DESKTOP,
        OP_PROCMGR_SESSION_STATUS, OP_PROCMGR_SVC_LIST, OP_RESCUE_DIAG, OP_STORAGE_CACHE_PLAN,
        OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_DELETE, OP_STORAGE_DISK_FORMAT,
        OP_STORAGE_DISK_LIST, OP_STORAGE_DISK_PARTITIONS, OP_STORAGE_GROWTH_QUERY, OP_STORAGE_LIST,
        OP_STORAGE_MOUNT, OP_STORAGE_POOL_INSPECT, OP_STORAGE_READ, OP_STORAGE_RENAME,
        OP_STORAGE_SNAPSHOT, OP_STORAGE_STAT, OP_STORAGE_UNMOUNT, OP_STORAGE_WRITE_NEW_VERSION,
        OP_TIME_CALIBRATE, OP_TIME_NOW, OP_TIME_STATUS, OP_TIME_TZ_SET,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::IdlResultTable;
    use os_abi::utf8::str_from_fixed;
    use os_svc_bus::{
        IdlSchemaRegistry, QueryContext, QueryProviderPort, QueryProviderRegistry,
        ServiceHandlerRegistry, T2ActionExecutorRegistry,
    };

    /// Single declarative Ring 1 dispatch target kind (`CORE_ROUTE_BINDINGS` SSOT).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RouteDispatchKind {
        QueryGroup(u8),
        Handler(u8),
        T2Executor(u8),
    }

    /// Single declarative binding uniting query, handler, and T2 executor routes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RouteBindingSpec {
        pub domain: u16,
        pub op: u32,
        pub kind: RouteDispatchKind,
    }

    const fn q(domain: u16, op: u32, group: u8) -> RouteBindingSpec {
        RouteBindingSpec {
            domain,
            op,
            kind: RouteDispatchKind::QueryGroup(group),
        }
    }

    const fn h(domain: u16, op: u32, handler_idx: u8) -> RouteBindingSpec {
        RouteBindingSpec {
            domain,
            op,
            kind: RouteDispatchKind::Handler(handler_idx),
        }
    }

    const fn t2(domain: u16, op: u32, exec_idx: u8) -> RouteBindingSpec {
        RouteBindingSpec {
            domain,
            op,
            kind: RouteDispatchKind::T2Executor(exec_idx),
        }
    }

    /// Single source of truth for all Ring 1 query, T0/T1 handler, and T2 executor route bindings.
    pub const CORE_ROUTE_BINDINGS: &[RouteBindingSpec] = &[
        // Query group 0: live Ring 0/1 telemetry
        q(DOMAIN_CONSOLE, OP_CONSOLE_STATUS, 0),
        q(DOMAIN_SCHED, OP_PROCMGR_SCHED_STATS, 0),
        q(DOMAIN_MEMORY, OP_PROCMGR_MEM_STATS, 0),
        q(DOMAIN_MEMORY, OP_PROCMGR_MEM_MONITOR, 0),
        q(DOMAIN_GOV, OP_GOV_INSPECT, 0),
        q(DOMAIN_COMPOSITOR, OP_COMPOSITOR_STATS, 0),
        // Query group 1: capability-scoped IDL catalog
        q(DOMAIN_CONSOLE, OP_CONSOLE_HELP, 1),
        q(DOMAIN_IDL_REGISTRY, OP_IDL_SCHEMA_LIST, 1),
        q(DOMAIN_IDL_REGISTRY, OP_IDL_SCHEMA_INSPECT, 1),
        // Query group 2: authoritative storage & namespace
        q(DOMAIN_STORAGE, OP_STORAGE_DISK_LIST, 2),
        q(DOMAIN_STORAGE, OP_STORAGE_DISK_PARTITIONS, 2),
        q(DOMAIN_STORAGE, OP_STORAGE_POOL_INSPECT, 2),
        q(DOMAIN_STORAGE, OP_STORAGE_GROWTH_QUERY, 2),
        q(DOMAIN_STORAGE, OP_STORAGE_CACHE_PLAN, 2),
        q(DOMAIN_STORAGE, OP_STORAGE_LIST, 2),
        q(DOMAIN_STORAGE, OP_STORAGE_STAT, 2),
        q(DOMAIN_STORAGE, OP_STORAGE_READ, 2),
        q(DOMAIN_NS, OP_NS_STAT, 2),
        // Query group 3: live process table, clustered services & rescue diagnostics
        q(DOMAIN_PROCMGR, OP_PROCMGR_INSPECT, 3),
        q(DOMAIN_PROCMGR, OP_PROCMGR_SVC_LIST, 3),
        q(DOMAIN_RESCUE, OP_RESCUE_DIAG, 3),
        // Query group 4: hardware inventory & ACPI firmware
        q(DOMAIN_DEVMGR, OP_DEVMGR_PROBE, 4),
        q(DOMAIN_DEVMGR, OP_DEVMGR_TREE, 4),
        q(DOMAIN_FIRMWARE, OP_FW_TELEMETRY_READ, 4),
        // Query group 5: session & desktop supervision status
        q(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_STATUS, 5),
        // Query group 6: extended zero-mock production queries
        q(DOMAIN_GOV, OP_GOV_SETTINGS_GET, 6),
        q(DOMAIN_GOV, OP_GOV_AUDIT_TAIL, 6),
        q(DOMAIN_GOV, OP_GOV_APPROVAL_LIST, 6),
        q(DOMAIN_GOV, OP_GOV_NOTIFY_LIST, 6),
        q(DOMAIN_GOV, OP_GOV_DIAG_LOG, 6),
        q(DOMAIN_DEVMGR, OP_DEVMGR_DRV_LIST, 6),
        q(DOMAIN_DEVMGR, OP_DEVMGR_DEV_INSPECT, 6),
        q(DOMAIN_INPUT, OP_INPUT_DEVICE_STAT, 6),
        q(DOMAIN_COMPOSITOR, OP_COMPOSITOR_DISPLAY_INFO, 6),
        q(DOMAIN_PROCMGR, OP_PROCMGR_PROC_INSPECT, 6),
        // Query group 7: authoritative ISO-UTC clock & offline timezone authority
        q(DOMAIN_TIME, OP_TIME_NOW, 7),
        q(DOMAIN_TIME, OP_TIME_STATUS, 7),
        // Query group 8: virtual mouse cursor status & config DAG conflict ledger
        q(DOMAIN_COMPOSITOR, OP_COMPOSITOR_CURSOR_STATUS, 8),
        q(DOMAIN_COMPOSITOR, OP_COMPOSITOR_CURSOR_CONFLICTS, 8),
        // T0/T1 service handlers
        h(DOMAIN_STORAGE, OP_STORAGE_MOUNT, 0),
        h(DOMAIN_STORAGE, OP_STORAGE_UNMOUNT, 0),
        h(DOMAIN_NS, OP_NS_WORKSPACE_ACTIVATE, 1),
        h(DOMAIN_STORAGE, OP_STORAGE_SNAPSHOT, 2),
        h(DOMAIN_STORAGE, OP_STORAGE_COLLECTION_CREATE, 3),
        h(DOMAIN_STORAGE, OP_STORAGE_DELETE, 3),
        h(DOMAIN_STORAGE, OP_STORAGE_RENAME, 3),
        h(DOMAIN_STORAGE, OP_STORAGE_WRITE_NEW_VERSION, 3),
        h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_FOCUS_SWITCH, 4),
        h(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LAUNCH_CONSOLE, 5),
        h(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_CLOSE_CLIENT, 5),
        h(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LEAVE_DESKTOP, 5),
        h(DOMAIN_PROCMGR, OP_PROCMGR_SESSION_ENTER_DESKTOP, 5),
        h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_BAR, 5),
        h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_CONFIG, 5),
        h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_MENU, 5),
        h(DOMAIN_GOV, OP_GOV_SETTINGS_SET, 6),
        h(DOMAIN_GOV, OP_GOV_SETTINGS_APPEARANCE, 6),
        h(DOMAIN_GOV, OP_GOV_SETTINGS_UX, 6),
        h(DOMAIN_GOV, OP_GOV_SETTINGS_RESET, 6),
        h(DOMAIN_DEVMGR, OP_DEVMGR_BIND, 6),
        h(DOMAIN_DEVMGR, OP_DEVMGR_QUARANTINE, 6),
        h(DOMAIN_PROCMGR, OP_PROCMGR_PROC_TERMINATE, 6),
        h(DOMAIN_PROCMGR, OP_PROCMGR_SCHED_POLICY, 6),
        h(DOMAIN_GOV, OP_GOV_APPROVAL_DECIDE, 6),
        h(DOMAIN_GOV, OP_GOV_NOTIFY_DISMISS, 6),
        h(DOMAIN_TIME, OP_TIME_TZ_SET, 7),
        h(DOMAIN_TIME, OP_TIME_CALIBRATE, 7),
        h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_CURSOR_SIZE, 8),
        h(DOMAIN_COMPOSITOR, OP_COMPOSITOR_CURSOR_CONFIG, 8),
        // Post-approval T2 action executors
        t2(DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT, 0),
        t2(DOMAIN_STORAGE, OP_STORAGE_DISK_FORMAT, 1),
    ];

    const fn binding_kind_for(dom: u16, op: u32) -> Option<RouteDispatchKind> {
        let mut i = 0usize;
        while i < CORE_ROUTE_BINDINGS.len() {
            let b = CORE_ROUTE_BINDINGS[i];
            if b.domain == dom && b.op == op {
                return Some(b.kind);
            }
            i += 1;
        }
        None
    }

    /// Compile-time SSOT invariants:
    /// 1. Zero duplicate `(domain, op)` entries in `CORE_ROUTE_BINDINGS`.
    /// 2. Every non-local core IDL contract in `CORE_DOMAIN_SERVICES` has a binding.
    /// 3. Every T2 contract binds specifically to `RouteDispatchKind::T2Executor(_)`.
    const _: () = {
        let mut a = 0usize;
        while a < CORE_ROUTE_BINDINGS.len() {
            let mut b = a + 1;
            while b < CORE_ROUTE_BINDINGS.len() {
                assert!(
                    !(CORE_ROUTE_BINDINGS[a].domain == CORE_ROUTE_BINDINGS[b].domain
                        && CORE_ROUTE_BINDINGS[a].op == CORE_ROUTE_BINDINGS[b].op),
                    "duplicate (domain, op) in CORE_ROUTE_BINDINGS"
                );
                b += 1;
            }
            a += 1;
        }
        let mut si = 0usize;
        while si < os_svc_bus::CORE_DOMAIN_SERVICES.len() {
            let svc = os_svc_bus::CORE_DOMAIN_SERVICES[si];
            let mut oi = 0usize;
            while oi < svc.ops_len() {
                let (dom, op, flags) = svc.op_route_meta(oi);
                if (flags & IDL_CONTRACT_LOCAL_RING2) == 0 {
                    let kind = binding_kind_for(dom, op);
                    assert!(kind.is_some(), "unrouted core IDL operation");
                    if (flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0 {
                        assert!(
                            matches!(kind, Some(RouteDispatchKind::T2Executor(_))),
                            "T2 core IDL op missing registered T2 executor"
                        );
                    }
                }
                oi += 1;
            }
            si += 1;
        }
    };

    /// Register core query provider routes into `QueryProviderRegistry` from `CORE_ROUTE_BINDINGS`.
    pub fn register_core_query_routes<const CAP: usize>(
        qreg: &mut QueryProviderRegistry<CAP>,
    ) -> Result<(), KernelErrorCode> {
        for b in CORE_ROUTE_BINDINGS {
            if let RouteDispatchKind::QueryGroup(idx) = b.kind {
                let _ = qreg.register(b.domain, b.op, usize::from(idx))?;
            }
        }
        Ok(())
    }

    /// Register core T0/T1 service handler route indices from `CORE_ROUTE_BINDINGS`.
    pub fn register_core_handler_routes<const CAP: usize>(
        hreg: &mut ServiceHandlerRegistry<CAP>,
    ) -> Result<(), KernelErrorCode> {
        for b in CORE_ROUTE_BINDINGS {
            if let RouteDispatchKind::Handler(idx) = b.kind {
                let _ = hreg.register(b.domain, b.op, usize::from(idx))?;
            }
        }
        Ok(())
    }

    /// Register core post-approval T2 action executor route indices from `CORE_ROUTE_BINDINGS`.
    pub fn register_core_t2_routes<const CAP: usize>(
        t2reg: &mut T2ActionExecutorRegistry<CAP>,
    ) -> Result<(), KernelErrorCode> {
        for b in CORE_ROUTE_BINDINGS {
            if let RouteDispatchKind::T2Executor(idx) = b.kind {
                let _ = t2reg.register(b.domain, b.op, usize::from(idx))?;
            }
        }
        Ok(())
    }

    /// Read-only query provider projecting capability-scoped IDL contracts (`idl.list`, `idl.inspect`).
    pub struct IdlCatalogQueryProvider<'a, const CAP: usize> {
        pub registry: &'a IdlSchemaRegistry<CAP>,
    }

    impl<const CAP: usize> QueryProviderPort for IdlCatalogQueryProvider<'_, CAP> {
        fn domain_id(&self) -> u16 {
            DOMAIN_IDL_REGISTRY
        }

        #[cfg_attr(target_os = "none", inline(never))]
        fn query(
            &self,
            ctx: &QueryContext<'_>,
            out: &mut IdlResultTable,
        ) -> Result<bool, KernelErrorCode> {
            if matches!(ctx.operation_id, OP_CONSOLE_HELP | OP_IDL_SCHEMA_LIST) {
                os_svc_bus::build_scoped_idl_list_table_into(
                    self.registry,
                    ctx.peer.session_max_tier,
                    ctx.peer.session_rights_mask,
                    out,
                );
                return Ok(true);
            }
            if ctx.operation_id != OP_IDL_SCHEMA_INSPECT {
                return Ok(false);
            }
            let verb = crate::boot::services::read_req_str(ctx.wire_args, 1)?;
            let c = self
                .registry
                .lookup_by_name(verb)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            if c.required_tier > ctx.peer.session_max_tier
                || (ctx.peer.session_rights_mask & c.required_cap_rights) != c.required_cap_rights
            {
                return Err(KernelErrorCode::PermissionDenied);
            }
            out.reset_with_packed_columns(
                b"IDL CONTRACT (idl.inspect)",
                b"FIELD\x14VALUE\x1cSCOPE\x0e",
            );
            let mut sha_buf = [0u8; 32];
            let sp =
                crate::boot::services::write_hex_bytes(&mut sha_buf, 0, &c.schema_sha256[..12]);
            let mut rbuf = [0u8; 24];
            let rp = copy_ascii_at(&mut rbuf, 0, "d");
            let rp = write_u64_dec(&mut rbuf, rp, u64::from(c.domain_id));
            let rp = copy_ascii_at(&mut rbuf, rp, ":0x");
            let rp = write_hex32_upper(&mut rbuf, rp, c.operation_id);
            use crate::providers::telemetry::{
                DOM_GOV, DOM_IDL, dom1, push_kv_hex32_packed, push_kv_row, push_kv_text_packed,
                push_kv_u64_packed,
            };
            push_kv_text_packed(
                out,
                dom1(DOM_IDL),
                "verb|route_id|schema_sha256",
                &[
                    c.name_str(),
                    str_from_fixed(&rbuf, rp),
                    str_from_fixed(&sha_buf, sp),
                ],
            );
            push_kv_u64_packed(
                out,
                dom1(DOM_IDL),
                "tier|contract_version",
                &[u64::from(c.required_tier), u64::from(c.contract_version)],
            );
            push_kv_hex32_packed(out, dom1(DOM_GOV), "effect_mask", &[c.effect_mask.bits()]);
            for ps in c.active_params() {
                let mut pk = [0u8; 32];
                let kp = copy_ascii_at(&mut pk, 0, "--");
                let kp = copy_ascii_at(&mut pk, kp, ps.name_str());
                let req = if (ps.param_flags & IDL_PARAM_REQUIRED) != 0 {
                    "required"
                } else {
                    "optional"
                };
                push_kv_row(
                    out,
                    str_from_fixed(&pk, kp),
                    os_abi::idl::IdlCell::from_str_trunc(ps.prim_type.type_label()),
                    req,
                );
            }
            Ok(true)
        }
    }
}
