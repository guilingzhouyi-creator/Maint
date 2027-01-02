//! Pure zero-heap, zero-unsafe Ring 1 System Session & Desktop/Console Lifecycle FSM
//! (`SystemSessionController`, `#![no_std]`, `#![forbid(unsafe_code)]`, `.bss`-safe).
//!
//! Enforces strict separation between:
//! - `DesktopSession`: resident Ring 2 `DESKTOP.ELF` (`UserSession`) + 0..=2 on-demand `CONSOLE.ELF` windows
//! - `SystemConsoleOnly`: standalone fullscreen `CONSOLE.ELF` (fallback when Desktop exits, NEVER halts OS)
//! - `SelfcheckDirect`: legacy CI deterministic single-console mode
//! - `Halting`: explicit Layer 2 T2-approved `power.halt`.

use os_abi::display_scale::{CANVAS_RATIO_DEFAULT_PERMILLE, CANVAS_RATIO_MIN_PERMILLE};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::{
    SESSION_FLAG_BOTTOM_BAR_VISIBLE, SESSION_FLAG_COMPACT_AGENT_OUTPUT,
    SESSION_FLAG_CONSOLE_FULLSCREEN, SESSION_FLAG_DESKTOP_ALIVE, SESSION_FLAG_DEV_PROFILE_ACTIVE,
    SESSION_FLAG_QUICK_MENU_OPEN, SessionModeKind,
};
use os_abi::ports::SessionLifecyclePort;
use os_abi::session_mux::{
    ConsoleLaunchMode, TERMINAL_TAB_FLAG_ACTIVE, TERMINAL_TAB_FLAG_ALIVE,
    TERMINAL_TAB_FLAG_WINDOWED, TerminalSessionMuxMode, TerminalTabDescriptor, TerminalTabMuxState,
};

pub use crate::session_config::DesktopShellConfig;

/// Maximum concurrent Ring 2 console windows tracked by Ring 1 session controller.
pub const MAX_SESSION_CONSOLES: usize = 2;

/// Active Ring 2 client slot descriptor managed by `SystemSessionController`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LiveClientSlot {
    pub active: bool,
    pub is_desktop: bool,
    pub is_windowed: bool,
    pub slot_idx: u16,
    pub pid: u16,
    pub generation: u32,
    pub surface_id: u32,
}

impl LiveClientSlot {
    pub const EMPTY: Self = Self {
        active: false,
        is_desktop: false,
        is_windowed: false,
        slot_idx: 0,
        pid: 0,
        generation: 0,
        surface_id: 0,
    };
}

/// Action directive returned by [`SystemSessionController::on_client_exited`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionExitDirective {
    /// Unknown/already reaped PID — no-op.
    Noop,
    /// A windowed Console exited while Desktop remains alive: reap ONLY that console and refocus Desktop.
    ReapConsoleKeepDesktop {
        slot_idx: u16,
        pid: u16,
        generation: u32,
        desktop_slot: u16,
        desktop_pid: u16,
    },
    /// Desktop exited: cascade-terminate & reap child consoles + Desktop, then spawn fullscreen System Console.
    CascadeDesktopToSystemConsole {
        desktop_slot: u16,
        desktop_pid: u16,
        desktop_gen: u32,
        child_slots: [(u16, u16, u32); MAX_SESSION_CONSOLES],
        child_count: u8,
    },
    /// Standalone System Console exited cleanly without `power.halt`: reap & respawn clean System Console.
    RespawnSystemConsole {
        old_slot: u16,
        old_pid: u16,
        old_gen: u32,
    },
    /// Legacy CI self-check completed.
    SelfcheckComplete {
        old_slot: u16,
        old_pid: u16,
        old_gen: u32,
    },
}

/// Authoritative Ring 1 decision for a windowed terminal launch request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleLaunchPlan {
    /// Focus an already-running windowed terminal without spawning or reclaiming.
    FocusExisting(LiveClientSlot),
    /// Atomically terminate + reclaim `old` and seamlessly replace it in `target_idx`.
    ReplaceExisting {
        old: LiveClientSlot,
        target_idx: usize,
    },
    /// No replacement needed: spawn a fresh terminal in free `target_idx`.
    SpawnFresh { target_idx: usize },
    /// Fail-closed rejection (desktop offline, re-entrant launch mutex, or tab quota full).
    Reject(KernelErrorCode),
}

/// Authoritative Ring 1 session supervision controller (all-zero `.bss` safe via `ZERO`).
#[derive(Debug, Clone)]
pub struct SystemSessionController {
    pub mode: u8,
    pub mux_mode: u8,
    pub active_console_idx: u8,
    pub launch_in_progress: bool,
    pub quick_menu_open: bool,
    pub config: DesktopShellConfig,
    pub desktop: LiveClientSlot,
    pub consoles: [LiveClientSlot; MAX_SESSION_CONSOLES],
    pub focused_pid: u16,
    pub next_surface_id: u32,
    pub spawns_total: u32,
    pub reaps_total: u32,
    pub pages_reclaimed_total: u64,
}

impl Default for SystemSessionController {
    fn default() -> Self {
        Self::ZERO
    }
}

impl SystemSessionController {
    pub const ZERO: Self = Self {
        mode: 0,
        mux_mode: TerminalSessionMuxMode::ReplaceInPlace as u8,
        active_console_idx: 0,
        launch_in_progress: false,
        quick_menu_open: false,
        config: DesktopShellConfig::ZERO,
        desktop: LiveClientSlot::EMPTY,
        consoles: [LiveClientSlot::EMPTY; MAX_SESSION_CONSOLES],
        focused_pid: 0,
        next_surface_id: 0,
        spawns_total: 0,
        reaps_total: 0,
        pages_reclaimed_total: 0,
    };

    /// Initialize session state at `SYSD.ELF` boot.
    pub fn init_boot(
        &mut self,
        desktop_mode: bool,
        selfcheck: bool,
        init_slot: u16,
        init_pid: u16,
    ) {
        self.config = DesktopShellConfig::DEFAULT;
        self.mux_mode = TerminalSessionMuxMode::ReplaceInPlace as u8;
        self.active_console_idx = 0;
        self.launch_in_progress = false;
        self.quick_menu_open = false;
        self.desktop = LiveClientSlot::EMPTY;
        self.consoles = [LiveClientSlot::EMPTY; MAX_SESSION_CONSOLES];
        self.next_surface_id = 2;
        self.focused_pid = init_pid;
        let init_slot_rec = LiveClientSlot {
            active: true,
            is_desktop: !selfcheck && desktop_mode,
            is_windowed: false,
            slot_idx: init_slot,
            pid: init_pid,
            generation: 1,
            surface_id: 1,
        };
        if selfcheck {
            self.mode = SessionModeKind::SelfcheckDirect as u8;
            self.consoles[0] = init_slot_rec;
        } else if desktop_mode {
            // Desktop-first boot: 0 pre-launched console instances!
            self.mode = SessionModeKind::DesktopSession as u8;
            self.desktop = init_slot_rec;
        } else {
            self.mode = SessionModeKind::SystemConsoleOnly as u8;
            self.consoles[0] = init_slot_rec;
        }
    }

    #[inline]
    #[must_use]
    pub const fn mode_kind(&self) -> SessionModeKind {
        SessionModeKind::from_u8(self.mode)
    }

    #[must_use]
    pub const fn desktop_alive(&self) -> bool {
        self.desktop.active && self.desktop.pid != 0
    }
    #[must_use]
    pub const fn active_console_count(&self) -> u8 {
        let (mut n, mut i) = (0u8, 0usize);
        while i < MAX_SESSION_CONSOLES {
            n += self.consoles[i].active as u8;
            i += 1;
        }
        n
    }
    #[must_use]
    pub fn first_active_console(&self) -> Option<LiveClientSlot> {
        self.consoles.iter().copied().find(|c| c.active)
    }

    /// Return the currently focused/active console slot, falling back to the first active slot.
    #[must_use]
    pub fn active_console(&self) -> Option<LiveClientSlot> {
        self.active_console_with_idx().map(|(_, c)| c)
    }

    #[inline]
    #[must_use]
    pub const fn mux_mode_enum(&self) -> TerminalSessionMuxMode {
        match TerminalSessionMuxMode::from_u8(self.mux_mode) {
            Some(m) => m,
            None => TerminalSessionMuxMode::ReplaceInPlace,
        }
    }

    /// Pure Ring 1 state machine arbitrating single-window mutex, atomic replace, focus-or-launch,
    /// and future `MultiTabMux` slot allocation with zero side effects.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn plan_console_launch(&self, req_mode: ConsoleLaunchMode) -> ConsoleLaunchPlan {
        if !self.desktop_alive() {
            return ConsoleLaunchPlan::Reject(KernelErrorCode::InvalidRequest);
        }
        if self.launch_in_progress {
            return ConsoleLaunchPlan::Reject(KernelErrorCode::Busy);
        }
        let mm = self.mux_mode_enum();
        if req_mode == ConsoleLaunchMode::NewTab && mm != TerminalSessionMuxMode::MultiTabMux {
            return ConsoleLaunchPlan::Reject(KernelErrorCode::InvalidRequest);
        }
        let active = self.active_console_with_idx();
        let want_focus = req_mode == ConsoleLaunchMode::FocusOrLaunch
            || mm == TerminalSessionMuxMode::SingleExclusive;
        let want_new_tab =
            mm == TerminalSessionMuxMode::MultiTabMux && req_mode == ConsoleLaunchMode::NewTab;
        if let Some((target_idx, old)) = active
            && !want_new_tab
        {
            return if want_focus {
                ConsoleLaunchPlan::FocusExisting(old)
            } else {
                ConsoleLaunchPlan::ReplaceExisting { old, target_idx }
            };
        }
        match self.find_free_console_slot() {
            Ok(target_idx) => ConsoleLaunchPlan::SpawnFresh { target_idx },
            Err(e) => ConsoleLaunchPlan::Reject(e),
        }
    }

    pub fn active_console_with_idx(&self) -> Option<(usize, LiveClientSlot)> {
        let idx = usize::from(self.active_console_idx);
        if idx < MAX_SESSION_CONSOLES && self.consoles[idx].active {
            return Some((idx, self.consoles[idx]));
        }
        let mut i = 0usize;
        while i < MAX_SESSION_CONSOLES {
            if self.consoles[i].active {
                return Some((i, self.consoles[i]));
            }
            i += 1;
        }
        None
    }

    /// Clear a console table slot immediately after synchronous terminate + reap during replace.
    pub fn clear_console_slot(&mut self, idx: usize) {
        if idx < MAX_SESSION_CONSOLES && self.consoles[idx].active {
            self.consoles[idx] = LiveClientSlot::EMPTY;
            self.reaps_total = self.reaps_total.wrapping_add(1);
        }
    }

    /// Export Ring 1 authoritative tab-multiplexer snapshot for future multi-tab UI consumption.
    #[must_use]
    pub fn export_tab_mux_state(&self) -> TerminalTabMuxState<4> {
        let mut out = TerminalTabMuxState::ZERO;
        out.mode = self.mux_mode;
        out.active_idx = self.active_console_idx;
        out.mux_epoch = self.spawns_total.wrapping_add(self.reaps_total).max(1);
        let mut i = 0usize;
        while i < MAX_SESSION_CONSOLES {
            let c = self.consoles[i];
            if c.active {
                let mut desc = TerminalTabDescriptor::EMPTY;
                desc.tab_id = (i as u16) + 1;
                desc.owner_pid = c.pid;
                desc.slot_idx = c.slot_idx;
                desc.instance_gen = c.generation;
                desc.surface_id = c.surface_id;
                desc.flags = TERMINAL_TAB_FLAG_ALIVE
                    | if c.is_windowed {
                        TERMINAL_TAB_FLAG_WINDOWED
                    } else {
                        0
                    }
                    | if c.pid == self.focused_pid {
                        TERMINAL_TAB_FLAG_ACTIVE
                    } else {
                        0
                    };
                desc.set_title("terminal");
                let _ = out.set_tab(i, desc);
            }
            i += 1;
        }
        out
    }
    pub fn find_client_by_pid(&self, pid: u16) -> Option<LiveClientSlot> {
        if self.desktop.active && self.desktop.pid == pid {
            return Some(self.desktop);
        }
        let mut i = 0usize;
        while i < MAX_SESSION_CONSOLES {
            let c = self.consoles[i];
            if c.active && c.pid == pid {
                return Some(c);
            }
            i += 1;
        }
        None
    }
    #[must_use]
    pub fn parent_pid_of(&self, pid: u16) -> u16 {
        match self.find_client_by_pid(pid) {
            Some(c) if c.is_windowed && self.desktop.active => self.desktop.pid,
            Some(_) => 1,
            None => 0,
        }
    }
    #[must_use]
    pub fn find_orphan_console(&self) -> Option<(u16, u16)> {
        (!self.desktop_alive())
            .then(|| {
                self.consoles
                    .iter()
                    .find(|c| c.active && c.is_windowed)
                    .map(|c| (c.slot_idx, c.pid))
            })
            .flatten()
    }

    #[must_use]
    pub const fn pack_domain_b_mirror(&self) -> (u32, u32, u32, u32, u32) {
        let mut flags = 0u8;
        if self.desktop_alive() {
            flags |= SESSION_FLAG_DESKTOP_ALIVE;
        }
        if self.config.bottom_bar_visible {
            flags |= SESSION_FLAG_BOTTOM_BAR_VISIBLE;
        }
        if !self.desktop_alive() && self.active_console_count() > 0 {
            flags |= SESSION_FLAG_CONSOLE_FULLSCREEN;
        }
        if self.quick_menu_open {
            flags |= SESSION_FLAG_QUICK_MENU_OPEN;
        }
        if self.config.dev_profile_active {
            flags |= SESSION_FLAG_DEV_PROFILE_ACTIVE;
        }
        if self.config.compact_agent_output {
            flags |= SESSION_FLAG_COMPACT_AGENT_OUTPUT;
        }
        let session_lo = (self.mode as u32)
            | ((flags as u32) << 8)
            | ((self.config.menu_hotkey_mode as u32) << 16)
            | ((self.active_console_count() as u32) << 24);
        let desktop_pid = if self.desktop.active {
            self.desktop.pid
        } else {
            0
        };
        let session_pids = (self.focused_pid as u32) | ((desktop_pid as u32) << 16);
        let scale_lo = (self.config.canvas_ratio_permille as u32)
            | ((self.config.window_w_permille as u32) << 16);
        let scale_hi =
            (self.config.window_h_permille as u32) | ((self.config.ui_scale_x100 as u32) << 16);
        let hk = if self.desktop_alive() {
            self.config.hotkey_enable_mask()
        } else {
            0
        };
        (hk, session_lo, session_pids, scale_lo, scale_hi)
    }

    pub fn find_free_console_slot(&self) -> Result<usize, KernelErrorCode> {
        self.consoles
            .iter()
            .position(|c| !c.active)
            .ok_or(KernelErrorCode::QuotaExceeded)
    }

    /// Record a freshly spawned Console instance and focus it.
    pub fn record_console_spawned(
        &mut self,
        idx: usize,
        slot_idx: u16,
        pid: u16,
        generation: u32,
        windowed: bool,
    ) -> u32 {
        let sid = self.next_surface_id.max(2);
        self.next_surface_id = sid.wrapping_add(1);
        if idx < MAX_SESSION_CONSOLES {
            self.consoles[idx] = LiveClientSlot {
                active: true,
                is_desktop: false,
                is_windowed: windowed,
                slot_idx,
                pid,
                generation,
                surface_id: sid,
            };
            self.active_console_idx = idx as u8;
        }
        self.quick_menu_open = false;
        self.focused_pid = pid;
        self.spawns_total = self.spawns_total.wrapping_add(1);
        sid
    }

    /// Record a freshly spawned Desktop Shell instance and enter `DesktopSession`.
    pub fn record_desktop_spawned(&mut self, slot_idx: u16, pid: u16, generation: u32) -> u32 {
        let sid = self.next_surface_id.max(2);
        self.next_surface_id = sid.wrapping_add(1);
        self.mode = SessionModeKind::DesktopSession as u8;
        self.desktop = LiveClientSlot {
            active: true,
            is_desktop: true,
            is_windowed: false,
            slot_idx,
            pid,
            generation,
            surface_id: sid,
        };
        self.quick_menu_open = false;
        self.focused_pid = pid;
        self.spawns_total = self.spawns_total.wrapping_add(1);
        sid
    }

    /// Update desktop bottom bar visibility (only valid while Desktop is alive).
    pub fn set_bottom_bar_visible(&mut self, visible: bool) -> Result<(), KernelErrorCode> {
        if !self.desktop_alive() {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.config.bottom_bar_visible = visible;
        Ok(())
    }

    /// Update desktop canvas occupancy ratio (`500..=1000‰`) and/or quick-menu hotkey (`0=Super+X, 1=Alt+X`).
    pub fn update_desktop_config(
        &mut self,
        canvas_ratio_permille: Option<u16>,
        menu_hotkey_mode: Option<u8>,
    ) -> Result<(), KernelErrorCode> {
        if !self.desktop_alive() {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if let Some(r) = canvas_ratio_permille {
            if !(CANVAS_RATIO_MIN_PERMILLE..=CANVAS_RATIO_DEFAULT_PERMILLE).contains(&r) {
                return Err(KernelErrorCode::InvalidField);
            }
            self.config.canvas_ratio_permille = r;
        }
        if let Some(m) = menu_hotkey_mode {
            if m > 1 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.config.menu_hotkey_mode = m;
        }
        Ok(())
    }

    /// Process a Ring 2 client exit/termination and emit the deterministic supervision directive.
    pub fn on_client_exited(&mut self, pid: u16) -> SessionExitDirective {
        if self.desktop.active && self.desktop.pid == pid {
            let d = self.desktop;
            self.desktop = LiveClientSlot::EMPTY;
            self.quick_menu_open = false;
            let mut children = [(0u16, 0u16, 0u32); MAX_SESSION_CONSOLES];
            let mut n = 0usize;
            for c in &mut self.consoles {
                if c.active {
                    children[n] = (c.slot_idx, c.pid, c.generation);
                    n += 1;
                    *c = LiveClientSlot::EMPTY;
                }
            }
            self.mode = SessionModeKind::SystemConsoleOnly as u8;
            self.focused_pid = 0;
            self.reaps_total = self.reaps_total.wrapping_add(1 + n as u32);
            return SessionExitDirective::CascadeDesktopToSystemConsole {
                desktop_slot: d.slot_idx,
                desktop_pid: d.pid,
                desktop_gen: d.generation,
                child_slots: children,
                child_count: n as u8,
            };
        }
        for c in &mut self.consoles {
            if c.active && c.pid == pid {
                let dead = *c;
                *c = LiveClientSlot::EMPTY;
                self.reaps_total = self.reaps_total.wrapping_add(1);
                if self.mode_kind() == SessionModeKind::SelfcheckDirect {
                    self.focused_pid = 0;
                    return SessionExitDirective::SelfcheckComplete {
                        old_slot: dead.slot_idx,
                        old_pid: dead.pid,
                        old_gen: dead.generation,
                    };
                }
                if self.desktop.active {
                    self.focused_pid = self.desktop.pid;
                    return SessionExitDirective::ReapConsoleKeepDesktop {
                        slot_idx: dead.slot_idx,
                        pid: dead.pid,
                        generation: dead.generation,
                        desktop_slot: self.desktop.slot_idx,
                        desktop_pid: self.desktop.pid,
                    };
                }
                self.focused_pid = 0;
                return SessionExitDirective::RespawnSystemConsole {
                    old_slot: dead.slot_idx,
                    old_pid: dead.pid,
                    old_gen: dead.generation,
                };
            }
        }
        SessionExitDirective::Noop
    }

    pub fn record_pages_reclaimed(&mut self, pages: u64) {
        self.pages_reclaimed_total = self.pages_reclaimed_total.wrapping_add(pages);
    }
}

impl SessionLifecyclePort for SystemSessionController {
    fn active_mode(&self) -> SessionModeKind {
        self.mode_kind()
    }
    fn desktop_alive(&self) -> bool {
        self.desktop_alive()
    }
    fn active_console_count(&self) -> u8 {
        self.active_console_count()
    }
    fn request_mode_transition(&mut self, target: SessionModeKind) -> Result<u32, KernelErrorCode> {
        match target {
            SessionModeKind::DesktopSession if !self.desktop_alive() => {
                self.mode = SessionModeKind::DesktopSession as u8;
                Ok(self.spawns_total.saturating_add(1))
            }
            SessionModeKind::SystemConsoleOnly if self.desktop_alive() => {
                self.mode = SessionModeKind::SystemConsoleOnly as u8;
                Ok(self.reaps_total.saturating_add(1))
            }
            SessionModeKind::Halting => {
                self.mode = SessionModeKind::Halting as u8;
                Ok(self.reaps_total)
            }
            _ => Err(KernelErrorCode::InvalidRequest),
        }
    }
    fn on_instance_exit(
        &mut self,
        pid: u16,
        _gen: u32,
        _reason: u16,
    ) -> Result<(), KernelErrorCode> {
        match self.on_client_exited(pid) {
            SessionExitDirective::Noop => Err(KernelErrorCode::ResourceNotFound),
            _ => Ok(()),
        }
    }
}

// ── Consolidated Submodule: `session_activation_types` ─────────────────────────────────────
/// Pure data types for zero-heap Ring 1 on-demand session service activation
/// (`os-svc-procmgr`, `#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).
pub(super) mod session_activation_types {
    use os_abi::operation_abi::ProcessRealm;

    /// Request flags for on-demand session service activation.
    pub const ACT_FLAG_ALLOW_SHARED: u16 = 1 << 0;
    pub const ACT_FLAG_PREVIEW_ONLY: u16 = 1 << 1;
    /// Forbidden privilege escalation flag (foreground input/focus/approval channel).
    pub const ACT_FLAG_PRIVILEGED_UI: u16 = 1 << 2;

    /// Strict session-scoped service instance lifecycle FSM (`Absent -> Starting -> Ready -> Closing -> Reaped`).
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum SessionInstanceState {
        #[default]
        Absent = 0,
        Starting = 1,
        Ready = 2,
        Closing = 3,
        Reaped = 4,
        Quarantined = 5,
    }

    /// Key #1: Create-request deduplication key (decoupled from instance key and business effect key).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct CreateReqDedupKey {
        pub caller_channel_gen: u32,
        pub req_seq: u32,
        pub canonical_args_hash: u64,
    }

    /// Key #2: Semantic process-instance identity (full field equality; never hash-only collision).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct SessionInstanceKey {
        pub service_id: u32,
        pub image_sha256_prefix: u64,
        pub session_gen: u32,
        pub workspace_gen: u32,
        pub scope_hash: u64,
        pub policy_epoch: u32,
        /// Owner app instance ID when private; authorized shared group ID when `ALLOW_SHARED`.
        pub isolation_owner_or_group: u32,
        pub shared: bool,
    }

    /// Input specification for one bounded on-demand activation request.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ActivationRequest {
        pub dedup: CreateReqDedupKey,
        pub instance_key: SessionInstanceKey,
        pub target_realm: ProcessRealm,
        pub principal_id: u32,
        pub allowed_ops_mask: u64,
        pub lease_ttl_ticks: u64,
        pub idle_ttl_ticks: u64,
        pub common_budget_pages: u32,
        pub flags: u16,
        pub now_tick: u64,
    }

    /// Compact lease handle returned on activation/ready promotion (`16 B`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct SessionLeaseHandle {
        pub lease_slot: u16,
        pub instance_slot: u16,
        pub lease_gen: u32,
        pub instance_gen: u32,
    }

    /// Outcome of `request_activation`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ActivationOutcome {
        PreviewEligible {
            would_reuse: bool,
        },
        WaiterQueued {
            instance_slot: u16,
            instance_gen: u32,
            waiter_slot: u16,
            deduplicated: bool,
        },
        LeaseIssued {
            lease: SessionLeaseHandle,
            reused_instance: bool,
            deduplicated: bool,
        },
    }

    /// Per-instance record in `SessionActivationTable`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SessionInstanceRecord {
        pub state: SessionInstanceState,
        pub key: SessionInstanceKey,
        pub instance_gen: u32,
        pub idle_gen: u32,
        pub idle_deadline_tick: u64,
        pub idle_ttl_ticks: u64,
        pub active_leases: u16,
        pub inflight_calls: u16,
        pub waiter_count: u16,
    }

    impl SessionInstanceRecord {
        pub(crate) const EMPTY: Self = Self {
            state: SessionInstanceState::Absent,
            key: SessionInstanceKey {
                service_id: 0,
                image_sha256_prefix: 0,
                session_gen: 0,
                workspace_gen: 0,
                scope_hash: 0,
                policy_epoch: 0,
                isolation_owner_or_group: 0,
                shared: false,
            },
            instance_gen: 0,
            idle_gen: 0,
            idle_deadline_tick: 0,
            idle_ttl_ticks: 0,
            active_leases: 0,
            inflight_calls: 0,
            waiter_count: 0,
        };
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct ActivationWaiter {
        pub active: bool,
        pub instance_slot: u16,
        pub instance_gen: u32,
        pub dedup: CreateReqDedupKey,
        pub principal_id: u32,
        pub allowed_ops_mask: u64,
        pub lease_ttl_ticks: u64,
    }

    impl ActivationWaiter {
        pub(crate) const EMPTY: Self = Self {
            active: false,
            instance_slot: 0,
            instance_gen: 0,
            dedup: CreateReqDedupKey {
                caller_channel_gen: 0,
                req_seq: 0,
                canonical_args_hash: 0,
            },
            principal_id: 0,
            allowed_ops_mask: 0,
            lease_ttl_ticks: 0,
        };
    }

    /// Bound per-client service lease record (isolated from Ring 0 raw pointers & system channels).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SessionLeaseRecord {
        pub active: bool,
        pub lease_gen: u32,
        pub instance_slot: u16,
        pub instance_gen: u32,
        pub dedup: CreateReqDedupKey,
        pub principal_id: u32,
        pub allowed_ops_mask: u64,
        pub expires_tick: u64,
    }

    impl SessionLeaseRecord {
        pub(crate) const EMPTY: Self = Self {
            active: false,
            lease_gen: 0,
            instance_slot: 0,
            instance_gen: 0,
            dedup: CreateReqDedupKey {
                caller_channel_gen: 0,
                req_seq: 0,
                canonical_args_hash: 0,
            },
            principal_id: 0,
            allowed_ops_mask: 0,
            expires_tick: 0,
        };
    }
}
