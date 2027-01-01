//! Four-Domain Hierarchical Dynamic State Machine Coordinator (`os-svc-procmgr::hsm_runtime`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` `.data` all-zero `.bss` compatible).

use os_abi::error::KernelErrorCode;
use os_abi::hsm::{DynamicHsm, HsmDomainId, HsmStepOutcome};

pub use crate::hsm_specs::*;

/// Compact read-only 4-domain state projection packed for telemetry & Ring 0 sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HsmDomainSnapshot {
    pub session_state: u8,
    pub proc_state: u8,
    pub pointer_drv_state: u8,
    pub cursor_state: u8,
    pub gui_render_active: bool,
    pub pointer_armed: bool,
    pub cursor_visible: bool,
    pub session_epoch: u32,
    pub rejected_edges_total: u32,
}

/// Zero-heap, all-zero `.bss` 5-domain orthogonal HSM coordinator hosted by Ring 1 `SYSD.ELF`.
#[derive(Debug, Clone, Copy)]
pub struct GateOsHsmCoordinator {
    pub session: DynamicHsm<15, 32>,
    pub proc_sup: DynamicHsm<11, 16>,
    pub pointer_drv: DynamicHsm<6, 10>,
    pub cursor: DynamicHsm<7, 14>,
    pub power: DynamicHsm<7, 12>,
    pub latch_reconciles_total: u32,
    pub latch_fallback_reaps: u32,
    pub daemon_fault_reaps: u32,
    pub livelock_breaks: u32,
}

impl GateOsHsmCoordinator {
    pub const ZERO: Self = Self {
        session: DynamicHsm::ZERO,
        proc_sup: DynamicHsm::ZERO,
        pointer_drv: DynamicHsm::ZERO,
        cursor: DynamicHsm::ZERO,
        power: DynamicHsm::ZERO,
        latch_reconciles_total: 0,
        latch_fallback_reaps: 0,
        daemon_fault_reaps: 0,
        livelock_breaks: 0,
    };

    /// Initialize all five orthogonal HSM domains from zeroed `.bss`.
    pub fn init_runtime(&mut self, pointer_hw_present: bool) {
        self.session.init(
            HsmDomainId::SessionPresentation as u8,
            SESS_BOOTING,
            &SESSION_BASE_RULES,
        );
        self.proc_sup.init(
            HsmDomainId::ProcSupervision as u8,
            PROC_MONITOR_IDLE,
            &PROC_BASE_RULES,
        );
        self.pointer_drv.init(
            HsmDomainId::PeripheralDriver as u8,
            PTR_DRV_UNBOUND,
            &PTR_DRV_BASE_RULES,
        );
        self.cursor.init(
            HsmDomainId::CursorLifecycle as u8,
            CUR_DISABLED_NON_GUI,
            &CUR_BASE_RULES,
        );
        self.power.init(5, PWR_D0_ACTIVE, &PWR_BASE_RULES);
        self.latch_reconciles_total = 0;
        self.latch_fallback_reaps = 0;
        self.daemon_fault_reaps = 0;
        self.livelock_breaks = 0;
        if pointer_hw_present {
            let _ = self.admit_pointer_hardware();
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_gui_render_active(&self) -> bool {
        SESSION_HSM_TOPO.is_in(self.session.current, SESS_SUPER_GUI_RING2)
    }

    #[inline]
    #[must_use]
    pub const fn is_trusted_overlay_active(&self) -> bool {
        SESSION_HSM_TOPO.is_in(self.session.current, SESS_SUPER_TRUSTED_OVERLAY)
    }

    #[inline]
    #[must_use]
    pub const fn is_pointer_driver_armed(&self) -> bool {
        self.pointer_drv.current == PTR_DRV_ARMED_GUI_ACTIVE
    }

    /// True whenever interactive viewport scroll-wheel forwarding is permitted:
    /// both Ring 2 GUI (`SESS_SUPER_GUI_RING2`) and Fullscreen Console (`SESS_FULLSCREEN_CONSOLE`),
    /// strictly disabled during `TrustedTcbOverlay` (`T2` modal) and non-interactive states.
    #[inline]
    #[must_use]
    pub const fn is_viewport_scroll_active(&self) -> bool {
        !self.is_trusted_overlay_active()
            && (self.is_gui_render_active() || self.session.current == SESS_FULLSCREEN_CONSOLE)
    }

    /// True iff Domain 4 `CursorLifecycleHsm` permits Tier 6 virtual mouse cursor visibility
    /// (strictly `false` in `SESS_FULLSCREEN_CONSOLE` and during `TrustedTcbOverlay`).
    #[inline]
    #[must_use]
    pub const fn is_cursor_plane_visible(&self) -> bool {
        self.is_gui_render_active()
            && self.is_pointer_driver_armed()
            && self.cursor.current == CUR_VISIBLE_ACTIVE
    }

    /// Admit discovered `GuiPointer` hardware (`Unbound -> QuiescedNonGui`) and sync GUI gate.
    pub fn admit_pointer_hardware(&mut self) -> Result<HsmStepOutcome, KernelErrorCode> {
        let out = self
            .pointer_drv
            .dispatch(&PTR_DRV_HSM_TOPO, PTR_DRV_EV_ADMIT, 0)?;
        self.sync_cross_domain_guards();
        Ok(out)
    }

    /// Dispatch a Session & Presentation event and atomically cascade GUI gate transitions
    /// into Domain 3 (`PeripheralDriver::GuiPointer`) and Domain 4 (`CursorLifecycle`).
    pub fn dispatch_session(
        &mut self,
        event: u16,
        guards: u8,
    ) -> Result<HsmStepOutcome, KernelErrorCode> {
        let out = self.session.dispatch(&SESSION_HSM_TOPO, event, guards)?;
        self.sync_cross_domain_guards();
        Ok(out)
    }

    /// Dispatch a Process Supervision / Reap-Reconcile event.
    pub fn dispatch_proc(
        &mut self,
        event: u16,
        guards: u8,
    ) -> Result<HsmStepOutcome, KernelErrorCode> {
        self.proc_sup.dispatch(&PROC_HSM_TOPO, event, guards)
    }

    /// Dispatch a Virtual Mouse Cursor event with automatically derived GUI-armed guard.
    pub fn dispatch_cursor(
        &mut self,
        event: u16,
        virtual_mouse: bool,
        idle_hide_enabled: bool,
    ) -> Result<HsmStepOutcome, KernelErrorCode> {
        let mut g = 0u8;
        if self.is_gui_render_active() && self.is_pointer_driver_armed() {
            g |= CUR_GUARD_GUI_ARMED;
        }
        if virtual_mouse {
            g |= CUR_GUARD_VIRTUAL_MOUSE;
        }
        if idle_hide_enabled {
            g |= CUR_GUARD_IDLE_HIDE_ON;
        }
        self.cursor.dispatch(&CUR_HSM_TOPO, event, g)
    }

    /// Initialize only Domain 5 (`PowerTopologyHsm`) from zeroed `.bss`.
    pub fn init_power_only(&mut self) {
        self.power.init(5, PWR_D0_ACTIVE, &PWR_BASE_RULES);
    }

    /// Dispatch a Power & Topology transition event (leaf-first suspend, IOMMU+clock reverify wake).
    pub fn dispatch_power(
        &mut self,
        event: u16,
        guards: u8,
    ) -> Result<HsmStepOutcome, KernelErrorCode> {
        self.power.dispatch(&PWR_HSM_TOPO, event, guards)
    }

    #[inline]
    #[must_use]
    pub const fn power_state(&self) -> u8 {
        self.power.current
    }

    #[inline]
    #[must_use]
    pub const fn is_power_suspended(&self) -> bool {
        PWR_HSM_TOPO.is_in(self.power.current, PWR_SUPER_SUSPENDED)
    }

    /// Enforce strict cross-domain invariants whenever Domain 1 (`SessionPresentation`) changes.
    pub fn sync_cross_domain_guards(&mut self) {
        let gui_on = self.is_gui_render_active();
        let modal_on = self.is_trusted_overlay_active();
        let p_guards = u8::from(gui_on) * PTR_DRV_GUARD_GUI_ACTIVE;
        if gui_on {
            if self.pointer_drv.current == PTR_DRV_QUIESCED_NON_GUI {
                let _ =
                    self.pointer_drv
                        .dispatch(&PTR_DRV_HSM_TOPO, PTR_DRV_EV_GUI_ENTER, p_guards);
            }
            if self.is_pointer_driver_armed()
                && CUR_HSM_TOPO.is_in(self.cursor.current, CUR_SUPER_INACTIVE)
            {
                let _ = self
                    .cursor
                    .dispatch(&CUR_HSM_TOPO, CUR_EV_ENABLE_GUI, CUR_GUARD_GUI_ARMED);
            }
        } else {
            if self.pointer_drv.current == PTR_DRV_ARMED_GUI_ACTIVE {
                let _ = self
                    .pointer_drv
                    .dispatch(&PTR_DRV_HSM_TOPO, PTR_DRV_EV_GUI_EXIT, p_guards);
            }
            let (target_cur, cur_ev) = if modal_on {
                (CUR_SUPPRESSED_MODAL, CUR_EV_SUPPRESS_MODAL)
            } else {
                (CUR_DISABLED_NON_GUI, CUR_EV_DISABLE_NON_GUI)
            };
            if self.cursor.current != target_cur {
                let _ = self.cursor.dispatch(&CUR_HSM_TOPO, cur_ev, 0);
            }
        }
    }

    /// Build a compact immutable projection across all four orthogonal domains.
    #[must_use]
    pub const fn snapshot(&self) -> HsmDomainSnapshot {
        HsmDomainSnapshot {
            session_state: self.session.current,
            proc_state: self.proc_sup.current,
            pointer_drv_state: self.pointer_drv.current,
            cursor_state: self.cursor.current,
            gui_render_active: self.is_gui_render_active(),
            pointer_armed: self.is_pointer_driver_armed(),
            cursor_visible: self.cursor.current == CUR_VISIBLE_ACTIVE,
            session_epoch: self.session.epoch,
            rejected_edges_total: self
                .session
                .rejected_edges
                .saturating_add(self.proc_sup.rejected_edges)
                .saturating_add(self.pointer_drv.rejected_edges)
                .saturating_add(self.cursor.rejected_edges),
        }
    }

    /// Pack the four live domain state bytes into one `u32` (`sess | proc<<8 | ptr<<16 | cur<<24`).
    #[inline]
    #[must_use]
    pub const fn packed_states_u32(&self) -> u32 {
        (self.session.current as u32)
            | ((self.proc_sup.current as u32) << 8)
            | ((self.pointer_drv.current as u32) << 16)
            | ((self.cursor.current as u32) << 24)
    }
}
