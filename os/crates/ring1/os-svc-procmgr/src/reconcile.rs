//! Lifecycle reconciliation, heartbeat promotion, cascading DAG fault teardown, and Ring 0
//! upcall ingestion for [`SystemProcManager`].

use os_abi::bitset_pool::GenHandle;
use os_abi::codec::read_u32_le;
use os_abi::constants::{ABI_FAULT_MAGIC, ABI_VERSION, DOMAIN_PROCMGR};
use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrame;
use os_abi::procmgr_abi::{
    DomainTeardownHookPort, HeartbeatFrame, ProcControlPort, ProcExitNotify,
};
use os_abi::service_channel::{ServiceChannelDesc, ServiceState};
use os_abi::upcall_abi::{KernelUpcallEvent, KernelUpcallKind, UpcallRing};

use crate::manager::SystemProcManager;
use crate::unit_types::ManagedUnitState;
use os_abi::circuit_breaker::CircuitState;

/// Fault handling outcome including cascaded transitive dependent domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultHandleOutcome {
    pub slot: usize,
    pub exit_notify: Option<ProcExitNotify>,
    pub circuit_state: CircuitState,
    pub cascaded_dependents: usize,
    pub cascaded_domain_mask: u64,
}

impl<const N: usize> SystemProcManager<N> {
    fn quarantine_slot_after_teardown_failure(&mut self, slot: usize) {
        self.ready_mask &= !(1u64 << slot);
        self.hot_states[slot] = ServiceState::Quarantined;
        self.units[slot].service_state = ServiceState::Quarantined;
    }

    /// Spawn or restart `slot` via Ring 0 `ProcControlPort`.
    /// Transitions strictly to `ServiceState::Starting` and leaves `ready_mask` cleared until
    /// the spawned domain publishes its first validated [`HeartbeatFrame`].
    pub fn reconcile_spawn<C: ProcControlPort>(
        &mut self,
        slot: usize,
        ctrl: &mut C,
        channel: Option<ServiceChannelDesc>,
        now_tick: u64,
    ) -> Result<GenHandle, KernelErrorCode> {
        if slot >= N || (self.occupied_mask & (1u64 << slot)) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        if !self.dag.is_ready(slot, self.ready_mask) || !self.units[slot].circuit.allows_execution()
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if let Some(old) = self.units[slot].proc_handle {
            self.ready_mask &= !(1u64 << slot);
            if let Err(err) = ctrl.teardown_cascade(old, 0) {
                self.quarantine_slot_after_teardown_failure(slot);
                return Err(err);
            }
            self.units[slot].proc_handle = None;
            self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        }
        let req = self.units[slot].spawn_req;
        let handle = ctrl.spawn_process(&req)?;
        let effective_chan = channel.or(self.units[slot].bound_channel);
        let setup_res = if let Some(desc) = effective_chan {
            match ctrl.bind_channel(handle, &desc) {
                Ok(()) => {
                    self.units[slot].bound_channel = Some(desc);
                    self.step_to_starting(slot)
                }
                Err(err) => Err(err),
            }
        } else {
            self.step_to_starting(slot)
        };
        if let Err(err) = setup_res {
            if ctrl.teardown_cascade(handle, -1).is_err() {
                self.units[slot].proc_handle = Some(handle);
                self.quarantine_slot_after_teardown_failure(slot);
            } else {
                self.ready_mask &= !(1u64 << slot);
            }
            return Err(err);
        }
        let spawned_epoch = self.revocation_epoch as u32;
        let u = &mut self.units[slot];
        u.proc_handle = Some(handle);
        u.observed_generation = u.spec_generation;
        u.spawned_epoch = spawned_epoch;
        u.spawned_tick = now_tick;
        u.last_heartbeat_tick = now_tick;
        self.hot_last_hb[slot] = now_tick;
        self.ready_mask &= !(1u64 << slot);
        Ok(handle)
    }

    /// Orderly teardown for a slot marked via [`SystemProcManager::request_teardown`]:
    /// tears down the unit + its live dependents, removes it from the DAG, and notifies `hook`.
    pub fn reconcile_teardown<C: ProcControlPort, H: DomainTeardownHookPort>(
        &mut self,
        slot: usize,
        ctrl: &mut C,
        hook: &mut H,
    ) -> Result<Option<ProcExitNotify>, KernelErrorCode> {
        if slot >= N || (self.occupied_mask & (1u64 << slot)) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let domain_id = self.hot_domain_ids[slot];
        let _ = self.cascade_dependents(slot, ctrl, hook, 0);
        let notify = if let Some(ph) = self.units[slot].proc_handle {
            match ctrl.teardown_cascade(ph, 0) {
                Ok(n) => {
                    self.units[slot].proc_handle = None;
                    Some(n)
                }
                Err(err) => {
                    self.revocation_epoch = self.revocation_epoch.saturating_add(1);
                    hook.on_domain_faulted(domain_id);
                    self.quarantine_slot_after_teardown_failure(slot);
                    return Err(err);
                }
            }
        } else {
            None
        };
        match self.hot_states[slot] {
            ServiceState::Running | ServiceState::Degraded => {
                self.set_slot_state(slot, ServiceState::Draining)?;
                self.set_slot_state(slot, ServiceState::Stopped)?;
            }
            ServiceState::Starting | ServiceState::Draining => {
                self.set_slot_state(slot, ServiceState::Stopped)?;
            }
            ServiceState::Unregistered | ServiceState::Stopped | ServiceState::Quarantined => {}
        }
        let bit = 1u64 << slot;
        self.ready_mask &= !bit;
        self.teardown_mask &= !bit;
        self.occupied_mask &= !bit;
        self.hot_unit_ids[slot] = 0;
        self.hot_domain_ids[slot] = 0;
        self.hot_states[slot] = ServiceState::Unregistered;
        self.hot_last_hb[slot] = 0;
        self.units[slot] = ManagedUnitState::empty();
        let _ = self.dag.remove_node(slot);
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        hook.on_domain_faulted(domain_id);
        Ok(notify)
    }

    /// Record a validated `HeartbeatFrame`: advances healthy circuit breaker state and promotes
    /// `Starting` (or recovered `Degraded`) units to `ServiceState::Running` + `ready_mask`.
    pub fn ingest_heartbeat(&mut self, hb: &HeartbeatFrame) -> Result<usize, KernelErrorCode> {
        hb.validate()?;
        let slot = self
            .find_slot_by_domain(hb.domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if self.units[slot].proc_handle.is_none() {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if hb.revocation_epoch < self.units[slot].spawned_epoch
            || hb.tick < self.units[slot].spawned_tick
        {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let pol = self.units[slot].circuit_policy;
        self.units[slot].last_heartbeat_tick = hb.tick;
        self.hot_last_hb[slot] = hb.tick;
        if hb.error_streak == 0 {
            let _ = self.units[slot].circuit.record_success(hb.tick, &pol);
            if matches!(
                self.hot_states[slot],
                ServiceState::Starting | ServiceState::Degraded
            ) {
                self.set_slot_state(slot, ServiceState::Running)?;
                self.ready_mask |= 1u64 << slot;
            }
        }
        Ok(slot)
    }

    fn cascade_dependents<C: ProcControlPort, H: DomainTeardownHookPort>(
        &mut self,
        root_slot: usize,
        ctrl: &mut C,
        hook: &mut H,
        fault_code: i32,
    ) -> (usize, u64) {
        let mut visited = 1u64 << root_slot;
        let mut frontier = self.dag.direct_dependents(root_slot) & self.occupied_mask & !visited;
        let mut cascaded_mask = 0u64;
        let mut cascaded = 0usize;
        while frontier != 0 {
            let mut next_frontier = 0u64;
            let mut scan = frontier;
            while scan != 0 {
                let dep = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                let bit = 1u64 << dep;
                visited |= bit;
                cascaded_mask |= bit;
                self.ready_mask &= !bit;
                let teardown_failed = if let Some(ph) = self.units[dep].proc_handle {
                    if ctrl.teardown_cascade(ph, fault_code).is_ok() {
                        self.units[dep].proc_handle = None;
                        false
                    } else {
                        true
                    }
                } else {
                    false
                };
                if teardown_failed {
                    self.quarantine_slot_after_teardown_failure(dep);
                } else {
                    let next_st = match self.hot_states[dep] {
                        ServiceState::Running | ServiceState::Degraded => ServiceState::Degraded,
                        ServiceState::Starting | ServiceState::Draining => ServiceState::Stopped,
                        other => other,
                    };
                    let _ = self.set_slot_state(dep, next_st);
                }
                hook.on_domain_faulted(self.hot_domain_ids[dep]);
                cascaded += 1;
                next_frontier |= self.dag.direct_dependents(dep) & self.occupied_mask & !visited;
            }
            frontier = next_frontier;
        }
        (cascaded, cascaded_mask)
    }

    /// Handle a verified Ring 0 `FaultFrame`: trigger Ring 0 cascade teardown (incl. DMA/PASID),
    /// cascade-degrade/stop transitive DAG dependents, invoke `hook` for bus/plumber revocation,
    /// bump monotonic `revocation_epoch`, advance circuit breaker, and clear `ready_mask`.
    pub fn handle_fault<C: ProcControlPort, H: DomainTeardownHookPort>(
        &mut self,
        domain_id: u32,
        fault: &FaultFrame,
        ctrl: &mut C,
        hook: &mut H,
        now_tick: u64,
    ) -> Result<FaultHandleOutcome, KernelErrorCode> {
        fault.validate()?;
        let slot = self
            .find_slot_by_domain(domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        self.ready_mask &= !(1u64 << slot);
        let exit_code = -i32::from(fault.fault_code);
        let exit_notify = if let Some(ph) = self.units[slot].proc_handle {
            match ctrl.teardown_cascade(ph, exit_code) {
                Ok(n) => {
                    self.units[slot].proc_handle = None;
                    Some(n)
                }
                Err(err) => {
                    let _ = self.cascade_dependents(slot, ctrl, hook, exit_code);
                    hook.on_domain_faulted(domain_id);
                    self.revocation_epoch = self.revocation_epoch.saturating_add(1);
                    let pol = self.units[slot].circuit_policy;
                    let seed =
                        now_tick ^ (u64::from(domain_id) << 16) ^ u64::from(fault.fault_code);
                    let _ = self.units[slot].circuit.record_fault(
                        now_tick,
                        fault.fault_code,
                        seed,
                        &pol,
                    );
                    self.units[slot].last_fault_code = fault.fault_code;
                    self.units[slot].restart_count =
                        self.units[slot].restart_count.saturating_add(1);
                    self.quarantine_slot_after_teardown_failure(slot);
                    return Err(err);
                }
            }
        } else {
            None
        };
        let (cascaded_dependents, cascaded_domain_mask) =
            self.cascade_dependents(slot, ctrl, hook, exit_code);
        hook.on_domain_faulted(domain_id);
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        let pol = self.units[slot].circuit_policy;
        let seed = now_tick ^ (u64::from(domain_id) << 16) ^ u64::from(fault.fault_code);
        let _ = self.units[slot]
            .circuit
            .record_fault(now_tick, fault.fault_code, seed, &pol);
        let cstate = self.units[slot].circuit.state();
        let next_state = if cstate == CircuitState::Open {
            ServiceState::Quarantined
        } else {
            match self.hot_states[slot] {
                ServiceState::Running | ServiceState::Degraded => ServiceState::Degraded,
                ServiceState::Starting | ServiceState::Draining => ServiceState::Stopped,
                ServiceState::Quarantined => ServiceState::Quarantined,
                ServiceState::Unregistered | ServiceState::Stopped => self.hot_states[slot],
            }
        };
        self.set_slot_state(slot, next_state)?;
        let u = &mut self.units[slot];
        u.last_fault_code = fault.fault_code;
        u.restart_count = u.restart_count.saturating_add(1);
        Ok(FaultHandleOutcome {
            slot,
            exit_notify,
            circuit_state: cstate,
            cascaded_dependents,
            cascaded_domain_mask,
        })
    }

    /// Consume Ring 0 -> Ring 1 `ProcExited` / `DomainFault` upcall events directly from `UpcallRing`.
    pub fn ingest_upcalls<const CAP: usize, C: ProcControlPort, H: DomainTeardownHookPort>(
        &mut self,
        upcalls: &mut UpcallRing<CAP>,
        ctrl: &mut C,
        hook: &mut H,
        now_tick: u64,
    ) -> usize {
        let mut buf = [KernelUpcallEvent::empty(); 8];
        let kind_mask = KernelUpcallKind::ProcExited.bit() | KernelUpcallKind::DomainFault.bit();
        let n = upcalls.drain_for_domain(u32::from(DOMAIN_PROCMGR), kind_mask, &mut buf);
        let mut handled = 0usize;
        for ev in buf.iter().take(n) {
            if ev.validate().is_err() {
                continue;
            }
            let dom_id = ev.source_domain_id;
            let mut f = FaultFrame {
                magic: ABI_FAULT_MAGIC,
                abi_version: ABI_VERSION,
                fault_code: (ev.detail_code & 0xFFFF) as u16,
                faulting_tcb_id: ev.subject_id,
                reserved0: 0,
                flags: 0,
                faulting_badge: u64::from(dom_id),
                addr_or_detail_hash: ev.payload_word0,
                policy_epoch: u64::from(ev.epoch.max(1)),
                reserved1: [0; 20],
                crc32c: 0,
            };
            let wire = f.to_le_bytes();
            f.crc32c = read_u32_le(&wire, 60);
            if self.handle_fault(dom_id, &f, ctrl, hook, now_tick).is_ok() {
                handled += 1;
            }
        }
        handled
    }

    /// Explicitly transition a managed unit's lifecycle state validated by `SERVICE_FSM`.
    #[inline]
    pub fn transition_state(
        &mut self,
        slot: usize,
        to: ServiceState,
    ) -> Result<ServiceState, KernelErrorCode> {
        if slot >= N || (self.occupied_mask & (1u64 << slot)) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        self.set_slot_state(slot, to)?;
        if to == ServiceState::Running {
            self.ready_mask |= 1u64 << slot;
        } else {
            self.ready_mask &= !(1u64 << slot);
        }
        Ok(to)
    }

    /// O(live) hot-SoA heartbeat timeout scanner covering both `Running` and `Starting` units.
    #[inline]
    #[must_use]
    pub fn scan_liveness_timeouts(&self, now_tick: u64) -> u64 {
        let mut timed_out = 0u64;
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if matches!(
                self.hot_states[slot],
                ServiceState::Running | ServiceState::Starting
            ) && now_tick.saturating_sub(self.hot_last_hb[slot]) > self.hot_hb_timeout[slot]
            {
                timed_out |= 1u64 << slot;
            }
        }
        timed_out
    }
}

// ── Consolidated Submodule: `hsm_runtime` ─────────────────────────────────────
/// Four-Domain Hierarchical Dynamic State Machine Coordinator (`os-svc-procmgr::hsm_runtime`,
/// `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` `.data` all-zero `.bss` compatible).
pub mod hsm_runtime {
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
                    let _ = self.pointer_drv.dispatch(
                        &PTR_DRV_HSM_TOPO,
                        PTR_DRV_EV_GUI_ENTER,
                        p_guards,
                    );
                }
                if self.is_pointer_driver_armed()
                    && CUR_HSM_TOPO.is_in(self.cursor.current, CUR_SUPER_INACTIVE)
                {
                    let _ =
                        self.cursor
                            .dispatch(&CUR_HSM_TOPO, CUR_EV_ENABLE_GUI, CUR_GUARD_GUI_ARMED);
                }
            } else {
                if self.pointer_drv.current == PTR_DRV_ARMED_GUI_ACTIVE {
                    let _ =
                        self.pointer_drv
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
}

// ── Consolidated Submodule: `async_sched_types` ─────────────────────────────────────
/// Value types for Ring 1 cooperative async task scheduling (`#![no_std]`, zero heap).
pub(super) mod async_sched_types {
    use os_abi::async_abi::{AsyncEventKind, AsyncPriorityClass};

    /// Live Ring 1 cooperative async scheduler telemetry (zero hardcoded numbers).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct AsyncSchedStats {
        pub active_tasks: u16,
        pub ready_foreground: u16,
        pub ready_control: u16,
        pub ready_background: u16,
        pub waiting_io: u16,
        pub pending_cancels: u16,
        pub total_spawned: u64,
        pub total_completed: u64,
        pub total_cancelled: u64,
        pub total_failed: u64,
        pub sqe_batches_staged: u64,
        pub cqe_wakeups: u64,
    }

    /// Specification for spawning a Ring 1 cooperative async task.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AsyncTaskSpec {
        pub domain_id: u32,
        pub task_token: u64,
        pub priority: AsyncPriorityClass,
        pub budget_tokens: u32,
        pub dep_mask: u64,
        pub event_kind: AsyncEventKind,
        pub target_cap_slot: u32,
        pub target_cap_gen: u32,
        pub deadline_or_arg0: u64,
        pub arg2: u64,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct PendingCancel {
        pub(crate) domain_id: u32,
        pub(crate) cancel_epoch: u32,
        pub(crate) task_token: u64,
        pub(crate) event_kind: u16,
        pub(crate) slot_hint: u16,
    }

    impl PendingCancel {
        pub(crate) const EMPTY: Self = Self {
            domain_id: 0,
            cancel_epoch: 0,
            task_token: 0,
            event_kind: AsyncEventKind::TIMER_ARM.0,
            slot_hint: 0,
        };
    }
}
