//! Standardized 6-stage Ring 1 Device Discovery & Driver Manager Loop (`DevMgrLoop`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, bounded per-tick discovery & lifecycle progression).

use os_abi::constants::SVC_MAX_DEVMGR_PROBES;
use os_abi::device_abi::{
    BusEnumeratorPort, DeviceAdmissionPort, DeviceLifecycleState, DriverClassId,
    DriverClassManagerPort,
};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{HeartbeatFrame, ProcControlPort};

use crate::composite::{CompositeBindTable, ResolvedComposite};
use crate::matcher::DriverMatchTable;
use crate::orchestrator::DriverOrchestrator;
use crate::orchestrator_types::ClassManagerRegistry;
use crate::prober::DeviceProber;

/// Telemetry report produced by one bounded 6-stage `DevMgrLoop` tick (`M0..=M5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DevMgrTickReport {
    pub ticks_executed: u64,
    pub discovered: usize,
    pub hot_unplugged: usize,
    pub bindings_started: usize,
    pub brought_online: usize,
    pub composites_resolved: usize,
    pub quarantined: usize,
    pub rebinds_triggered: usize,
    pub should_park: bool,
}

/// Ring 1 Device Discovery & Extensible Driver Lifecycle Loop (`M0..=M5`).
#[derive(Debug, Clone, Copy, Default)]
pub struct DevMgrLoop {
    ticks_executed: u64,
    last_composite_epoch: u64,
}

impl DevMgrLoop {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ticks_executed: 0,
            last_composite_epoch: 0,
        }
    }

    #[must_use]
    pub const fn ticks_executed(&self) -> u64 {
        self.ticks_executed
    }

    /// Record one live Ring 1 watchdog supervisor heartbeat tick.
    pub fn record_watchdog_tick(&mut self) {
        self.ticks_executed = self.ticks_executed.saturating_add(1);
    }

    /// Execute Stages `M0..=M5` across pluggable buses, declarative rules, governance admission,
    /// open `ClassManagerRegistry`, `CompositeBindTable`, heartbeats, and `ProcControlPort`.
    // ALLOW_REASON: zero-copy orchestrator tick borrows independent Ring 1 subsystems without alloc.
    #[allow(clippy::too_many_arguments)]
    pub fn step_tick<
        const MAX_DEVS: usize,
        const RULES: usize,
        const CLASSES: usize,
        const COMP: usize,
        A: DeviceAdmissionPort,
        C: ProcControlPort,
    >(
        &mut self,
        prober: &mut DeviceProber<MAX_DEVS>,
        orch: &mut DriverOrchestrator<MAX_DEVS>,
        rules: &DriverMatchTable<RULES>,
        enumerators: &mut [&mut dyn BusEnumeratorPort],
        class_managers: &mut [&mut dyn DriverClassManagerPort],
        class_registry: Option<&ClassManagerRegistry<CLASSES>>,
        composites: Option<&CompositeBindTable<COMP>>,
        gov: &mut A,
        proc_ctrl: &mut C,
        driver_heartbeats: &[HeartbeatFrame],
        rebind_uids: &[u32],
    ) -> Result<DevMgrTickReport, KernelErrorCode> {
        self.ticks_executed = self.ticks_executed.saturating_add(1);
        let mut rep = DevMgrTickReport {
            ticks_executed: self.ticks_executed,
            ..DevMgrTickReport::default()
        };

        // M0: Poll all dynamically registered BusEnumeratorPort backends for arrivals & removals.
        for bus in enumerators.iter_mut() {
            let delta = prober.probe_bus(*bus)?;
            for &uid in &delta.added_uids[..delta.added_count] {
                if let Some(desc) = prober.get(uid).copied()
                    && orch.on_discovered_verified(desc).is_ok()
                {
                    rep.discovered += 1;
                }
            }
            for &uid in &delta.removed_uids[..delta.removed_count] {
                if orch.on_hot_unplug(uid, class_managers, proc_ctrl).is_ok() {
                    rep.hot_unplugged += 1;
                }
            }
        }

        // M1: Promote Binding devices to Online ONLY upon verified first driver heartbeat.
        for hb in driver_heartbeats.iter().take(SVC_MAX_DEVMGR_PROBES) {
            if let Ok(n) = orch.on_driver_heartbeat(hb) {
                rep.brought_online += n;
            }
        }

        // M2: Evaluate DFv2 composite specs ONLY when topology changed (0 stack copy on idle ticks).
        if let Some(comp_tbl) = composites
            && comp_tbl.spec_count() > 0
            && orch.topology_epoch() != self.last_composite_epoch
        {
            self.last_composite_epoch = orch.topology_epoch();
            let mut devs = [os_abi::device_abi::DeviceDesc::empty(); MAX_DEVS];
            let mut dev_n = 0usize;
            let mut mask = orch.occupied_mask();
            while mask != 0 && dev_n < MAX_DEVS {
                let s = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if let Some(r) = orch.record_by_slot(s) {
                    devs[dev_n] = r.device;
                    dev_n += 1;
                }
            }
            let mut resolved = [ResolvedComposite {
                composite_id: 0,
                target_class_id: DriverClassId(0),
                parent_count: 0,
                parent_device_uids: [0; 4],
            }; 8];
            rep.composites_resolved = comp_tbl.evaluate_ready(&devs[..dev_n], rules, &mut resolved);
        }

        // M5 (rebind trigger from procmgr HalfOpen): transition Quarantined -> Matched.
        for &uid in rebind_uids.iter().take(SVC_MAX_DEVMGR_PROBES) {
            if orch.request_rebind(uid).is_ok() {
                rep.rebinds_triggered += 1;
            }
        }

        // M3..M4: Progress ONLY pending slots (`Discovered|Matched|Admitted`) in O(pending) bits!
        let mut scan = orch.pending_bind_mask();
        let mut budget = SVC_MAX_DEVMGR_PROBES;
        while scan != 0 && budget > 0 {
            let slot = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let Some(rec) = orch.record_by_slot(slot) else {
                continue;
            };
            if let Some(reg) = class_registry {
                let class_id = rec
                    .matched_rule
                    .map(|r| DriverClassId(r.class_id))
                    .or_else(|| {
                        rules
                            .match_device(&rec.device)
                            .map(|m| DriverClassId(m.rule.class_id))
                    });
                let Some(cid) = class_id else {
                    continue;
                };
                if reg.get(cid).is_none() {
                    continue;
                }
            }
            budget -= 1;
            let next =
                orch.drive_slot_toward_online(slot, rules, gov, class_managers, proc_ctrl)?;
            if next == DeviceLifecycleState::Binding {
                rep.bindings_started += 1;
            } else if next == DeviceLifecycleState::Online {
                rep.brought_online += 1;
            } else if next == DeviceLifecycleState::Quarantined {
                rep.quarantined += 1;
            }
        }

        rep.should_park = rep.discovered == 0
            && rep.hot_unplugged == 0
            && rep.bindings_started == 0
            && rep.brought_online == 0
            && rep.quarantined == 0
            && rep.rebinds_triggered == 0;
        Ok(rep)
    }
}
