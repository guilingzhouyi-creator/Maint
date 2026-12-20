//! Unified 5-class open driver registration helpers and live `dev.tree` topology table export
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero hardcoded device rows).

use os_abi::device_abi::{
    BusEnumeratorPort, BusKind, DeviceLifecycleState, DriverClassId, DriverClassManagerPort,
    DriverMatchRuleV2,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlResultTableV2};

use crate::matcher::DriverMatchTable;
use crate::orchestrator::DriverOrchestrator;

#[must_use]
pub const fn lifecycle_state_label(state: DeviceLifecycleState) -> &'static str {
    match state {
        DeviceLifecycleState::Discovered => "DISCOVERED",
        DeviceLifecycleState::Matched => "MATCHED",
        DeviceLifecycleState::Admitted => "ADMITTED",
        DeviceLifecycleState::Binding => "BINDING",
        DeviceLifecycleState::Online => "ONLINE",
        DeviceLifecycleState::Degraded => "DEGRADED",
        DeviceLifecycleState::Quarantined => "QUARANTINED",
        DeviceLifecycleState::Detached => "DETACHED",
    }
}

/// Resolve display name dynamically from self-reporting [`BusEnumeratorPort`]s (zero hardcoded bus match).
#[must_use]
pub fn resolve_bus_label<'a>(bus: BusKind, enumerators: &[&'a dyn BusEnumeratorPort]) -> &'a str {
    for e in enumerators {
        if e.bus_kind() == bus {
            return e.display_name();
        }
    }
    "EXT-BUS"
}

/// Resolve display name dynamically from self-reporting [`DriverClassManagerPort`]s (zero hardcoded class match).
#[must_use]
pub fn resolve_class_label<'a>(
    class_id: DriverClassId,
    class_managers: &[&'a dyn DriverClassManagerPort],
) -> &'a str {
    for m in class_managers {
        if m.class_id() == class_id {
            return m.display_name();
        }
    }
    "EXT-CLS"
}

/// Export live device & bound driver topology from `DriverOrchestrator` using self-reported
/// bus/class display names (`IdlResultTableV2`, zero hardcoded bus or class match arms).
#[must_use]
pub fn export_device_tree_table<const N: usize>(
    orch: &DriverOrchestrator<N>,
    enumerators: &[&dyn BusEnumeratorPort],
    class_managers: &[&dyn DriverClassManagerPort],
) -> IdlResultTableV2 {
    let mut table = IdlResultTableV2::new("UNIFIED DEVICE MANAGER TOPOLOGY (dev.tree)");
    let _ = table.add_column(IdlColumnDescV2::new("UID", 5));
    let _ = table.add_column(IdlColumnDescV2::new("BUS", 10));
    let _ = table.add_column(IdlColumnDescV2::new("CLASS", 8));
    let _ = table.add_column(IdlColumnDescV2::new("STATE", 12));
    let _ = table.add_column(IdlColumnDescV2::new("VENDOR", 10));
    let _ = table.add_column(IdlColumnDescV2::new("FAULTS", 6));

    let mut mask = orch.occupied_mask();
    while mask != 0 {
        let idx = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if let Some(rec) = orch.record_by_slot(idx) {
            let class_lbl = rec
                .matched_rule
                .map(|r| resolve_class_label(DriverClassId(r.class_id), class_managers))
                .unwrap_or("UNBOUND");
            let row = [
                IdlCellV2::U64(u64::from(rec.device.device_uid)),
                IdlCellV2::text(resolve_bus_label(BusKind(rec.device.bus_kind), enumerators)),
                IdlCellV2::text(class_lbl),
                IdlCellV2::text(lifecycle_state_label(rec.state)),
                IdlCellV2::Hex32(u32::from(rec.device.vendor_id)),
                IdlCellV2::U64(u64::from(rec.fault_count)),
            ];
            if table.push_row(&row).is_err() {
                break;
            }
        }
    }
    table
}

/// Register a batch of open declarative `DriverMatchRuleV2` slices across all 5+ driver classes.
pub fn register_class_rules_batch<const CAP: usize>(
    table: &mut DriverMatchTable<CAP>,
    rule_sets: &[&[DriverMatchRuleV2]],
) -> Result<usize, KernelErrorCode> {
    let mut registered = 0usize;
    for rules in rule_sets {
        for &rule in *rules {
            table.register_rule(rule)?;
            registered += 1;
        }
    }
    Ok(registered)
}
