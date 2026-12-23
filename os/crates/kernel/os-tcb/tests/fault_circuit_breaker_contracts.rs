//! Wave P2 contract tests: unified cross-ring `CircuitBreakerCell` (64 B) and Ring 0
//! `FaultCircuitController` escalating faults to `RescueDiagnosticRecord` + `DualTierSystemLog`.

use os_abi::circuit_breaker::{CircuitBreakerPolicy, CircuitState};
use os_abi::rescue_diag::{RescueDiagClass, RescueLayer};
use os_abi::sys_log::DualTierSystemLog;
use os_tcb::runtime::fault_circuit::{FaultCircuitController, FaultDisposition};

#[test]
fn fault_circuit_controller_trips_recovers_and_permanently_quarantines() {
    let mut controller: FaultCircuitController<4> = FaultCircuitController::new_zero();
    let policy = CircuitBreakerPolicy {
        failure_threshold: 2,
        cooldown_base_ticks: 10,
        cooldown_max_ticks: 80,
        backoff_shift_max: 3,
        jitter_pct: 0,
        half_open_success_threshold: 1,
        quarantine_trip_limit: 2,
        success_reset_ticks: 200,
    };
    assert!(controller.set_slot_policy(2, policy).is_ok());

    let mut syslog: DualTierSystemLog<16, 8> = DualTierSystemLog::new_zero();

    // 1st fault: stays Closed (below threshold=2)
    let r1 = controller.on_subsystem_fault(
        2,
        RescueLayer::Driver,
        RescueDiagClass::DriverCrash,
        3,
        3,
        14,
        0x1000,
        100,
        7,
        &mut syslog,
    );
    assert!(matches!(
        r1.map(|rep| rep.disposition),
        Ok(FaultDisposition::ContinueInline {
            consecutive_failures: 1
        })
    ));
    assert!(controller.allow_dispatch(2, 100));

    // 2nd fault: trips Open with backoff=10 ticks (retry at 110)
    let r2 = controller.on_subsystem_fault(
        2,
        RescueLayer::Driver,
        RescueDiagClass::DriverCrash,
        3,
        3,
        14,
        0x1000,
        100,
        7,
        &mut syslog,
    );
    assert!(matches!(
        r2.map(|rep| rep.disposition),
        Ok(FaultDisposition::DeferRestart {
            trip_count: 1,
            backoff_ticks: 10,
            retry_at_tick: 110
        })
    ));
    assert!(!controller.allow_dispatch(2, 105));
    // At tick=110 transitions Open -> HalfOpen and allows probe
    assert!(controller.allow_dispatch(2, 110));
    assert_eq!(
        controller.cell(2).map(|c| c.state()),
        Some(CircuitState::HalfOpen)
    );

    // Probe fault in HalfOpen hits quarantine_trip_limit=2 -> PermanentQuarantine!
    let r3 = controller.on_subsystem_fault(
        2,
        RescueLayer::Driver,
        RescueDiagClass::DriverCrash,
        3,
        3,
        14,
        0x1000,
        111,
        9,
        &mut syslog,
    );
    assert!(matches!(
        r3.map(|rep| rep.disposition),
        Ok(FaultDisposition::PermanentQuarantine { trip_count: 2 })
    ));
    assert!(!controller.allow_dispatch(2, 10_000));
    assert_eq!(controller.total_quarantines(), 1);
    assert!(syslog.stats().active_anomaly_count >= 1);

    // Operator rescue reset restores Closed state cleanly
    assert!(controller.operator_reset_slot(2, 10_001).is_ok());
    assert!(controller.allow_dispatch(2, 10_001));
}
