//! Contract tests for open `PlatformOpId(pub u16)` and unified `DriverHostPort` in `os-drv-platform`.

use os_abi::driver_loop::{
    DriverControlCmd, DriverDomainLoop, DriverHostPort, DriverLoopState, DriverTickBudget,
};
use os_abi::error::KernelErrorCode;
use os_drv_platform::{FirmwarePlatformReq, PlatformDriverHost, PlatformOpId};

#[test]
fn w4a_platform_host_accepts_open_external_op_and_unified_driver_host_port() {
    let ext_op = PlatformOpId(PlatformOpId::EXT_BASE + 7);
    assert!(ext_op.is_valid());
    assert!(ext_op.is_extension());
    assert!(!PlatformOpId(0).is_valid());

    let mut host = PlatformDriverHost::<8>::new(85_000, 4096);
    let mut lp = DriverDomainLoop::new(1001, 1, DriverTickBudget::default());
    assert_eq!(lp.arm_and_start(), Ok(()));

    assert_eq!(
        host.enqueue_req(FirmwarePlatformReq {
            revocation_epoch: 1,
            op: PlatformOpId::READ_THERMAL_TELEMETRY,
            sample_value: 72_000,
            payload_bytes: 0,
        }),
        Ok(())
    );
    assert_eq!(
        host.enqueue_req(FirmwarePlatformReq {
            revocation_epoch: 1,
            op: ext_op,
            sample_value: 42,
            payload_bytes: 256,
        }),
        Ok(())
    );
    assert_eq!(
        host.enqueue_req(FirmwarePlatformReq {
            revocation_epoch: 1,
            op: PlatformOpId(0),
            sample_value: 0,
            payload_bytes: 0,
        }),
        Err(KernelErrorCode::InvalidField)
    );

    let rep = lp.step_tick(&mut host, 1).ok();
    assert_eq!(rep.map(|r| r.sqes_accepted), Some(2));
    assert_eq!(host.telemetry_reads(), 1);
    assert_eq!(host.ext_ops_serviced(), 1);
    assert_eq!(host.health_snapshot().completed_total, 2);

    host.push_control(DriverControlCmd::HotUnplug);
    let rep2 = lp.step_tick(&mut host, 2).ok();
    assert_eq!(rep2.map(|r| r.state), Some(DriverLoopState::Stopped));
    assert!(host.health_snapshot().quarantined);
}
