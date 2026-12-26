//! Contract tests for `InputDrvHostState` implementing `DriverHostPort`.

use os_abi::error::KernelErrorCode;
use os_abi::ports::{DRIVER_HOST_KIND_INPUT, DriverHostPort, DriverHostState};
use os_inputdrv_bin::InputDrvHostState;

#[test]
fn inputdrv_host_port_lifecycle_and_health_digest() {
    let mut drv = InputDrvHostState::ZERO;
    assert_eq!(drv.driver_kind(), DRIVER_HOST_KIND_INPUT);
    assert_eq!(drv.step_once(), Err(KernelErrorCode::PermissionDenied));
    assert_eq!(drv.init_host(0), Err(KernelErrorCode::InvalidField));

    assert!(drv.init_host(3).is_ok());
    assert_eq!(drv.step_once(), Ok(0));
    drv.processed_events = 42;
    drv.malformed_drops = 2;

    let d = drv.health_digest();
    assert_eq!(d.driver_kind, DRIVER_HOST_KIND_INPUT);
    assert_eq!(d.state, DriverHostState::Ready as u8);
    assert_eq!(d.grant_epoch, 3);
    assert_eq!(d.ops_completed, 42);
    assert_eq!(d.fault_count, 2);

    assert!(drv.quiesce_host().is_ok());
    assert_eq!(drv.health_digest().state, DriverHostState::Quiesced as u8);
}
