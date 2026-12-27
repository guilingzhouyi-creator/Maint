//! Contract tests for `BlkDrvHostState` implementing `DriverHostPort`.

use os_abi::error::KernelErrorCode;
use os_abi::ports::{DRIVER_HOST_KIND_BLOCK, DriverHostPort, DriverHostState};
use os_blkdrv_bin::BlkDrvHostState;

#[test]
fn blkdrv_host_port_lifecycle_and_outcome_accounting() {
    let mut drv = BlkDrvHostState::ZERO;
    assert_eq!(drv.driver_kind(), DRIVER_HOST_KIND_BLOCK);
    assert_eq!(drv.step_once(), Err(KernelErrorCode::PermissionDenied));
    assert_eq!(drv.init_host(0), Err(KernelErrorCode::InvalidField));

    assert!(drv.init_host(7).is_ok());
    assert_eq!(drv.step_once(), Ok(0));
    assert_eq!(drv.record_outcome(Ok(())), 0);
    assert_ne!(drv.record_outcome(Err(KernelErrorCode::Busy)), 0);

    let d = drv.health_digest();
    assert_eq!(d.driver_kind, DRIVER_HOST_KIND_BLOCK);
    assert_eq!(d.state, DriverHostState::Ready as u8);
    assert_eq!(d.grant_epoch, 7);
    assert_eq!(d.ops_completed, 1);
    assert_eq!(d.fault_count, 1);
    assert_eq!(d.last_err_code, KernelErrorCode::Busy.as_u16());

    assert!(drv.quiesce_host().is_ok());
    assert_eq!(drv.health_digest().state, DriverHostState::Quiesced as u8);
}
