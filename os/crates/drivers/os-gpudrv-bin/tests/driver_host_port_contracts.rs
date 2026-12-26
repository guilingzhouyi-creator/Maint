//! Contract tests for `GpuDrvHostState` implementing `DriverHostPort`.

use os_abi::error::KernelErrorCode;
use os_abi::ports::{DRIVER_HOST_KIND_GPU, DriverHostPort, DriverHostState};
use os_gpudrv_bin::GpuDrvHostState;

#[test]
fn gpudrv_host_port_lifecycle_and_health_digest() {
    let mut drv = GpuDrvHostState::ZERO;
    assert_eq!(drv.driver_kind(), DRIVER_HOST_KIND_GPU);
    assert_eq!(drv.step_once(), Err(KernelErrorCode::PermissionDenied));
    assert_eq!(drv.init_host(0), Err(KernelErrorCode::InvalidField));

    assert!(drv.init_host(5).is_ok());
    assert_eq!(drv.step_once(), Ok(0));
    drv.frames_flushed = 120;
    drv.tdr_resets = 1;

    let d = drv.health_digest();
    assert_eq!(d.driver_kind, DRIVER_HOST_KIND_GPU);
    assert_eq!(d.state, DriverHostState::Ready as u8);
    assert_eq!(d.grant_epoch, 5);
    assert_eq!(d.ops_completed, 120);
    assert_eq!(d.fault_count, 1);

    assert!(drv.quiesce_host().is_ok());
    assert_eq!(drv.health_digest().state, DriverHostState::Quiesced as u8);
}
