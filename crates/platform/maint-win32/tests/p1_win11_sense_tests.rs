#![cfg(windows)]

use maint_primitives::{ProcessPowerState, StorageDriverSafety};
use maint_win32::{
    DEFAULT_ALLOWED_NVME_DRIVERS, DEFAULT_ALLOWED_TEMP_DRIVERS, query_basic_process_roster,
    query_drive_driver_safety, query_gpu_power_states, query_host_perception_snapshot,
    query_hybrid_cpu_topology, query_physical_drive_controller_service,
    query_process_image_path_no_handle, query_process_is_frozen, query_process_power_state,
    query_qpc_uses_invariant_tsc, query_windows_build,
};

#[test]
fn windows_build_and_qpc_probe_succeed() {
    let build = query_windows_build();
    assert!(
        build.is_some_and(|b| b >= 19045),
        "expected Win10/11 build >= 19045, got {build:?}"
    );
    let qpc = query_qpc_uses_invariant_tsc();
    assert!(qpc.is_some(), "expected QPC info class 124 to succeed");
}

#[test]
fn self_process_perception_apis_are_consistent() {
    let pid = std::process::id();
    let img = query_process_image_path_no_handle(pid);
    assert!(
        img.as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().ends_with(".exe")),
        "unexpected image path: {img:?}"
    );
    assert_eq!(query_process_is_frozen(pid), Some(false));
    let pwr = query_process_power_state(pid);
    assert_ne!(pwr, ProcessPowerState::Unknown);

    let topo = query_hybrid_cpu_topology();
    assert!(topo.total_cores >= 1 && topo.logical_procs >= topo.total_cores);
}

#[test]
fn basic_process_roster_contains_current_pid_when_supported() {
    if let Some(roster) = query_basic_process_roster() {
        let pid = std::process::id();
        assert!(
            roster.iter().any(|e| e.pid == pid),
            "current pid {pid} missing from SystemBasicProcessInformation roster"
        );
    }
}

#[test]
fn storage_safety_and_gpu_power_probes_run_safely() {
    let _svc = query_physical_drive_controller_service(0);
    let empty_safety = query_drive_driver_safety(0, &[]);
    assert_ne!(empty_safety, StorageDriverSafety::Allowed);

    let _gpus = query_gpu_power_states();
    let snap =
        query_host_perception_snapshot(DEFAULT_ALLOWED_NVME_DRIVERS, DEFAULT_ALLOWED_TEMP_DRIVERS);
    assert!(snap.os_build.is_some());
    assert!(snap.cpu_topology.total_cores >= 1);
}
