#![cfg(windows)]

use maint_core::{NetworkProbeAndConfigPort, PortOutcome};
use maint_win32::pal_ports::Win32NetworkProbePort;

#[test]
fn native_traffic_snapshot_survives_repeated_table_release() {
    // Counters can be zero or reset when an interface is removed.
    // The test only requires a valid snapshot, without generating traffic.
    for _ in 0..4 {
        let sample = Win32NetworkProbePort.query_network_traffic();
        assert!(matches!(sample, PortOutcome::Ok(_)), "{sample:?}");
    }
}
