//! Live Windows 11 tests for P4 PnP watcher, PCW clock sampler, and 24H2 disk counters.

use maint_win32::{
    DiskInterfaceWatcher, PcwCpuFreqSampler, process_disk_counters_24h2_supported,
    query_process_disk_counters_24h2,
};

#[test]
fn disk_interface_watcher_registers_and_drops_cleanly() {
    let watcher = DiskInterfaceWatcher::register();
    assert!(watcher.is_some(), "CM_Register_Notification should succeed");
    if let Some(w) = watcher {
        let _dirty = w.take_changed();
    }
}

#[test]
fn pcw_cpu_freq_sampler_collects_without_pdh() {
    let Some(mut sampler) = PcwCpuFreqSampler::open() else {
        return;
    };
    std::thread::sleep(std::time::Duration::from_millis(25));
    let mhz = sampler.sample_total_mhz();
    if let Some(v) = mhz {
        assert!((100..=15_000).contains(&v), "implausible MHz: {v}");
    }
}

#[test]
fn process_disk_counters_24h2_matches_build_capability() {
    let supported = process_disk_counters_24h2_supported();
    let res = query_process_disk_counters_24h2();
    if supported {
        assert!(res.is_some(), "expected 24H2+ disk counters snapshot");
        if let Some(rows) = res {
            assert!(!rows.is_empty(), "expected at least one process record");
        }
    } else {
        assert!(res.is_none());
    }
}
