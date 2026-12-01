#[allow(dead_code)]
#[path = "../../maint-core/benches/support/common.rs"]
mod common;

use common::BenchRunner;
use maint_win32::memory_pdh::{
    query_os_memory_quick, query_power_and_idle_status, snapshot_processes, PdhSampler,
};

fn main() {
    let mut runner = BenchRunner::new("maint-win32");

    runner.run_batched("query_os_memory_quick", 5, 30, 10, || {
        query_os_memory_quick()
            .map(|m| (m.handle_count, m.process_count))
            .unwrap_or((0, 0))
    });

    runner.run_batched("query_power_and_idle_status", 5, 30, 20, || {
        let p = query_power_and_idle_status();
        (p.on_ac_power, p.user_idle_sec, p.foreground_fullscreen)
    });

    runner.run("snapshot_processes_nt", 3, 20, || {
        snapshot_processes(false).len()
    });

    if let Ok(sampler) = PdhSampler::open_system_monitor(true) {
        let _ = sampler.collect();
        std::thread::sleep(std::time::Duration::from_millis(25));
        runner.run("pdh_sampler_collect_once", 3, 20, || {
            sampler
                .collect()
                .map(|s| (s.avail_bytes, s.gpu_dedicated_bytes))
                .unwrap_or((0.0, 0))
        });
    }
}
