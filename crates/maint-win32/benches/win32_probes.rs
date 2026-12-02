#[allow(dead_code)]
#[path = "../../maint-core/benches/support/common.rs"]
mod common;

use common::BenchRunner;
use maint_win32::filesystem_ntfs::{get_dir_stats_fast, get_dir_stats_kernel, KernelDirScanOpts};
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

    if let Ok(td) = tempfile::tempdir() {
        let base_file = td.path().join("seed.bin");
        let _ = std::fs::write(&base_file, vec![0x42u8; 4096]);
        for i in 0..200usize {
            let p = td.path().join(format!("item_{i:03}.bin"));
            if i % 5 == 0 {
                let _ = std::fs::hard_link(&base_file, &p);
            } else {
                let _ = std::fs::write(&p, vec![0x11u8; 2048]);
            }
        }
        runner.run("findfirst_dir_stats_200_files", 3, 20, || {
            get_dir_stats_fast(td.path(), true).physical_bytes
        });
        runner.run("kernel_dir_stats_200_files_dedup", 3, 20, || {
            get_dir_stats_kernel(
                td.path(),
                KernelDirScanOpts {
                    compute_physical: true,
                    probe_wof_physical: false,
                    dedup_hardlinks: true,
                    max_tracked_file_ids: 1024,
                },
            )
            .physical_bytes
        });
    }

    let wide_names: Vec<Vec<u16>> = (0..1000usize)
        .map(|i| {
            format!("AntigravityWorkerDaemon_{i:04}.EXE")
                .encode_utf16()
                .collect()
        })
        .collect();
    runner.run("simd_utf16_ascii_lower_1k", 5, 30, || {
        let mut tot = 0usize;
        for w in &wide_names {
            let (orig, low) = maint_win32::utf16_decode_with_lower(w);
            tot += orig.len() + low.len();
        }
        tot
    });
}
