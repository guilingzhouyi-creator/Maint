#[allow(dead_code)]
#[path = "../../maint-core/benches/support/common.rs"]
mod common;

use common::BenchRunner;
use maint_win32::filesystem_ntfs::{
    get_dir_stats_kernel, get_dir_stats_kernel_simple, get_dir_stats_parallel,
    walk_kernel_tree_dyn, walk_kernel_tree_with, DirVisitSink, KernelDirScanOpts, KernelEntryRef,
};
use maint_win32::memory_pdh::{
    query_os_memory_quick, query_power_and_idle_status, query_system_memory_lists,
    read_kuser_interrupt_time_ms, PdhSampler, ProcessTableSoA,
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

    let mut soa_reuse = ProcessTableSoA::with_capacity(384);
    runner.run("snapshot_processes_soa", 3, 20, || {
        soa_reuse.refresh_from_kernel();
        soa_reuse.len()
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
        runner.run("kernel_dir_stats_single_thread", 3, 20, || {
            get_dir_stats_kernel_simple(td.path(), true).physical_bytes
        });
        runner.run("kernel_dir_stats_200_files_dedup", 3, 20, || {
            get_dir_stats_kernel(
                td.path(),
                KernelDirScanOpts {
                    compute_physical: true,
                    probe_wof_physical: false,
                    dedup_hardlinks: true,
                    max_tracked_file_ids: 1024,
                    max_depth: None,
                },
            )
            .physical_bytes
        });

        let sub_a = td.path().join("deep_a").join("lvl2");
        let sub_b = td.path().join("deep_b").join("lvl2");
        let _ = std::fs::create_dir_all(&sub_a);
        let _ = std::fs::create_dir_all(&sub_b);
        for i in 0..40usize {
            let _ = std::fs::write(sub_a.join(format!("f_{i}.bin")), vec![0x22u8; 1024]);
            let _ = std::fs::write(sub_b.join(format!("g_{i}.bin")), vec![0x33u8; 1024]);
        }
        runner.run("worksteal_dir_stats_deep_tree", 3, 20, || {
            get_dir_stats_parallel(td.path(), true).physical_bytes
        });
        struct BenchCountingSink(std::sync::atomic::AtomicU64);
        impl DirVisitSink for BenchCountingSink {
            type Local = u64;
            fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                *local = local.saturating_add(entry.physical_bytes);
            }
            fn merge(&self, locals: Vec<Self::Local>) {
                let tot: u64 = locals.into_iter().sum();
                self.0.fetch_add(tot, std::sync::atomic::Ordering::Relaxed);
            }
        }
        runner.run("kernel_walk_dir_visit_sink", 3, 20, || {
            let sink = BenchCountingSink(std::sync::atomic::AtomicU64::new(0));
            walk_kernel_tree_with(
                td.path(),
                KernelDirScanOpts {
                    compute_physical: true,
                    probe_wof_physical: false,
                    dedup_hardlinks: true,
                    max_tracked_file_ids: 1024,
                    max_depth: None,
                },
                0,
                false,
                &sink,
            );
            sink.0.load(std::sync::atomic::Ordering::Relaxed)
        });
        runner.run("kernel_walk_dir_visit_dyn", 3, 20, || {
            let total = std::sync::atomic::AtomicU64::new(0);
            walk_kernel_tree_dyn(
                td.path(),
                KernelDirScanOpts {
                    compute_physical: true,
                    probe_wof_physical: false,
                    dedup_hardlinks: true,
                    max_tracked_file_ids: 1024,
                    max_depth: None,
                },
                0,
                false,
                &|_| true,
                &|entry| {
                    total.fetch_add(entry.physical_bytes, std::sync::atomic::Ordering::Relaxed);
                },
            );
            total.load(std::sync::atomic::Ordering::Relaxed)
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

    runner.run("simd_utf16_stack_lower_1k", 10, 40, || {
        let mut raw = [0u8; 64];
        let mut low = [0u8; 64];
        let mut tot = 0usize;
        for w in &wide_names {
            if let Some(n) = maint_win32::utf16_ascii_lower_to_stack(w, &mut raw, &mut low) {
                tot += n;
            }
        }
        tot
    });

    runner.run_batched("kuser_interrupt_time_read_1k", 10, 40, 1000, || {
        read_kuser_interrupt_time_ms()
    });

    runner.run("query_system_memory_lists", 3, 20, || {
        query_system_memory_lists().map_or(0, |s| (s.standby_total_gb * 1000.0) as u64)
    });

    let adapter_samples = [
        ("WireGuard Tunnel", 131u32),
        ("vEthernet (WSL (Hyper-V firewall))", 53u32),
        ("Mihomo TUN Adapter", 53u32),
        ("Intel(R) Wi-Fi 6 AX201", 71u32),
        ("Bluetooth Device (Personal Area Network)", 6u32),
    ];
    let proxy_samples = [
        "http://127.0.0.1:7890",
        "127.0.0.1:10808",
        "socks5://[::1]:1080",
        "proxy=http://localhost:3435",
        "https://example.com:443",
    ];
    runner.run_batched("net_proxy_tun_classify_1k", 5, 30, 200, || {
        let mut hits = 0usize;
        for (name, if_type) in &adapter_samples {
            if maint_win32::classify_tun_adapter_name(name, *if_type) {
                hits += 1;
            }
        }
        for p in &proxy_samples {
            if maint_win32::parse_loopback_proxy_port(p).is_some() {
                hits += 1;
            }
        }
        hits
    });

    runner.run("query_tcp_listening_ports", 3, 20, || {
        maint_win32::query_listening_port_set().len()
    });
}
