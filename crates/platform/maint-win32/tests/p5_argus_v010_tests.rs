//! Tests for P0/P1 improvements distilled from Argus v0.10.0+:
//! - `pipe_auth`: native NT path validation, `ProcessImageFileMapping(44)`, digest mismatch, LRU cache.
//! - `nvml`: exact PE `FileVersion` and display driver denylist matching.
//! - `hv_clock`: TSC median agreement, active cycle weighting, suspend-gap cutoff, live probe.
//! - `pdh_sampler`: WDDM LUID parsing, NPU vs GPU engine separation, sleep-gap `None` semantics.

use maint_win32::memory_pdh::{
    PerfSnapshot, compute_engine_max_pct_with, compute_gpu_engine_max_pct,
    compute_gpu_engine_max_pct_excluding_luids, compute_npu_engine_max_pct_for_luids,
    parse_engine_bucket_luid,
};
use maint_win32::nt_constants::{
    MAX_TELEMETRY_SAMPLE_GAP_100NS, NVML_BLOCKED_DLL_VERSIONS, NVML_BLOCKED_DRIVER_VERSIONS,
};
use maint_win32::{
    HvClockSampler, HvLpRawCounter, ImageDigestAnchor, VerifiedPipeClients, compute_hv_clocks,
    derive_tsc_mhz, is_file_mapped_to_process, is_valid_local_nt_image_path,
    nvml_dll_version_allowed, nvml_drivers_supported, open_mapped_process_image,
};
use std::os::windows::io::AsRawHandle;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

#[test]
fn pipe_auth_validates_local_nt_paths_strictly() {
    assert!(is_valid_local_nt_image_path(
        r"\Device\HarddiskVolume3\Program Files\Maint\maint.exe"
    ));
    assert!(is_valid_local_nt_image_path(
        r"\Device\HarddiskVolume42\My Dir\tool.EXE"
    ));
    for bad in [
        r"\Device\Mup\server\share\maint.exe",
        r"\Device\HarddiskVolumeX\maint.exe",
        r"\Device\HarddiskVolume\maint.exe",
        r"\Device\HarddiskVolume1\..\maint.exe",
        r"\Device\HarddiskVolume1\.\maint.exe",
        r"\Device\HarddiskVolume1\\maint.exe",
        r"\Device\HarddiskVolume1\maint.exe:ads.exe",
        r"\Device\HarddiskVolume1\dir/maint.exe",
        r"\Device\HarddiskVolume1\maint.dll",
        r"C:\Maintenance\bin\maint.exe",
        "",
    ] {
        assert!(!is_valid_local_nt_image_path(bad), "should reject: {bad}");
    }
}

#[test]
fn pipe_auth_verifies_current_image_and_rejects_tampered_digest() {
    // SAFETY: pseudo-handle for current process is always valid.
    let self_proc = unsafe { GetCurrentProcess() };
    // SAFETY: `self_proc` is the live current-process pseudo-handle.
    let opened = unsafe { open_mapped_process_image(self_proc) };
    assert!(opened.is_ok(), "open_mapped_process_image should succeed");
    if let Ok(file) = opened {
        // SAFETY: `self_proc` and `file` are both live handles for the duration of the call.
        assert!(unsafe { is_file_mapped_to_process(self_proc, file.as_raw_handle()) });
    }

    let anchor_res = ImageDigestAnchor::from_current_process();
    assert!(anchor_res.is_ok(), "from_current_process should succeed");
    if let Ok(anchor) = anchor_res {
        // SAFETY: `self_proc` is the live current-process pseudo-handle.
        let matched = unsafe { anchor.matches_process(self_proc) }.ok();
        assert_eq!(matched, Some(true));
        let mut tampered_digest = *anchor.digest();
        tampered_digest[31] ^= 0x01;
        let tampered = ImageDigestAnchor::from_parts(anchor.len(), tampered_digest);
        // SAFETY: `self_proc` is the live current-process pseudo-handle.
        let tampered_matched = unsafe { tampered.matches_process(self_proc) }.ok();
        assert_eq!(tampered_matched, Some(false));
        let wrong_len =
            ImageDigestAnchor::from_parts(anchor.len().saturating_add(1), *anchor.digest());
        // SAFETY: `self_proc` is the live current-process pseudo-handle.
        let wrong_len_matched = unsafe { wrong_len.matches_process(self_proc) }.ok();
        assert_eq!(wrong_len_matched, Some(false));
    }
}

#[test]
fn pipe_auth_caches_verified_clients_by_pid_and_handle() {
    let verifier_res = VerifiedPipeClients::new_matching_self();
    assert!(verifier_res.is_ok());
    if let Ok(verifier) = verifier_res {
        let my_pid = std::process::id();
        assert_eq!(verifier.accepts_pid(my_pid).ok(), Some(true));
        assert_eq!(verifier.cached_len(), 1);
        assert_eq!(verifier.accepts_pid(my_pid).ok(), Some(true));
        assert_eq!(verifier.cached_len(), 1);
    }
}

#[test]
fn nvml_denylist_blocks_exact_versions_only() {
    let blocked_dll = NVML_BLOCKED_DLL_VERSIONS[0];
    let blocked_drv = NVML_BLOCKED_DRIVER_VERSIONS[0];
    assert!(!nvml_dll_version_allowed(Some(blocked_dll), &[]));
    assert!(!nvml_dll_version_allowed(
        Some(&format!(" {blocked_dll} ")),
        &[]
    ));
    assert!(nvml_dll_version_allowed(
        Some(&format!("{blocked_dll}0")),
        &[]
    ));
    assert!(nvml_dll_version_allowed(Some("8.17.15.7216"), &[]));
    assert!(nvml_dll_version_allowed(None, &[]));
    assert!(!nvml_dll_version_allowed(
        Some("8.17.15.9999"),
        &["8.17.15.9999"]
    ));

    assert!(!nvml_drivers_supported([blocked_drv].into_iter(), &[]));
    assert!(nvml_drivers_supported(
        [&format!("{blocked_drv}0") as &str].into_iter(),
        &[]
    ));
    assert!(nvml_drivers_supported(["32.0.15.7216"].into_iter(), &[]));
    assert!(!nvml_drivers_supported(
        ["32.0.15.9999"].into_iter(),
        &["32.0.15.9999"]
    ));
    assert!(nvml_drivers_supported(["", "   "].into_iter(), &[]));
}

#[test]
fn hv_clock_derives_tsc_and_rejects_gaps_and_disagreement() {
    assert_eq!(derive_tsc_mhz(&[3000.0, 3005.0, 2998.0]), Some(3000.0));
    // Extreme disagreement yields None rather than a bogus average.
    assert_eq!(derive_tsc_mhz(&[1000.0, 5000.0]), None);
    assert_eq!(derive_tsc_mhz(&[50.0, 20_000.0]), None);
    assert_eq!(derive_tsc_mhz(&[]), None);

    // 1 second elapsed at 3000 MHz invariant TSC, LP0 running at 4500 MHz (1.5x ref), LP1 at 2400 MHz (0.8x ref).
    let dt_100ns = 10_000_000u64;
    let d_tsc = 3_000_000_000u64;
    let prev = [
        Some(HvLpRawCounter {
            global_tsc: 1000,
            reference: 1000,
            actual: 1000,
            refresh_100ns: 1000,
        }),
        Some(HvLpRawCounter {
            global_tsc: 1000,
            reference: 1000,
            actual: 1000,
            refresh_100ns: 1000,
        }),
    ];
    let curr = [
        Some(HvLpRawCounter {
            global_tsc: 1000 + d_tsc,
            reference: 1000 + 1_000_000,
            actual: 1000 + 1_500_000,
            refresh_100ns: 1000 + dt_100ns,
        }),
        Some(HvLpRawCounter {
            global_tsc: 1000 + d_tsc,
            reference: 1000 + 1_000_000,
            actual: 1000 + 800_000,
            refresh_100ns: 1000 + dt_100ns,
        }),
    ];
    let reading = compute_hv_clocks(&prev, &curr, None);
    assert!(reading.is_some());
    if let Some(r) = reading {
        assert!((r.tsc_mhz - 3000.0).abs() < 1.0);
        assert_eq!(r.per_lp_mhz, vec![4500, 2400]);
        assert_eq!(r.overall_mhz, 3450);
    }

    // Gap exceeding 65 s discards the sample completely (returns None instead of 0 MHz).
    let gap_curr = [
        Some(HvLpRawCounter {
            global_tsc: 1000 + d_tsc * 70,
            reference: 1000 + 1_000_000,
            actual: 1000 + 1_500_000,
            refresh_100ns: 1000 + MAX_TELEMETRY_SAMPLE_GAP_100NS + 1,
        }),
        None,
    ];
    assert!(compute_hv_clocks(&prev, &gap_curr, Some(3000.0)).is_none());
}

#[test]
fn hv_clock_live_sampler_opens_and_samples_cleanly() {
    let Some(mut sampler) = HvClockSampler::open() else {
        return;
    };
    std::thread::sleep(std::time::Duration::from_millis(60));
    if let Some(mhz) = sampler.sample_total_mhz() {
        assert!((100..=12_000).contains(&mhz), "implausible HV MHz: {mhz}");
    }
}

#[test]
fn engine_helpers_separate_npu_luids_and_drop_sleep_gaps() {
    let gpu_bucket = "luid_0x00000000_0x00012345_phys_0_eng_0_engtype_3d";
    let npu_bucket = "luid_0x00000000_0x0009abcd_phys_0_eng_0_engtype_compute";
    let gpu_luid = 0x0000_0000_0001_2345u64;
    let npu_luid = 0x0000_0000_0009_abcd_u64;

    assert_eq!(parse_engine_bucket_luid(gpu_bucket), Some(gpu_luid));
    assert_eq!(
        parse_engine_bucket_luid(&format!("pid_42_{npu_bucket}")),
        Some(npu_luid)
    );
    assert_eq!(parse_engine_bucket_luid("not_a_luid"), None);

    let mut t0 = PerfSnapshot::default();
    let mut t1 = PerfSnapshot::default();
    t0.gpu_engine_ticks
        .insert(gpu_bucket.to_owned(), (100, 1_000));
    t1.gpu_engine_ticks
        .insert(gpu_bucket.to_owned(), (350, 2_000)); // 25.0%
    t0.gpu_engine_ticks
        .insert(npu_bucket.to_owned(), (100, 1_000));
    t1.gpu_engine_ticks
        .insert(npu_bucket.to_owned(), (900, 2_000)); // 80.0%

    assert_eq!(compute_gpu_engine_max_pct(&t0, &t1), Some(80.0));
    assert_eq!(
        compute_gpu_engine_max_pct_excluding_luids(&t0, &t1, &[npu_luid]),
        Some(25.0)
    );
    assert_eq!(
        compute_npu_engine_max_pct_for_luids(&t0, &t1, &[npu_luid]),
        Some(80.0)
    );
    assert_eq!(compute_npu_engine_max_pct_for_luids(&t0, &t1, &[]), None);

    // Idle valid engine reports Some(0.0), distinct from None.
    let mut idle0 = PerfSnapshot::default();
    let mut idle1 = PerfSnapshot::default();
    idle0
        .gpu_engine_ticks
        .insert(npu_bucket.to_owned(), (500, 1_000));
    idle1
        .gpu_engine_ticks
        .insert(npu_bucket.to_owned(), (500, 2_000));
    assert_eq!(
        compute_npu_engine_max_pct_for_luids(&idle0, &idle1, &[npu_luid]),
        Some(0.0)
    );

    // Sleep/suspend gap exceeding 65 s yields None instead of fabricating 0.0% or smeared pct.
    let mut gap1 = PerfSnapshot::default();
    gap1.gpu_engine_ticks.insert(
        npu_bucket.to_owned(),
        (900, 1_000 + MAX_TELEMETRY_SAMPLE_GAP_100NS + 1),
    );
    assert_eq!(
        compute_engine_max_pct_with(&idle0, &gap1, MAX_TELEMETRY_SAMPLE_GAP_100NS, |_| true),
        None
    );
}
