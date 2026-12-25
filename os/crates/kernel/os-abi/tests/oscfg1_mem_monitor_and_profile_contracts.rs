//! Contract tests for Wave H0 `OSCFG1` binary platform configuration, `KernelMemMonitorRing`
//! lock-free `SeqLockWords<4>` sampling + Linux `psi.c` EWMA, and 6-quadrant IDL profile filter.

#![forbid(unsafe_code)]

use os_abi::constants::{
    IDL_CONTRACT_DESKTOP_ABSENT_ONLY, IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
    IDL_CONTRACT_DEV_DIAG_ONLY, IDL_CONTRACT_WINDOWED_CONSOLE_ONLY,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::is_contract_visible_in_session_profile;
use os_abi::mem_monitor::{
    KernelMemEventKind, KernelMemMonitorRing, KernelMemSample, PSI_EXP_10S, PSI_EXP_60S,
    PSI_FIXED_ONE, classify_pressure_2048, psi_ewma_step_2048,
};
use os_abi::ports::{MemMonitorSourcePort, MemoryPressureLevel};
use os_abi::sys_config::{ABI_SYS_CONFIG_MAGIC, OsSystemConfigBlob, SYS_CONFIG_OBJ_ID};
use os_abi::system_settings::{ABI_SYS_SETTINGS_MAGIC, SYSTEM_SETTINGS_OBJ_ID};

#[test]
fn oscfg1_roundtrip_tamper_rejection_and_set1_isolation() {
    assert_eq!(core::mem::size_of::<OsSystemConfigBlob>(), 128);
    assert_ne!(
        &ABI_SYS_CONFIG_MAGIC[..4],
        &ABI_SYS_SETTINGS_MAGIC.to_le_bytes()
    );
    assert_ne!(SYS_CONFIG_OBJ_ID, SYSTEM_SETTINGS_OBJ_ID);

    let builtin = OsSystemConfigBlob::BUILTIN_PROD_SEALED;
    assert_eq!(builtin.validate(), Ok(()));
    assert_eq!(builtin.t2_modal_ttl_secs, 0);
    assert!(builtin.strict_zero_on_free());
    assert!(builtin.expose_damage_atomic());

    let raw = builtin.encode_bytes();
    assert_eq!(OsSystemConfigBlob::decode_bytes(&raw), Ok(builtin));

    let mut bad_crc = raw;
    bad_crc[125] ^= 0x80;
    assert_eq!(
        OsSystemConfigBlob::decode_bytes(&bad_crc),
        Err(KernelErrorCode::InvalidCrc)
    );

    let mut bad_magic = raw;
    bad_magic[0] = b'X';
    assert_eq!(
        OsSystemConfigBlob::decode_bytes(&bad_magic),
        Err(KernelErrorCode::InvalidMagic)
    );

    let mut bad_res = raw;
    bad_res[40] = 0xAA;
    assert_eq!(
        OsSystemConfigBlob::decode_bytes(&bad_res),
        Err(KernelErrorCode::ReservedNonZero)
    );

    let clamped = OsSystemConfigBlob {
        t2_modal_ttl_secs: 9_999,
        mem_sample_interval_ticks: 0,
        compositor_band_height_px: 4,
        max_render_buffer_pages: 50_000,
        default_res_w: 100,
        default_res_h: 9_000,
        partition_max_windows: 99,
        t2_veil_dim_shift: 9,
        cold_archive_blocks: 1,
        ..OsSystemConfigBlob::ZERO
    }
    .seal();
    assert_eq!(clamped.validate(), Ok(()));
    assert_eq!(clamped.t2_modal_ttl_secs, 3_600);
    assert_eq!(clamped.mem_sample_interval_ticks, 16);
    assert_eq!(clamped.compositor_band_height_px, 16);
    assert_eq!(clamped.max_render_buffer_pages, 4_096);
    assert_eq!(clamped.default_res_w, 640);
    assert_eq!(clamped.default_res_h, 2_160);
    assert_eq!(clamped.partition_max_windows, 4);
    assert_eq!(clamped.t2_veil_dim_shift, 3);
    assert_eq!(clamped.cold_archive_blocks, 4);
}

#[test]
fn mem_monitor_ring_records_deltas_and_psi_ewma() {
    let ring = KernelMemMonitorRing::new_zeroed();
    let s1 = ring.record_sample(10, 100, 1_000, 10, 16, 0, 0, KernelMemEventKind::Periodic);
    let s2 = ring.record_sample(20, 180, 1_000, 90, 32, 4, 0, KernelMemEventKind::Spawn);
    let s3 = ring.record_sample(30, 120, 1_000, 30, 16, 4, 60, KernelMemEventKind::Reap);

    assert_eq!(s1.delta_pages_signed, 0);
    assert_eq!(s2.delta_pages_signed, 80);
    assert_eq!(s3.delta_pages_signed, -60);
    assert_eq!(s3.peak_pages, 180);

    let mut out = [KernelMemSample::ZERO; 8];
    let n = ring.read_recent_samples(&mut out);
    assert_eq!(n, 3);
    assert_eq!(out[1].event_kind, KernelMemEventKind::Spawn as u8);
    assert_eq!(out[2].event_kind, KernelMemEventKind::Reap as u8);

    let sum = ring.read_summary();
    assert!(sum.is_some());
    if let Some(m) = sum {
        assert_eq!(m.sample_seq, 3);
        assert_eq!(m.peak_pages, 180);
        assert_eq!(m.total_spawn_events, 1);
        assert_eq!(m.total_reap_events, 1);
    }

    // Linux psi.c 2^11 fixed-point EWMA monotonicity & pressure thresholds.
    let e_short = psi_ewma_step_2048(200, 1_800, PSI_EXP_10S);
    let e_long = psi_ewma_step_2048(200, 1_800, PSI_EXP_60S);
    assert!(e_short > e_long && e_long > 200);
    assert_eq!(
        psi_ewma_step_2048(PSI_FIXED_ONE as u16, PSI_FIXED_ONE as u16, PSI_EXP_10S),
        2_048
    );
    assert_eq!(classify_pressure_2048(1_000), MemoryPressureLevel::Normal);
    assert_eq!(classify_pressure_2048(1_400), MemoryPressureLevel::Elevated);
    assert_eq!(classify_pressure_2048(1_800), MemoryPressureLevel::Critical);
}

#[test]
fn six_quadrant_session_profile_visibility_matrix() {
    // Windowed-only (`console.exit`): visible ONLY when desktop_alive && is_windowed.
    assert!(is_contract_visible_in_session_profile(
        IDL_CONTRACT_WINDOWED_CONSOLE_ONLY,
        true,
        true,
        false
    ));
    assert!(!is_contract_visible_in_session_profile(
        IDL_CONTRACT_WINDOWED_CONSOLE_ONLY,
        true,
        false,
        true
    ));
    assert!(!is_contract_visible_in_session_profile(
        IDL_CONTRACT_WINDOWED_CONSOLE_ONLY,
        false,
        false,
        true
    ));

    // Dev-only (`compositor.stats`, `idl.list`, etc.): hidden in prod, visible in dev.
    assert!(!is_contract_visible_in_session_profile(
        IDL_CONTRACT_DEV_DIAG_ONLY,
        true,
        true,
        false
    ));
    assert!(is_contract_visible_in_session_profile(
        IDL_CONTRACT_DEV_DIAG_ONLY,
        false,
        false,
        true
    ));

    // Desktop absent vs present mutual exclusion.
    assert!(is_contract_visible_in_session_profile(
        IDL_CONTRACT_DESKTOP_ABSENT_ONLY,
        false,
        false,
        false
    ));
    assert!(!is_contract_visible_in_session_profile(
        IDL_CONTRACT_DESKTOP_ABSENT_ONLY,
        true,
        true,
        true
    ));
    assert!(is_contract_visible_in_session_profile(
        IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
        true,
        true,
        false
    ));
    assert!(!is_contract_visible_in_session_profile(
        IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
        false,
        false,
        true
    ));
}
