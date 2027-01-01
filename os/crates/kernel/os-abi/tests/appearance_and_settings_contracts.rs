//! Contract tests for data-driven Surface Appearance ABI, zero-bloat `SET1`/`OSCFG1`/Mailbox
//! encoding, anti-fake-transparency downgrade, and reconciled bottom-bar policy.

use os_abi::appearance_abi::{
    BackdropMaterial, COMP_CAP_BAND_STAGING, COMP_CAP_CROSS_WINDOW_BACKDROP, COMP_CAP_DEFAULT_BAND,
    COMP_CAP_INTRA_WINDOW_ALPHA, ConfigProvenance, CursorShapeKind, EffectiveAppearanceSnapshot,
    MotionProfile, ScrollbarMode, SurfaceAppearanceSpec, UnitFormatMode,
};
use os_abi::client_mailbox::ClientControlMailbox;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::error::KernelErrorCode;
use os_abi::sys_config::OsSystemConfigBlob;
use os_abi::system_settings::SystemSettingsBlob;

#[test]
fn set1_and_oscfg1_preserve_exact_sizes_and_legacy_zero_compatibility() {
    assert_eq!(core::mem::size_of::<SystemSettingsBlob>(), 64);
    assert_eq!(core::mem::size_of::<OsSystemConfigBlob>(), 128);
    assert_eq!(core::mem::size_of::<ClientControlMailbox>(), 64);

    // Default neutral appearance packs to [0, 0] so legacy SET1 CRC32C stays identical.
    assert_eq!(
        SurfaceAppearanceSpec::DEFAULT_NEUTRAL.pack_set1_words(),
        [0, 0]
    );
    let def_set = SystemSettingsBlob::DEFAULT_SEALED;
    assert_eq!(def_set.reserved1, [0, 0, 0]);
    assert_eq!(
        def_set.appearance_spec(),
        SurfaceAppearanceSpec::DEFAULT_NEUTRAL
    );
    assert_eq!(def_set.appearance_spec().opacity_permille, 1000);
    assert_eq!(
        def_set.appearance_spec().material(),
        BackdropMaterial::Solid
    );

    // OSCFG1 default resolves to COMP_CAP_DEFAULT_BAND and (65, 80, 90, 6) watermarks.
    let def_cfg = OsSystemConfigBlob::BUILTIN_PROD_SEALED;
    assert_eq!(def_cfg.compositor_caps(), COMP_CAP_DEFAULT_BAND);
    assert_eq!(def_cfg.mem_governance_policy(), (65, 80, 90, 6));
    assert!(def_cfg.validate().is_ok());
}

#[test]
fn set1_appearance_roundtrip_and_fail_closed_reserved_bits() {
    let custom = SurfaceAppearanceSpec {
        opacity_permille: 920,
        line_height_permille: 1250,
        elapsed_threshold_ms: 1500,
        padding_tb_px: 10,
        padding_lr_px: 12,
        backdrop_material: BackdropMaterial::Acrylic as u8,
        blur_radius_step: 2,
        corner_radius_px: 8,
        cursor_shape: CursorShapeKind::Bar as u8,
        cursor_smooth: 1,
        scrollbar_mode: ScrollbarMode::Visible as u8,
        unit_format_mode: UnitFormatMode::Compact as u8,
        motion_profile: MotionProfile::Snappy as u8,
        font_scale_step: 2,
        reserved0: [0; 3],
    };
    let mut blob = SystemSettingsBlob::DEFAULT_SEALED;
    blob.theme_preset_id = ConsoleThemePreset::ClaudeDark as u8;
    blob.set_appearance_spec(custom);
    let raw = blob.encode_bytes();
    let decoded_res = SystemSettingsBlob::decode_bytes(&raw);
    assert!(decoded_res.is_ok());
    let Ok(decoded) = decoded_res else {
        return;
    };
    assert_eq!(
        decoded.theme_preset_id,
        ConsoleThemePreset::ClaudeDark as u8
    );
    assert_eq!(decoded.appearance_spec(), custom);

    // Non-zero upper reserved bits inside appearance_w1 or reserved1[2] must fail closed.
    let bad_words = SurfaceAppearanceSpec::unpack_set1_words([0, 1u64 << 40]);
    assert_eq!(bad_words, Err(KernelErrorCode::ReservedNonZero));

    let mut bad_raw = raw;
    bad_raw[48] = 1; // reserved1[2] non-zero
    let crc = os_abi::crc32c::crc32c_abi(&bad_raw[..56]);
    bad_raw[56..60].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(
        SystemSettingsBlob::decode_bytes(&bad_raw),
        Err(KernelErrorCode::ReservedNonZero)
    );
}

#[test]
fn mailbox_appearance_propagation_and_anti_fake_transparency_guards() {
    let mb = ClientControlMailbox::new_zeroed();
    assert_eq!(
        mb.read_appearance(),
        EffectiveAppearanceSnapshot::DEFAULT_NEUTRAL
    );

    let spec = SurfaceAppearanceSpec {
        opacity_permille: 900,
        backdrop_material: BackdropMaterial::LiquidGlass as u8,
        blur_radius_step: 3,
        corner_radius_px: 8,
        cursor_smooth: 1,
        ..SurfaceAppearanceSpec::DEFAULT_NEUTRAL
    };
    let snap = EffectiveAppearanceSnapshot {
        spec,
        compositor_caps: COMP_CAP_BAND_STAGING | COMP_CAP_INTRA_WINDOW_ALPHA,
        settings_epoch: 7,
        theme_preset_id: ConsoleThemePreset::ObsidianGlass as u8,
        provenance: ConfigProvenance::Persisted,
    };
    mb.publish_appearance(snap);
    let got = mb.read_appearance();
    assert_eq!(got.spec.opacity_permille, 900);
    assert_eq!(got.spec.material(), BackdropMaterial::LiquidGlass);
    assert_eq!(got.settings_epoch, 7);
    assert_eq!(got.theme_preset_id, ConsoleThemePreset::ObsidianGlass as u8);
    assert_eq!(got.provenance, ConfigProvenance::Persisted);

    // Anti-fake-transparency: no real backdrop -> MUST degrade to Solid.
    assert_eq!(
        got.effective_material(false, false),
        BackdropMaterial::Solid
    );
    // Intra-window with real backdrop + cap -> LiquidGlass.
    assert_eq!(
        got.effective_material(true, false),
        BackdropMaterial::LiquidGlass
    );
    // Cross-window without COMP_CAP_CROSS_WINDOW_BACKDROP -> MUST degrade to Solid.
    assert_eq!(got.effective_material(true, true), BackdropMaterial::Solid);
    // Cross-window WITH cap -> allowed unless PolicyLocked!
    let mut with_xw = got;
    with_xw.compositor_caps |= COMP_CAP_CROSS_WINDOW_BACKDROP;
    assert_eq!(
        with_xw.effective_material(true, true),
        BackdropMaterial::LiquidGlass
    );
    with_xw.provenance = ConfigProvenance::PolicyLocked;
    assert_eq!(
        with_xw.effective_material(true, true),
        BackdropMaterial::Solid
    );
    assert_eq!(
        with_xw.effective_material(true, false),
        BackdropMaterial::Solid
    );

    // Reconciled bottom bar policy: windowed Desktop child terminal NEVER shows bottom bar.
    assert!(!EffectiveAppearanceSnapshot::show_console_bottom_bar(
        true, true
    ));
    assert!(EffectiveAppearanceSnapshot::show_console_bottom_bar(
        false, true
    ));
    assert!(!EffectiveAppearanceSnapshot::show_console_bottom_bar(
        false, false
    ));
}

#[test]
fn oscfg1_caps_and_mem_watermarks_roundtrip_and_reject_invalid() {
    let mut cfg = OsSystemConfigBlob::BUILTIN_PROD_SEALED;
    cfg.set_compositor_caps(COMP_CAP_DEFAULT_BAND | COMP_CAP_CROSS_WINDOW_BACKDROP);
    cfg.set_mem_governance_policy(60, 78, 92, 8);
    let bytes = cfg.encode_bytes();
    let dec_res = OsSystemConfigBlob::decode_bytes(&bytes);
    assert!(dec_res.is_ok());
    let Ok(dec) = dec_res else {
        return;
    };
    assert_eq!(
        dec.compositor_caps(),
        COMP_CAP_DEFAULT_BAND | COMP_CAP_CROSS_WINDOW_BACKDROP
    );
    assert_eq!(dec.mem_governance_policy(), (60, 78, 92, 8));

    // Inverted watermarks fail closed.
    let mut bad = bytes;
    bad[34 + 86] = 85;
    bad[34 + 87] = 70;
    bad[34 + 88] = 90;
    let crc = os_abi::crc32c::crc32c_abi(&bad[..124]);
    bad[124..128].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(
        OsSystemConfigBlob::decode_bytes(&bad),
        Err(KernelErrorCode::InvalidField)
    );
}

#[test]
fn client_mailbox_seqlock_viewport_even_epoch_and_snapshot_consistency() {
    use os_abi::display_abi::DirtyRect;

    let mb = ClientControlMailbox::new_zeroed();
    let r0 = DirtyRect {
        x: 40,
        y: 30,
        width: 800,
        height: 500,
    };
    mb.init_viewport(7, 11, r0, 0x03, 100);
    let checked = mb.read_viewport_checked();
    assert!(checked.is_some());
    if let Some((vp, ep)) = checked {
        assert_eq!(ep & 1, 0, "seqlock epoch must be even after init_viewport");
        assert!(ep >= 2);
        assert_eq!(vp.rect, r0);
        assert_eq!(vp.client_pid, 7);
        assert_eq!(vp.instance_gen, 11);
        assert_eq!(vp.win_flags, 0x03);
        assert_eq!(vp.ui_scale_x100, 100);
    }

    let r1 = DirtyRect {
        x: 80,
        y: 60,
        width: 1024,
        height: 640,
    };
    mb.update_window_state(r1, 0x07, 125, 19);
    let checked2 = mb.read_viewport_checked();
    assert!(checked2.is_some());
    if let Some((vp2, ep2)) = checked2 {
        assert_eq!(ep2 & 1, 0, "seqlock epoch must be even after update");
        assert!(ep2 > 2);
        assert_eq!(vp2.rect, r1);
        assert_eq!(vp2.win_flags, 0x07);
        assert_eq!(vp2.ui_scale_x100, 125);
        assert_eq!(vp2.active_child_pid, 19);
    }
    assert_eq!(mb.read_viewport().rect, r1);
}

#[test]
fn set1_timezone_config_and_authoritative_clock_abi_contracts() {
    use os_abi::clock_abi::{
        AuthoritativeClockState, ClockSourceKind, SntpMinimalPacket, TimezoneConfig,
        civil_to_unix_secs, parse_tz_offset_mins,
    };

    let mut blob = SystemSettingsBlob::default();
    assert_eq!(blob.timezone_config(), TimezoneConfig::UTC_DEFAULT);
    assert_eq!(blob.reserved1[2], 0);

    let tz = TimezoneConfig {
        tz_offset_mins: 480,
        tz_flags: 1,
        drift_ppb: -12_500,
    };
    blob.set_timezone_config(tz);
    blob.seal_in_place();
    let raw = blob.encode_bytes();
    let decoded = SystemSettingsBlob::decode_bytes(&raw);
    assert_eq!(decoded.map(|b| b.timezone_config()), Ok(tz));

    // Preserved across appearance spec mutations.
    let mut app_blob = blob;
    app_blob.set_appearance_spec(SurfaceAppearanceSpec::default());
    assert_eq!(app_blob.timezone_config(), tz);

    // AuthoritativeClockState Seqlock + pure 64-bit monotonic/UTC/ISO-8601 + 48 B SNTPv4 codec.
    let boot_utc = civil_to_unix_secs(2026, 12, 31, 16, 0, 0).unwrap_or(0);
    let clock = AuthoritativeClockState::new_zeroed();
    clock.init_from_boot(1_000, 2_000_000, boot_utc, true);
    let snap = clock.read_consistent();
    assert!(snap.is_some());
    if let Some(s) = snap {
        assert_eq!(s.source_kind, ClockSourceKind::BootRtc);
        assert_eq!(s.monotonic_us(1_000 + 2_000_000), 1_000);
        assert_eq!(s.ms_to_ticks(250), 500_000_000);
        assert_eq!(
            s.utc_now_secs_and_us(1_000 + 2_000_000_000),
            Some((boot_utc + 1, 0))
        );
    }
    assert_eq!(parse_tz_offset_mins(b"+08:00"), Some(480));
    assert_eq!(parse_tz_offset_mins(b"-05:00"), Some(-300));
    assert_eq!(parse_tz_offset_mins(b"UTC"), Some(0));
    assert_eq!(parse_tz_offset_mins(b"+15:00"), None);

    let req = SntpMinimalPacket::encode_client_request(0x1122_3344_5566_7788);
    assert_eq!(req[0], (4 << 3) | 3);
    assert!(req[1..40].iter().all(|&b| b == 0));
}
