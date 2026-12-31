//! Contract tests for `CursorConfigLibrary`: priority config file application, fail-closed
//! native `-30%` fallback on absence/corruption, component presets, and DAG conflict arbitration.

use os_abi::config_dag::{ConfigConflictKind, ConfigLayerTier};
use os_abi::cursor_config::{
    CURSOR_COMP_ACCENT_RING, CURSOR_COMP_BODY, CURSOR_COMP_DEFAULT, CURSOR_COMP_OUTLINE,
    CursorConfigProvenance, CursorConfigSpec,
};
use os_svc_compositor::{
    CUR_FLD_FILL, CUR_FLD_SIZE_PCT, CURSOR_LAYER_ID_USER, CursorConfigLibrary,
    encode_cursor_cfg_text,
};

#[test]
fn absent_or_corrupt_config_falls_back_cleanly_to_native_minus_30_default() {
    let mut lib: CursorConfigLibrary<8> = CursorConfigLibrary::ZERO;
    lib.init_native();
    assert_eq!(lib.active_spec.size_pct, 70);
    assert_eq!(lib.active_spec.idle_hide_ms, 4_000);
    assert_eq!(lib.active_spec.component_mask, CURSOR_COMP_DEFAULT);
    assert_eq!(
        CursorConfigProvenance::from_u8(lib.active_spec.provenance),
        CursorConfigProvenance::SystemNative
    );

    // Corrupt config text is rejected fail-closed and provenance marks NativeFallbackOnError.
    let err = lib.ingest_config_bytes(
        b"unknown_key=123\nsize_pct=999\n",
        CURSOR_LAYER_ID_USER,
        ConfigLayerTier::UserConfig,
        "corrupt-user",
    );
    assert!(err.is_err());
    let spec = lib.resolve();
    assert_eq!(spec.size_pct, 70);
    assert_eq!(
        CursorConfigProvenance::from_u8(spec.provenance),
        CursorConfigProvenance::NativeFallbackOnError
    );
}

#[test]
fn valid_config_file_applies_with_priority_and_roundtrips_cleanly() {
    let mut lib: CursorConfigLibrary<8> = CursorConfigLibrary::ZERO;
    lib.init_native();
    let cfg_txt = b"preset=accent-ring\nsize_pct=115\nidle_hide_ms=6500\nwake_px=3\nfill=#112233\n";
    let res = lib.ingest_config_bytes(
        cfg_txt,
        CURSOR_LAYER_ID_USER,
        ConfigLayerTier::UserConfig,
        "user-cfg",
    );
    assert!(res.is_ok());
    let spec = lib.resolve();
    assert!(spec.validate().is_ok());
    assert_eq!(spec.size_pct, 115);
    assert_eq!(spec.idle_hide_ms, 6_500);
    assert_eq!(spec.wake_threshold_px, 3);
    assert_eq!(spec.fill_bgrx, 0x0033_2211);
    assert_eq!(
        spec.component_mask,
        CURSOR_COMP_DEFAULT | CURSOR_COMP_ACCENT_RING
    );
    assert_eq!(
        CursorConfigProvenance::from_u8(spec.provenance),
        CursorConfigProvenance::ConfigFileApplied
    );

    // Encode back to text and re-ingest into a fresh library -> identical fields.
    let mut buf = [0u8; 256];
    let n = encode_cursor_cfg_text(&spec, &mut buf);
    assert!(n > 20);
    let mut lib2: CursorConfigLibrary<8> = CursorConfigLibrary::ZERO;
    lib2.init_native();
    assert!(
        lib2.ingest_config_bytes(
            &buf[..n],
            CURSOR_LAYER_ID_USER,
            ConfigLayerTier::UserConfig,
            "rt"
        )
        .is_ok()
    );
    let spec2 = lib2.resolve();
    assert_eq!(spec2.size_pct, spec.size_pct);
    assert_eq!(spec2.idle_hide_ms, spec.idle_hide_ms);
    assert_eq!(spec2.fill_bgrx, spec.fill_bgrx);
    assert_eq!(spec2.component_mask, spec.component_mask);
}

#[test]
fn multi_file_sibling_collision_falls_back_only_on_colliding_field_and_explicit_dag_resolves() {
    let mut lib: CursorConfigLibrary<8> = CursorConfigLibrary::ZERO;
    lib.init_native();
    // Two unordered ThemePack files both set `size_pct`, while setting disjoint colors/components.
    assert!(
        lib.ingest_config_bytes(
            b"layer_id=21\ntier=theme\nsize_pct=120\nfill=#AABBCC\n",
            21,
            ConfigLayerTier::ThemePack,
            "theme-a",
        )
        .is_ok()
    );
    assert!(
        lib.ingest_config_bytes(
            b"layer_id=22\ntier=theme\nsize_pct=90\ncomponents=body,outline\n",
            22,
            ConfigLayerTier::ThemePack,
            "theme-b",
        )
        .is_ok()
    );
    let spec = lib.resolve();
    // Colliding size_pct safely reverts to SystemNative 70%, while non-colliding fields merge!
    assert_eq!(
        spec.size_pct,
        CursorConfigSpec::SYSTEM_NATIVE_DEFAULT.size_pct
    );
    assert_eq!(spec.fill_bgrx, 0x00CC_BBAA);
    assert_eq!(spec.component_mask, CURSOR_COMP_BODY | CURSOR_COMP_OUTLINE);
    assert_eq!(spec.conflict_count, 1);
    assert_eq!(lib.last_report.conflict_field_mask, CUR_FLD_SIZE_PCT);
    assert_eq!(
        lib.conflicts().slice()[0].kind,
        ConfigConflictKind::UnorderedSiblingFieldCollision
    );
    let _ = CUR_FLD_FILL;

    // Now add an explicit `depends_on=21` DAG edge to layer 22 -> deterministic override, 0 conflicts!
    assert!(
        lib.ingest_config_bytes(
            b"layer_id=22\ntier=theme\ndepends_on=21\nsize_pct=90\ncomponents=body,outline\n",
            22,
            ConfigLayerTier::ThemePack,
            "theme-b",
        )
        .is_ok()
    );
    let spec_ordered = lib.resolve();
    assert_eq!(spec_ordered.size_pct, 90);
    assert_eq!(spec_ordered.fill_bgrx, 0x00CC_BBAA);
    assert_eq!(spec_ordered.conflict_count, 0);

    // Full 14-field patch persistence roundtrip + slash-in-comment parsing safety.
    let mut lib2 = CursorConfigLibrary::<8>::ZERO;
    lib2.init_native();
    assert!(
        lib2.ingest_config_bytes(
            b"# path/to/cursor.cfg\nshape=hand\nhotspot_x=5\nhotspot_y=2\nhigh_contrast=true\nsize_pct=85\n",
            40,
            ConfigLayerTier::UserConfig,
            "user-cfg",
        )
        .is_ok()
    );
    let mut buf = [0u8; 320];
    let n = lib2.find_layer(40).map_or(0, |p| {
        os_svc_compositor::encode_cursor_patch_text(p, &mut buf)
    });
    assert!(n > 0);
    let mut lib3 = CursorConfigLibrary::<8>::ZERO;
    lib3.init_native();
    assert!(
        lib3.ingest_config_bytes(&buf[..n], 40, ConfigLayerTier::UserConfig, "user-cfg")
            .is_ok()
    );
    let s3 = lib3.resolve();
    assert_eq!(s3.size_pct, 85);
    assert_eq!(s3.shape, os_abi::cursor_config::CURSOR_SHAPE_HAND);
    assert_eq!(s3.hotspot_x_16, 5);
    assert_eq!(s3.hotspot_y_16, 2);
}
