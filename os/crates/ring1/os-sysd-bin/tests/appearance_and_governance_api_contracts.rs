//! Integration contracts for standardized Ring 1 appearance ABI (`SET1`, `SurfaceAppearancePort`,
//! `OP_GOV_SETTINGS_APPEARANCE`, `OP_GOV_SETTINGS_UX`), T2 `PolicyLocked` enforcement, and
//! cache-line-aligned `SysdHotLoopState`.

use os_abi::appearance_abi::{
    BackdropMaterial, ConfigProvenance, CursorShapeKind, MotionProfile, SurfaceAppearanceSpec,
};
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{DOMAIN_GOV, OP_GOV_SETTINGS_APPEARANCE, OP_GOV_SETTINGS_UX};
use os_abi::display_abi::DirtyRect;
use os_abi::ports::{CompositorPartitionPort, SurfaceAppearancePort};
use os_sysd_bin::{SysdHotLoopState, SysdRuntimeState};

#[test]
fn sysd_routes_appearance_ux_and_enforces_t2_policy_locked_snapshot() {
    assert_eq!(core::mem::size_of::<SysdHotLoopState>(), 64);
    assert_eq!(core::mem::align_of::<SysdHotLoopState>(), 64);

    let mut state = SysdRuntimeState::ZERO;
    state.init_zeroed_runtime();
    assert!(state.init_default().is_ok());

    assert!(
        state
            .handler_routes
            .resolve(DOMAIN_GOV, OP_GOV_SETTINGS_APPEARANCE)
            .is_some(),
        "OP_GOV_SETTINGS_APPEARANCE must be routed in sysd handler registry"
    );
    assert!(
        state
            .handler_routes
            .resolve(DOMAIN_GOV, OP_GOV_SETTINGS_UX)
            .is_some(),
        "OP_GOV_SETTINGS_UX must be routed in sysd handler registry"
    );

    // Apply ObsidianGlass + Acrylic spec via SET1 and verify anti-fake-transparency guard.
    let spec = SurfaceAppearanceSpec {
        backdrop_material: BackdropMaterial::Acrylic as u8,
        opacity_permille: 850,
        cursor_shape: CursorShapeKind::Bar as u8,
        motion_profile: MotionProfile::Snappy as u8,
        ..SurfaceAppearanceSpec::DEFAULT_NEUTRAL
    };
    state.settings.set_appearance_spec(spec);
    state.settings.theme_preset_id = ConsoleThemePreset::ObsidianGlass as u8;
    state.settings = state.settings.seal();

    let snap = state.partitions.effective_appearance(&state.settings);
    assert_eq!(snap.provenance, ConfigProvenance::Persisted);
    // Anti-fake-transparency: without a real backdrop sample, must degrade to Solid.
    assert_eq!(
        snap.effective_material(false, false),
        BackdropMaterial::Solid
    );
    // With intra-window backdrop + default band caps, Acrylic is active; cross-window stays Solid.
    assert_eq!(
        snap.effective_material(true, false),
        BackdropMaterial::Acrylic
    );
    assert_eq!(snap.effective_material(true, true), BackdropMaterial::Solid);

    // Entering Layer 2 T2 modal must force PolicyLocked and Solid degradation even with backdrop.
    let modal_rect = DirtyRect {
        x: 100,
        y: 100,
        width: 400,
        height: 240,
    };
    let _ = state
        .partitions
        .set_trusted_modal_exclusive(true, modal_rect);
    let snap_locked = state.partitions.effective_appearance(&state.settings);
    assert_eq!(snap_locked.provenance, ConfigProvenance::PolicyLocked);
    assert_eq!(
        snap_locked.effective_material(true, false),
        BackdropMaterial::Solid
    );

    // Releasing modal restores normal Acrylic material.
    let _ = state
        .partitions
        .set_trusted_modal_exclusive(false, DirtyRect::ZERO);
    let snap_restored = state.partitions.effective_appearance(&state.settings);
    assert_eq!(snap_restored.provenance, ConfigProvenance::Persisted);
    assert_eq!(
        snap_restored.effective_material(true, false),
        BackdropMaterial::Acrylic
    );
}
