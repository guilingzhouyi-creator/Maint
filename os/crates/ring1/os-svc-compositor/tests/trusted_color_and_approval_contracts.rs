//! Stage 4A Ring 1 Compositor contracts: TrustedColorPipeline half-dim veil, watchdog banner,
//! and Ring 1 exclusive Layer 2 ApprovalCardOverlay.

use os_abi::color_abi::{ConsoleThemePreset, PAL_BG, PAL_FG};
use os_abi::constants::{
    DOMAIN_STORAGE, KEY_ENTER, OP_STORAGE_DISK_FORMAT, SVC_APPROVAL_ARM_DELAY_TICKS,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::input_abi::{KeyAction, KeyEvent};
use os_abi::native_bus::ApprovalAuthority;
use os_abi::stream_abi::RenderWatchdogState;
use os_svc_compositor::{
    ApprovalCardOverlay, ApprovalKeyOutcome, ApprovalPromptSpec, ApprovalPromptView,
    TrustedColorPipeline,
};

#[test]
fn trusted_color_pipeline_dims_l0_outside_card_and_paints_watchdog_banner() {
    let mut pipe = TrustedColorPipeline::from_preset(ConsoleThemePreset::SlateDark);
    let (fg, bg) = pipe.resolve_client_pair(PAL_BG, PAL_BG);
    assert_eq!(fg, pipe.client_palette().color(PAL_FG));
    assert_eq!(bg, pipe.client_palette().color(PAL_BG));

    // Half-dim veil dims pixels outside card while leaving pixels inside card untouched.
    let mut pixels = [0x00FE_8040u32; 64 * 32];
    let card = DirtyRect {
        x: 16,
        y: 8,
        width: 16,
        height: 8,
    };
    let dimmed = pipe.apply_l0_half_dim_veil(&mut pixels, 64, 64, 32, card);
    assert_eq!(dimmed, (64 * 32 - 16 * 8) as u64);
    assert_eq!(pixels[0], 0x007F_4020);
    assert_eq!(pixels[8 * 64 + 16], 0x00FE_8040);

    // Watchdog banner paints non-empty top rect.
    let rect = pipe.rasterize_watchdog_banner(
        &mut pixels,
        64,
        64,
        0,
        RenderWatchdogState::L2RerenderForced,
    );
    assert_eq!(rect.width, 64);
    assert!(rect.height >= 16);
    assert_eq!(pipe.watchdog_banners_drawn(), 1);
}

#[test]
fn ring1_approval_overlay_blocks_zero_nonce_stale_focus_and_raw_enter() {
    let bad_spec = ApprovalPromptSpec {
        approval_id: 1,
        policy_epoch: 1,
        session_badge: 9,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_DISK_FORMAT,
        bound_uri_sha256: [0xA1; 32],
        bound_args_sha256: [0xB2; 32],
        bound_profile_sha256: [0xC3; 32],
        nonce: [0; 16],
    };
    assert_eq!(
        ApprovalPromptView::try_from_spec(bad_spec),
        Err(KernelErrorCode::EntropyUnavailable)
    );

    let mut good_spec = bad_spec;
    good_spec.nonce = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let prompt_res = ApprovalPromptView::try_from_spec(good_spec);
    assert!(prompt_res.is_ok());
    let Ok(prompt) = prompt_res else {
        return;
    };

    let mut overlay = ApprovalCardOverlay::new();
    assert_eq!(overlay.open(prompt, 5, 100), Ok(()));

    // Stale focus generation rejected.
    let stale_ev = KeyEvent {
        action: KeyAction::Press as u8,
        keycode: 0,
        utf8_scalar: u32::from(b'a'),
        focus_generation: 4,
        ..KeyEvent::default()
    };
    assert_eq!(
        overlay.handle_key_event(
            stale_ev,
            100 + SVC_APPROVAL_ARM_DELAY_TICKS,
            ApprovalAuthority::HumanSupervisor
        ),
        ApprovalKeyOutcome::RejectedStaleFocus
    );

    // Raw Enter forbidden even after arming delay.
    let enter_ev = KeyEvent {
        action: KeyAction::Press as u8,
        keycode: KEY_ENTER,
        utf8_scalar: u32::from(b'\n'),
        focus_generation: 5,
        ..KeyEvent::default()
    };
    assert_eq!(
        overlay.handle_key_event(
            enter_ev,
            100 + SVC_APPROVAL_ARM_DELAY_TICKS,
            ApprovalAuthority::HumanSupervisor
        ),
        ApprovalKeyOutcome::IgnoredEnterForbidden
    );

    // Explicit [A] after arming delay decides cleanly.
    let approve_ev = KeyEvent {
        action: KeyAction::Press as u8,
        keycode: 0,
        utf8_scalar: u32::from(b'a'),
        focus_generation: 5,
        ..KeyEvent::default()
    };
    assert!(matches!(
        overlay.handle_key_event(
            approve_ev,
            100 + SVC_APPROVAL_ARM_DELAY_TICKS,
            ApprovalAuthority::HumanSupervisor
        ),
        ApprovalKeyOutcome::Decided(_)
    ));
}

#[test]
fn t2_modal_dark_and_high_contrast_specs_match_trusted_palettes_1_to_1() {
    use os_abi::color_abi::ConsoleThemePreset;
    use os_gfx_raster::{
        T2_MODAL_DARK_SPEC, T2_MODAL_HIGH_CONTRAST_SPEC, trusted_palette_by_preset,
    };

    const {
        assert!(!T2_MODAL_DARK_SPEC.enter_confirm_allowed);
        assert!(!T2_MODAL_HIGH_CONTRAST_SPEC.enter_confirm_allowed);
    }
    for (preset, spec) in [
        (ConsoleThemePreset::SlateDark, T2_MODAL_DARK_SPEC),
        (
            ConsoleThemePreset::HighContrast,
            T2_MODAL_HIGH_CONTRAST_SPEC,
        ),
    ] {
        let tp = trusted_palette_by_preset(preset);
        assert_eq!(spec.bg_rgb, tp.colors[0]);
        assert_eq!(spec.border_rgb, tp.colors[1]);
        assert_eq!(spec.title_rgb, tp.colors[2]);
        assert_eq!(spec.stamp_rgb, tp.colors[3]);
    }
}
