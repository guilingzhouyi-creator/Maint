//! Contract tests for `os_abi::ps2_emergency::Ps2EmergencyDecoder` and
//! `os_abi::circuit_breaker::CircuitBreakerCell` (zero heap, zero unsafe).

use os_abi::circuit_breaker::{
    CircuitBreakerCell, CircuitBreakerPolicy, CircuitFaultOutcome, CircuitState,
};
use os_abi::constants::{KEY_DOWN, KEY_ENTER, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_UP};
use os_abi::pointer_abi::PointerEventKind;
use os_abi::ps2_emergency::Ps2EmergencyDecoder;

#[test]
fn ps2_emergency_decoder_handles_shift_ctrl_nav_and_wheel_jitter() {
    let mut decoder = Ps2EmergencyDecoder::new_zero();
    assert_eq!(decoder.decode_set1_scancode(0x2A), None); // Left Shift press
    let (key_a, mods_a, ascii_a) = decoder.decode_set1_scancode(0x1E).unwrap_or((0, 0, 0));
    assert_eq!(mods_a & KEY_MOD_SHIFT, KEY_MOD_SHIFT);
    assert_eq!(ascii_a, b'A');
    assert_ne!(key_a, 0);
    assert_eq!(decoder.decode_set1_scancode(0xAA), None); // Left Shift release

    assert_eq!(decoder.decode_set1_scancode(0x1D), None); // Ctrl press
    let (key_enter, mods_enter, _) = decoder.decode_set1_scancode(0x1C).unwrap_or((0, 0, 0));
    assert_eq!(key_enter, KEY_ENTER);
    assert_eq!(mods_enter & KEY_MOD_CTRL, KEY_MOD_CTRL);
    assert_eq!(decoder.decode_set1_scancode(0x9D), None); // Ctrl release

    // Extended navigation arrows (`0xE0 0x48` = Up, `0xE0 0x50` = Down).
    assert_eq!(decoder.decode_set1_scancode(0xE0), None);
    let (up_code, _, _) = decoder.decode_set1_scancode(0x48).unwrap_or((0, 0, 0));
    assert_eq!(up_code, KEY_UP);
    assert_eq!(decoder.decode_set1_scancode(0xE0), None);
    let (down_code, _, _) = decoder.decode_set1_scancode(0x50).unwrap_or((0, 0, 0));
    assert_eq!(down_code, KEY_DOWN);

    // 4-byte IntelliMouse packet: emits signed (dx, -dy) motion AND wheel scroll!
    decoder.configure_aux_wheel(true);
    assert_eq!(decoder.decode_aux_byte(0x00), None); // invalid sync bit3=0 ignored
    assert_eq!(decoder.decode_aux_byte(0x08), None);
    assert_eq!(decoder.decode_aux_byte(5), None);
    assert_eq!(decoder.decode_aux_byte(3), None);
    assert_eq!(
        decoder.decode_aux_byte(0),
        Some((PointerEventKind::Move, 0x00, 5, -3, 0))
    );

    assert_eq!(decoder.decode_aux_byte(0x09), None); // left button + sync
    assert_eq!(decoder.decode_aux_byte(0), None);
    assert_eq!(decoder.decode_aux_byte(0), None);
    let wheel = decoder.decode_aux_byte(0xFE); // -2 raw => +2 vertical scroll
    assert_eq!(wheel, Some((PointerEventKind::Wheel, 0x01, 0, 0, 2)));
}

#[test]
fn circuit_breaker_cell_four_state_fsm_and_quarantine_recovery() {
    assert_eq!(core::mem::size_of::<CircuitBreakerCell>(), 64);
    assert_eq!(core::mem::align_of::<CircuitBreakerCell>(), 64);

    let policy = CircuitBreakerPolicy {
        failure_threshold: 2,
        cooldown_base_ticks: 10,
        cooldown_max_ticks: 80,
        backoff_shift_max: 4,
        jitter_pct: 10,
        half_open_success_threshold: 1,
        quarantine_trip_limit: 2,
        success_reset_ticks: 100,
    };
    assert!(policy.validate().is_ok());

    let mut cell = CircuitBreakerCell::new();
    assert_eq!(cell.state(), CircuitState::Closed);

    // First failure stays Closed.
    assert_eq!(
        cell.record_fault(100, 14, 0x11, &policy),
        CircuitFaultOutcome::RemainedClosed {
            consecutive_failures: 1
        }
    );
    assert_eq!(cell.state(), CircuitState::Closed);

    // Second failure trips Open (trip #1).
    let open1 = cell.record_fault(105, 14, 0x22, &policy);
    assert!(matches!(open1, CircuitFaultOutcome::TrippedOpen { .. }));
    assert_eq!(cell.state(), CircuitState::Open);
    assert!(!cell.allow_dispatch(106, &policy));

    // Cooldown elapses -> HalfOpen probe allowed -> failure trips #2 -> Quarantined!
    let retry_tick = cell.open_until_tick();
    assert!(cell.allow_dispatch(retry_tick, &policy));
    assert_eq!(cell.state(), CircuitState::HalfOpen);
    assert_eq!(
        cell.record_fault(retry_tick + 1, 14, 0x33, &policy),
        CircuitFaultOutcome::EnteredQuarantine { trip_count: 2 }
    );
    assert_eq!(cell.state(), CircuitState::Quarantined);
    assert!(!cell.allow_dispatch(retry_tick + 10_000, &policy));

    // Explicit operator reset clears quarantine back to Closed.
    assert!(cell.operator_reset(retry_tick + 10_001).is_ok());
    assert_eq!(cell.state(), CircuitState::Closed);
    assert!(cell.allow_dispatch(retry_tick + 10_002, &policy));
}
