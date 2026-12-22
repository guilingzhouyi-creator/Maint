//! M4 contracts: OASIS VirtIO 1.2 Input (`EV_KEY`/`EV_REL`/`EV_ABS`/`EV_SYN`) and
//! USB xHCI HID 1.11 Boot Protocol keyboard/mouse zero-alloc decoders.

use os_abi::constants::{KEY_CAPSLOCK, KEY_LSHIFT, KEY_MOD_CAPS, KEY_MOD_SHIFT};
use os_abi::input_abi::{KeyAction, KeyEvent};
use os_abi::pointer_abi::{
    PTR_BTN_LEFT, PTR_BTN_RIGHT, PTR_FLAG_HIGH_RES_WHEEL, PTR_FLAG_RELATIVE, PointerEventKind,
};
use os_drv_input::virtio_input::{
    VIRTIO_ABS_X, VIRTIO_ABS_Y, VIRTIO_BTN_LEFT, VIRTIO_EV_ABS, VIRTIO_EV_KEY, VIRTIO_EV_REL,
    VIRTIO_EV_SYN, VIRTIO_REL_WHEEL_HI_RES, VIRTIO_REL_X, VIRTIO_REL_Y, VIRTIO_SYN_REPORT,
};
use os_drv_input::{
    DecodedInputEvent, VirtioInputDecoder, VirtioInputEventRaw, XHCI_HID_MAX_EVENTS_PER_REPORT,
    XhciHidKeyboardDecoder, XhciHidMouseDecoder,
};

#[test]
fn virtio_input_decodes_keys_modifiers_coalesced_rel_wheel_and_abs_tablet() {
    let mut dec = VirtioInputDecoder::new(0x1052_0001, 0);

    // 1. Shift + 'a' -> 'A' with KEY_MOD_SHIFT.
    let shift_dn = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_KEY,
            code: KEY_LSHIFT,
            value: 1,
        },
        7,
        100,
    );
    assert!(matches!(shift_dn, Some(DecodedInputEvent::Key(_))));
    let key_a = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_KEY,
            code: 0x1E, // EVDEV KEY_A
            value: 1,
        },
        7,
        101,
    );
    assert!(matches!(key_a, Some(DecodedInputEvent::Key(_))));
    if let Some(DecodedInputEvent::Key(k)) = key_a {
        assert_eq!(k.action, KeyAction::Press as u8);
        assert_eq!(k.modifiers, KEY_MOD_SHIFT);
        assert_eq!(k.utf8_scalar, u32::from(b'A'));
        assert_eq!(k.focus_generation, 7);
    }

    // 2. Coalesced REL_X + REL_Y + BTN_LEFT + hi-res wheel flushed on EV_SYN.
    assert!(
        dec.feed_raw(
            VirtioInputEventRaw {
                ev_type: VIRTIO_EV_KEY,
                code: VIRTIO_BTN_LEFT,
                value: 1,
            },
            7,
            102
        )
        .is_none()
    );
    assert!(
        dec.feed_raw(
            VirtioInputEventRaw {
                ev_type: VIRTIO_EV_REL,
                code: VIRTIO_REL_X,
                value: 12,
            },
            7,
            102
        )
        .is_none()
    );
    assert!(
        dec.feed_raw(
            VirtioInputEventRaw {
                ev_type: VIRTIO_EV_REL,
                code: VIRTIO_REL_Y,
                value: (-5i32) as u32,
            },
            7,
            102
        )
        .is_none()
    );
    assert!(
        dec.feed_raw(
            VirtioInputEventRaw {
                ev_type: VIRTIO_EV_REL,
                code: VIRTIO_REL_WHEEL_HI_RES,
                value: 120,
            },
            7,
            102
        )
        .is_none()
    );
    let syn = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_SYN,
            code: VIRTIO_SYN_REPORT,
            value: 0,
        },
        7,
        103,
    );
    assert!(matches!(syn, Some(DecodedInputEvent::Pointer(_))));
    if let Some(DecodedInputEvent::Pointer(p)) = syn {
        assert_eq!(p.event_kind, PointerEventKind::Wheel as u8);
        assert_eq!(p.flags, PTR_FLAG_RELATIVE | PTR_FLAG_HIGH_RES_WHEEL);
        assert_eq!(p.buttons, PTR_BTN_LEFT);
        assert_eq!(p.dx, 12);
        assert_eq!(p.dy, -5);
        assert_eq!(p.wheel_v, 120);
    }

    // 3. Absolute tablet coordinates clamp at 32767.
    let _ = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_ABS,
            code: VIRTIO_ABS_X,
            value: 99_999,
        },
        7,
        104,
    );
    let _ = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_ABS,
            code: VIRTIO_ABS_Y,
            value: 16_384,
        },
        7,
        104,
    );
    let abs_syn = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_SYN,
            code: VIRTIO_SYN_REPORT,
            value: 0,
        },
        7,
        105,
    );
    assert!(matches!(abs_syn, Some(DecodedInputEvent::Pointer(_))));
    if let Some(DecodedInputEvent::Pointer(p)) = abs_syn {
        assert_eq!(p.event_kind, PointerEventKind::Move as u8);
        assert_eq!(p.flags & PTR_FLAG_RELATIVE, 0);
        assert_eq!(p.dx, 32_767);
        assert_eq!(p.dy, 16_384);
    }
}

#[test]
fn xhci_hid_boot_keyboard_and_mouse_decode_diffs_rollover_and_wheel() {
    let mut kbd = XhciHidKeyboardDecoder::new();
    let mut out = [KeyEvent::empty(); XHCI_HID_MAX_EVENTS_PER_REPORT];

    // 1. Phantom ErrorRollOver (0x01) is dropped cleanly without mutating key state.
    let n_err = kbd.decode_report([0, 0, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01], 3, 10, &mut out);
    assert_eq!(n_err, 0);
    assert_eq!(kbd.rollover_drops(), 1);

    // 2. Press 'a' (usage 0x04) + CapsLock (0x39), then release 'a' & press 'b' (0x05).
    let n1 = kbd.decode_report([0x00, 0, 0x04, 0x39, 0, 0, 0, 0], 3, 11, &mut out);
    assert_eq!(n1, 2);
    assert_eq!(out[0].utf8_scalar, u32::from(b'a'));
    assert_eq!(out[1].keycode, KEY_CAPSLOCK);
    assert_eq!(out[1].modifiers, KEY_MOD_CAPS);

    let n2 = kbd.decode_report([0x00, 0, 0x05, 0, 0, 0, 0, 0], 3, 12, &mut out);
    assert_eq!(n2, 3); // release 'a', release CapsLock, press 'B' (with CapsLock latched)
    assert_eq!(out[0].action, KeyAction::Release as u8);
    assert_eq!(out[1].action, KeyAction::Release as u8);
    assert_eq!(out[2].action, KeyAction::Press as u8);
    assert_eq!(out[2].utf8_scalar, u32::from(b'B'));

    // 3. Boot mouse 4-byte report with right button + relative delta + wheel.
    let mut mouse = XhciHidMouseDecoder::new(0x0001_0002, 0);
    let ev = mouse.decode_report(&[PTR_BTN_RIGHT, 0xFE, 0x05, 0x01], 3);
    assert!(ev.is_some());
    if let Some(p) = ev {
        assert_eq!(p.event_kind, PointerEventKind::Wheel as u8);
        assert_eq!(p.buttons, PTR_BTN_RIGHT);
        assert_eq!(p.dx, -2);
        assert_eq!(p.dy, 5);
        assert_eq!(p.wheel_v, 1);
    }
}
