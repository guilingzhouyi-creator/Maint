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

#[test]
fn virtio_input_modern_abs_info_probe_coalescing_and_super_key_contracts() {
    use core::cell::RefCell;
    use os_abi::block_abi::{DmaRegionPort, MmioWidth, MmioWindowPort};
    use os_abi::constants::{KEY_LSUPER, KEY_MENU, KEY_MOD_SUPER, KEY_RSUPER};
    use os_abi::error::KernelErrorCode;
    use os_drv_input::{
        VIRTIO_INPUT_DMA_BYTES, VIRTIO_INPUT_EVENT_BUFS_OFF, VIRTIO_INPUT_QUEUE_SIZE,
        VIRTIO_INPUT_USED_RING_OFF, VirtioInputBarLayout, VirtioInputModernTransport,
    };

    struct MockTabletMmio {
        select: RefCell<u8>,
        subsel: RefCell<u8>,
        status: RefCell<u8>,
        notify_count: RefCell<u32>,
    }

    impl MmioWindowPort for MockTabletMmio {
        fn read(&self, offset: usize, _width: MmioWidth) -> Result<u64, KernelErrorCode> {
            match offset {
                0x004 => Ok(0x3), // VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM
                0x014 => Ok(u64::from(*self.status.borrow())),
                0x018 => Ok(u64::from(VIRTIO_INPUT_QUEUE_SIZE)),
                0x202 => {
                    let sel = *self.select.borrow();
                    let sub = *self.subsel.borrow();
                    match (sel, sub) {
                        // EV_KEY (buttons) and EV_ABS present.
                        (0x11, 0x01 | 0x03) => Ok(1),
                        (0x12, 0x00 | 0x01) => Ok(20), // ABS_INFO size >= 8
                        _ => Ok(0),
                    }
                }
                0x208 => match *self.subsel.borrow() {
                    0x00 => Ok(100), // abs_x min
                    0x01 => Ok(200), // abs_y min
                    _ => Ok(0),
                },
                0x20C => match *self.subsel.borrow() {
                    0x00 => Ok(4195), // abs_x max (span = 4095)
                    0x01 => Ok(2247), // abs_y max (span = 2047)
                    _ => Ok(0),
                },
                _ => Ok(0),
            }
        }

        fn write(&self, offset: usize, _width: MmioWidth, val: u64) -> Result<(), KernelErrorCode> {
            match offset {
                0x014 => *self.status.borrow_mut() = val as u8,
                0x100 => *self.notify_count.borrow_mut() += 1,
                0x200 => *self.select.borrow_mut() = val as u8,
                0x201 => *self.subsel.borrow_mut() = val as u8,
                _ => {}
            }
            Ok(())
        }

        fn len(&self) -> usize {
            0x1000
        }
    }

    struct MockDma {
        buf: std::rc::Rc<RefCell<[u8; VIRTIO_INPUT_DMA_BYTES]>>,
        iova: u64,
    }

    impl DmaRegionPort for MockDma {
        fn iova_base(&self) -> u64 {
            self.iova
        }
        fn len(&self) -> usize {
            VIRTIO_INPUT_DMA_BYTES
        }
        fn read_bytes(&self, offset: usize, out: &mut [u8]) -> Result<(), KernelErrorCode> {
            out.copy_from_slice(&self.buf.borrow()[offset..offset + out.len()]);
            Ok(())
        }
        fn write_bytes(&mut self, offset: usize, data: &[u8]) -> Result<(), KernelErrorCode> {
            self.buf.borrow_mut()[offset..offset + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn fence_release(&self) {}
        fn fence_acquire(&self) {}
    }

    let mmio = MockTabletMmio {
        select: RefCell::new(0),
        subsel: RefCell::new(0),
        status: RefCell::new(0),
        notify_count: RefCell::new(0),
    };
    let dma_buf = std::rc::Rc::new(RefCell::new([0u8; VIRTIO_INPUT_DMA_BYTES]));
    let dma = MockDma {
        buf: std::rc::Rc::clone(&dma_buf),
        iova: 0x0010_0000,
    };
    let layout = VirtioInputBarLayout {
        common_off: 0x000,
        notify_off: 0x100,
        notify_off_multiplier: 4,
        device_off: 0x200,
    };
    let init_res = VirtioInputModernTransport::init(mmio, dma, layout, 0x1052_0001, 0, true);
    assert!(init_res.is_ok(), "tablet transport init must succeed");
    let Ok(mut tr) = init_res else {
        return;
    };
    assert!(tr.is_ready());
    assert!(tr.supports_abs_pointer());
    assert_eq!(tr.caps().abs_x_min, 100);
    assert_eq!(tr.caps().abs_x_max, 4195);
    assert_eq!(tr.caps().abs_y_min, 200);
    assert_eq!(tr.caps().abs_y_max, 2247);

    // Inject 2 consecutive pure EV_ABS moves + 1 BTN_LEFT press into the VirtIO used ring:
    // poll_decoded MUST coalesce the 2 pure moves into the latest move while preserving the button edge!
    {
        let mut raw_buf = dma_buf.borrow_mut();
        let pkts: [(u16, u16, u32); 8] = [
            (VIRTIO_EV_ABS, VIRTIO_ABS_X, 1000),
            (VIRTIO_EV_ABS, VIRTIO_ABS_Y, 600),
            (VIRTIO_EV_SYN, VIRTIO_SYN_REPORT, 0),
            (VIRTIO_EV_ABS, VIRTIO_ABS_X, 4195),
            (VIRTIO_EV_ABS, VIRTIO_ABS_Y, 2247),
            (VIRTIO_EV_SYN, VIRTIO_SYN_REPORT, 0),
            (VIRTIO_EV_KEY, VIRTIO_BTN_LEFT, 1),
            (VIRTIO_EV_SYN, VIRTIO_SYN_REPORT, 0),
        ];
        for (i, (et, code, val)) in pkts.iter().enumerate() {
            let off = VIRTIO_INPUT_EVENT_BUFS_OFF + i * 8;
            raw_buf[off..off + 2].copy_from_slice(&et.to_le_bytes());
            raw_buf[off + 2..off + 4].copy_from_slice(&code.to_le_bytes());
            raw_buf[off + 4..off + 8].copy_from_slice(&val.to_le_bytes());
            let uoff = VIRTIO_INPUT_USED_RING_OFF + 4 + i * 8;
            raw_buf[uoff..uoff + 4].copy_from_slice(&(i as u32).to_le_bytes());
            raw_buf[uoff + 4..uoff + 8].copy_from_slice(&8u32.to_le_bytes());
        }
        raw_buf[VIRTIO_INPUT_USED_RING_OFF + 2..VIRTIO_INPUT_USED_RING_OFF + 4]
            .copy_from_slice(&8u16.to_le_bytes());
    }
    let mut polled = [None; 8];
    let poll_res = tr.poll_decoded(5, 99, &mut polled);
    assert_eq!(
        poll_res,
        Ok(2),
        "2 pure abs moves coalesce to 1 + 1 button edge"
    );
    assert!(matches!(
        polled[0],
        Some(DecodedInputEvent::Pointer(p)) if p.event_kind == PointerEventKind::Move as u8 && p.dx == 32_767 && p.dy == 32_767
    ));
    assert!(matches!(
        polled[1],
        Some(DecodedInputEvent::Pointer(p)) if p.event_kind == PointerEventKind::Button as u8 && p.buttons == PTR_BTN_LEFT && p.dx == 32_767 && p.dy == 32_767
    ));

    // Axis normalization boundaries & midpoint check.
    assert_eq!(VirtioInputDecoder::normalize_abs_axis(100, 100, 4195), 0);
    assert_eq!(
        VirtioInputDecoder::normalize_abs_axis(4195, 100, 4195),
        32_767
    );
    assert_eq!(
        VirtioInputDecoder::normalize_abs_axis(9999, 100, 4195),
        32_767
    );
    assert_eq!(VirtioInputDecoder::normalize_abs_axis(0, 100, 4195), 0);

    // Verify Super / Menu evdev codes & modifier tracking.
    let mut dec = VirtioInputDecoder::new(0x1052_0002, 0);
    let k_sup = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_KEY,
            code: 125,
            value: 1,
        },
        1,
        10,
    );
    assert!(matches!(
        k_sup,
        Some(DecodedInputEvent::Key(k)) if k.keycode == KEY_LSUPER && (k.modifiers & KEY_MOD_SUPER) != 0
    ));
    let k_rsup = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_KEY,
            code: 126,
            value: 1,
        },
        1,
        11,
    );
    assert!(matches!(k_rsup, Some(DecodedInputEvent::Key(k)) if k.keycode == KEY_RSUPER));
    let k_menu = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_KEY,
            code: 127,
            value: 1,
        },
        1,
        12,
    );
    assert!(matches!(k_menu, Some(DecodedInputEvent::Key(k)) if k.keycode == KEY_MENU));

    // Verify pure-move coalescing helper never coalesces Button/Wheel/Relative frames.
    let mut abs_dec = VirtioInputDecoder::new(0x1052_0003, 0);
    abs_dec.configure_abs_bounds(100, 4195, 200, 2247);
    let _ = abs_dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_ABS,
            code: VIRTIO_ABS_X,
            value: 2148,
        },
        2,
        1,
    );
    let _ = abs_dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_ABS,
            code: VIRTIO_ABS_Y,
            value: 1224,
        },
        2,
        1,
    );
    let mv = abs_dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_SYN,
            code: VIRTIO_SYN_REPORT,
            value: 0,
        },
        2,
        1,
    );
    assert!(matches!(mv, Some(DecodedInputEvent::Pointer(_))));
    let Some(DecodedInputEvent::Pointer(mv_ev)) = mv else {
        return;
    };
    assert!(VirtioInputDecoder::is_pure_abs_move(&mv_ev));
    assert!((mv_ev.dx - 16_384).abs() <= 8);
    assert!((mv_ev.dy - 16_384).abs() <= 16);

    let _ = abs_dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_KEY,
            code: VIRTIO_BTN_LEFT,
            value: 1,
        },
        2,
        2,
    );
    let btn = abs_dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_SYN,
            code: VIRTIO_SYN_REPORT,
            value: 0,
        },
        2,
        2,
    );
    assert!(matches!(btn, Some(DecodedInputEvent::Pointer(_))));
    let Some(DecodedInputEvent::Pointer(btn_ev)) = btn else {
        return;
    };
    assert!(!VirtioInputDecoder::is_pure_abs_move(&btn_ev));
    assert_eq!(btn_ev.flags & PTR_FLAG_RELATIVE, 0);
    assert_eq!(btn_ev.dx, mv_ev.dx);
    assert_eq!(btn_ev.dy, mv_ev.dy);
}

#[test]
fn virtio_input_64_desc_capacity_and_syn_dropped_clears_sticky_latches() {
    use os_drv_input::{VIRTIO_INPUT_QUEUE_SIZE, VIRTIO_SYN_DROPPED};

    assert_eq!(VIRTIO_INPUT_QUEUE_SIZE, 64);
    let mut dec = VirtioInputDecoder::new(1, 0);
    // Hold Left Shift + Left Mouse Button down.
    let _ = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_KEY,
            code: 42, // Left Shift
            value: 1,
        },
        1,
        1,
    );
    let _ = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_KEY,
            code: VIRTIO_BTN_LEFT,
            value: 1,
        },
        1,
        2,
    );
    let _ = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_SYN,
            code: VIRTIO_SYN_REPORT,
            value: 0,
        },
        1,
        2,
    );
    // Inject VIRTIO_SYN_DROPPED (evdev overflow): must reset transient sticky state cleanly.
    let dropped = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_SYN,
            code: VIRTIO_SYN_DROPPED,
            value: 0,
        },
        1,
        3,
    );
    assert!(dropped.is_none());

    // Subsequent relative move must report buttons == 0 (no stuck left-button drag!).
    let _ = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_REL,
            code: VIRTIO_REL_X,
            value: 5,
        },
        1,
        4,
    );
    let mv = dec.feed_raw(
        VirtioInputEventRaw {
            ev_type: VIRTIO_EV_SYN,
            code: VIRTIO_SYN_REPORT,
            value: 0,
        },
        1,
        4,
    );
    assert!(matches!(
        mv,
        Some(DecodedInputEvent::Pointer(p)) if p.buttons == 0 && p.dx == 5
    ));
}
