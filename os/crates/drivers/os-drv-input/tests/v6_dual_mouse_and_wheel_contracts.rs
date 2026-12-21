//! Stage V3/V4 contracts: PS/2 IntelliMouse 3B/4B wheel + sync self-heal, VirtIO-Input pointer
//! decoder, DualPointerArbitrator (MergedAggregate + IndependentDual + wheel coalescing + fault
//! isolation), and declarative multi-input DevMgr rules (including dual USB-HID mice).

use os_abi::constants::{BUS_KIND_ACPI_PLATFORM, BUS_KIND_USB_XHCI_HID, PCI_SPEC_CLASS_INPUT};
use os_abi::device_abi::{DeviceDescV2, DriverClassManagerPort};
use os_abi::pointer_abi::{
    INPUT_CAP_POINTER_REL, INPUT_CAP_WHEEL_H, INPUT_CAP_WHEEL_V, MultiPointerMode, PTR_BTN_LEFT,
    PTR_BTN_RIGHT, PTR_BTN_SIDE4, PTR_FLAG_COALESCED, PointerEventKind, PointerEventV2,
    PointerSeatRole,
};
use os_drv_input::{
    DualPointerArbitrator, InputClassManager, PointerSample, Ps2IntelliMouseFsm,
    VirtioInputEventRaw, VirtioPointerDecoder, default_multi_input_match_rules,
};

#[test]
fn ps2_intellimouse_wheel_and_sync_recovery() {
    let mut fsm = Ps2IntelliMouseFsm::new(4, false);
    // Corrupted byte lacking bit 3 (`0x08`) is dropped and counted without desyncing next packet.
    assert!(fsm.feed_byte(0x00).is_none());
    assert_eq!(fsm.resync_drops(), 1);
    // Valid 4-byte ID=3 wheel-UP packet (b0=0x09 left button + sync, dx=+4, dy=-2, z=0xFF=-1 -> wheel_v=+1).
    assert!(fsm.feed_byte(0x09).is_none());
    assert!(fsm.feed_byte(0x04).is_none());
    assert!(fsm.feed_byte(0xFE).is_none());
    let sample = fsm.feed_byte(0xFF).unwrap_or_default();
    assert_eq!(sample.dx, 4);
    assert_eq!(sample.wheel_v, 1);
    assert_eq!(sample.buttons, PTR_BTN_LEFT);

    // 5-button ID=4 horizontal wheel + side4 button.
    let mut fsm5 = Ps2IntelliMouseFsm::new(4, true);
    assert!(fsm5.feed_byte(0x08).is_none());
    assert!(fsm5.feed_byte(0x00).is_none());
    assert!(fsm5.feed_byte(0x00).is_none());
    let s5 = fsm5.feed_byte(0x12).unwrap_or_default();
    assert_eq!(s5.wheel_h, 1);
    assert_eq!(s5.buttons, PTR_BTN_SIDE4);
}

#[test]
fn virtio_pointer_and_dual_mouse_arbitrator_modes_coalesce_and_fault_isolation() {
    let mut vdec = VirtioPointerDecoder::new();
    assert!(
        vdec.feed_event(VirtioInputEventRaw {
            ev_type: 2,
            code: 8, // REL_WHEEL
            value: 2,
        })
        .is_none()
    );
    assert!(
        vdec.feed_event(VirtioInputEventRaw {
            ev_type: 1,
            code: 0x111, // BTN_RIGHT
            value: 1,
        })
        .is_none()
    );
    let vs = vdec
        .feed_event(VirtioInputEventRaw {
            ev_type: 0,
            code: 0,
            value: 0,
        })
        .unwrap_or_default();
    assert_eq!(vs.wheel_v, 2);
    assert_eq!(vs.buttons, PTR_BTN_RIGHT);

    // Attach 2 physical mice simultaneously (Mouse #0 = PS/2 Primary, Mouse #1 = USB-HID Secondary).
    let mut arb: DualPointerArbitrator<4> =
        DualPointerArbitrator::new(MultiPointerMode::MergedAggregate);
    let caps = INPUT_CAP_POINTER_REL | INPUT_CAP_WHEEL_V | INPUT_CAP_WHEEL_H;
    let att0 = arb
        .attach_device(0x201, BUS_KIND_ACPI_PLATFORM as u8, caps, 1)
        .unwrap_or_default();
    let att1 = arb
        .attach_device(0x301, BUS_KIND_USB_XHCI_HID as u8, caps, 1)
        .unwrap_or_default();
    assert_eq!(att0.seat_role, PointerSeatRole::Primary as u8);
    assert_eq!(att1.seat_role, PointerSeatRole::Secondary as u8);
    assert_eq!(arb.active_count(), 2);

    // MergedAggregate: both mice route to pointer_slot=0 while retaining distinct device_uid & seat_role.
    let e0 = arb
        .ingest_sample(
            0x201,
            PointerSample {
                wheel_v: 1,
                ..PointerSample::default()
            },
            1,
        )
        .unwrap_or_default();
    let e1 = arb
        .ingest_sample(
            0x301,
            PointerSample {
                wheel_v: -2,
                ..PointerSample::default()
            },
            1,
        )
        .unwrap_or_default();
    assert!(e0.validate().is_ok() && e1.validate().is_ok());
    assert_eq!(e0.pointer_slot, 0);
    assert_eq!(e1.pointer_slot, 0);
    assert_eq!(e0.device_uid, 0x201);
    assert_eq!(e1.device_uid, 0x301);

    // Wheel coalescing merges same-device bursts and never merges across mice!
    let mut batch = [PointerEventV2::empty(); 8];
    let mut blen = 0usize;
    assert!(arb.push_coalesced(&mut batch, &mut blen, e0));
    assert!(arb.push_coalesced(&mut batch, &mut blen, e0));
    assert!(arb.push_coalesced(&mut batch, &mut blen, e1));
    assert_eq!(blen, 2);
    assert_eq!(batch[0].wheel_v, 2);
    assert_ne!(batch[0].flags & PTR_FLAG_COALESCED, 0);
    assert_eq!(batch[1].device_uid, 0x301);
    assert_eq!(batch[1].wheel_v, -2);

    // Switch to IndependentDual: Mouse #0 -> slot 0, Mouse #1 -> slot 1 with isolated coords.
    arb.set_mode(MultiPointerMode::IndependentDual);
    let m0 = arb
        .ingest_sample(
            0x201,
            PointerSample {
                dx: 10,
                dy: -5,
                ..PointerSample::default()
            },
            2,
        )
        .unwrap_or_default();
    let m1 = arb
        .ingest_sample(
            0x301,
            PointerSample {
                dx: -3,
                dy: 7,
                ..PointerSample::default()
            },
            2,
        )
        .unwrap_or_default();
    assert_eq!(m0.pointer_slot, 0);
    assert_eq!(m1.pointer_slot, 1);
    assert_eq!(m0.event_kind, PointerEventKind::Move as u8);
    assert_eq!(
        arb.slot_by_uid(0x201).map(|s| (s.abs_x, s.abs_y)),
        Some((10, -5))
    );
    assert_eq!(
        arb.slot_by_uid(0x301).map(|s| (s.abs_x, s.abs_y)),
        Some((-3, 7))
    );

    // Fault-detach Mouse #1: Mouse #0 stays active and completely unaffected.
    let det = arb.detach_device(0x301, true, 3).unwrap_or_default();
    assert_eq!(det.event_kind, PointerEventKind::DeviceDetach as u8);
    assert_eq!(arb.active_count(), 1);
    assert!(arb.slot_by_uid(0x201).is_some());
    assert!(arb.slot_by_uid(0x301).is_none());

    // Multi-input declarative match rules bind PS/2 mouse + 2 USB-HID mice cleanly.
    let rules = default_multi_input_match_rules(0xCAFE_BABE_1234_5678);
    for r in &rules {
        assert!(r.validate().is_ok());
    }
    let mut mgr = InputClassManager::<8>::new();
    let usb_m1 = DeviceDescV2 {
        device_uid: 0x301,
        bus_kind: BUS_KIND_USB_XHCI_HID,
        class_code: 0x03,
        ..DeviceDescV2::empty()
    }
    .seal();
    let ps2_m = DeviceDescV2 {
        device_uid: 0x201,
        bus_kind: BUS_KIND_ACPI_PLATFORM,
        class_code: PCI_SPEC_CLASS_INPUT,
        subclass: 0x02,
        ..DeviceDescV2::empty()
    }
    .seal();
    assert!(mgr.build_bind_plan(&usb_m1, &rules[3]).is_ok());
    assert!(mgr.build_bind_plan(&ps2_m, &rules[2]).is_ok());
}
