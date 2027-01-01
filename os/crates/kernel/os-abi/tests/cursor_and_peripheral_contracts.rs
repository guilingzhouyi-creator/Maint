//! Contract tests for `-30%` default virtual cursor geometry, custom size & component rendering,
//! `CursorRuntimeSyncSlot` lock-free Domain B sync, and strict `PeripheralClass` taxonomy.

use os_abi::constants::{
    BUS_KIND_PCIE_ECAM, VIRTIO_SPEC_DEV_BLK_MODERN, VIRTIO_SPEC_DEV_GPU, VIRTIO_SPEC_DEV_INPUT,
    VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::cursor_config::{
    CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL, CURSOR_COMP_ACCENT_RING, CURSOR_COMP_BODY,
    CURSOR_COMP_DEFAULT, CURSOR_COMP_HOTSPOT_PIP, CURSOR_COMP_OUTLINE, CURSOR_COMP_SHADOW,
    CURSOR_GATE_GUI_POINTER_ACTIVE, CURSOR_GATE_VIRTUAL_IDLE_HIDE, CURSOR_IDLE_HIDE_DEFAULT_MS,
    CURSOR_IDLE_HIDE_MIN_MS, CURSOR_SIZE_PCT_DEFAULT, CURSOR_SIZE_PCT_MAX, CURSOR_SIZE_PCT_MIN,
    CURSOR_WAKE_THRESHOLD_DEFAULT_PX, CursorConfigSpec, CursorRuntimeSyncSlot,
};
use os_abi::cursor_plane::{
    CursorRenderStyle, composite_sized_cursor_row_fast, cursor_bounds_sized, cursor_effective_dims,
    eval_custom_cursor_pixel, sample_custom_cursor_bgra,
};
use os_abi::device_abi::{DeviceDesc, PeripheralActivationPolicy, PeripheralClass};

#[test]
fn native_cursor_default_is_minus_30_percent_and_4000ms_idle_hide() {
    let spec = CursorConfigSpec::SYSTEM_NATIVE_DEFAULT;
    assert!(spec.validate().is_ok());
    assert_eq!(spec.size_pct, 70);
    assert_eq!(spec.size_pct, CURSOR_SIZE_PCT_DEFAULT);
    assert_eq!(spec.idle_hide_ms, 4_000);
    assert_eq!(spec.idle_hide_ms, CURSOR_IDLE_HIDE_DEFAULT_MS);
    assert_eq!(spec.wake_threshold_px, CURSOR_WAKE_THRESHOLD_DEFAULT_PX);
    assert_eq!(spec.component_mask, CURSOR_COMP_DEFAULT);
    assert!(spec.idle_hide_enabled());

    assert_eq!(cursor_effective_dims(1, 70, 1, 1), (11, 14, 0, 0));
    assert_eq!(cursor_effective_dims(2, 70, 1, 1), (22, 28, 1, 1));
    assert_eq!(cursor_effective_dims(3, 70, 1, 1), (34, 42, 2, 2));
    // Verify 100% legacy baseline and 200% upper clamp <= 64x64.
    assert_eq!(cursor_effective_dims(2, 100, 1, 1), (32, 40, 2, 2));
    let (w200, h200, _, _) = cursor_effective_dims(3, 200, 1, 1);
    assert_eq!(w200, 64);
    assert_eq!(h200, 64);
    let b = cursor_bounds_sized(100, 200, 2, 70, 1, 1);
    assert_eq!((b.x, b.y, b.width, b.height), (99, 199, 22, 28));
}

#[test]
fn cursor_spec_normalization_and_crc_tamper_detection() {
    let mut spec = CursorConfigSpec::SYSTEM_NATIVE_DEFAULT;
    spec.size_pct = 10;
    spec.idle_hide_ms = 120;
    spec.component_mask = 0;
    spec.opacity = 10;
    spec.seal_in_place();
    assert!(spec.validate().is_ok());
    assert_eq!(spec.size_pct, CURSOR_SIZE_PCT_MIN);
    assert_eq!(spec.idle_hide_ms, CURSOR_IDLE_HIDE_MIN_MS);
    assert_eq!(spec.component_mask, CURSOR_COMP_BODY | CURSOR_COMP_OUTLINE);
    assert_eq!(spec.opacity, 64);

    // Zero idle_hide_ms disables virtual idle hide cleanly.
    spec.size_pct = 999;
    spec.idle_hide_ms = 0;
    spec.flags |= CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL;
    spec.seal_in_place();
    assert_eq!(spec.size_pct, CURSOR_SIZE_PCT_MAX);
    assert!(!spec.idle_hide_enabled());

    // Tampering invalidates CRC fail-closed.
    spec.fill_bgrx ^= 1;
    assert!(spec.validate().is_err());
}

#[test]
fn cursor_component_mask_and_custom_rendering_work_end_to_end() {
    let mut style = CursorRenderStyle::NATIVE_DEFAULT;
    style.component_mask = CURSOR_COMP_BODY | CURSOR_COMP_OUTLINE | CURSOR_COMP_HOTSPOT_PIP;
    // Hotspot pixel at (1, 1) for 2x @ 70% renders accent pip.
    let (rgb_hot, a_hot) = eval_custom_cursor_pixel(1, 1, &style);
    assert_eq!(rgb_hot, style.accent_px);
    assert_eq!(a_hot, 255);

    // Accent ring lights up pixels around radius `w/3` outside sprite body.
    style.component_mask = CURSOR_COMP_DEFAULT | CURSOR_COMP_ACCENT_RING;
    let mut ring_lit = 0usize;
    for y in 0..28 {
        for x in 0..22 {
            let p = sample_custom_cursor_bgra(x, y, &style);
            if (p & 0x00FF_FFFF) == style.accent_px && (p >> 24) > 0 {
                ring_lit += 1;
            }
        }
    }
    assert!(ring_lit > 8);

    // Fast row compositor honors component mask & preserves background when all disabled.
    let bg = [0x0011_2233u32; 22];
    let mut out_vis = [0u32; 22];
    let mut out_empty = [0u32; 22];
    let dims_vis = 22u32 | (28u32 << 8) | (u32::from(CURSOR_COMP_DEFAULT) << 16);
    let dims_none = 22u32 | (28u32 << 8);
    composite_sized_cursor_row_fast(
        4u32 << 16,
        dims_vis,
        0x0005_0810,
        0x00F4_F6FA,
        &bg,
        &mut out_vis,
    );
    composite_sized_cursor_row_fast(
        4u32 << 16,
        dims_none,
        0x0005_0810,
        0x00F4_F6FA,
        &bg,
        &mut out_empty,
    );
    assert_eq!(out_empty, bg);
    assert_ne!(out_vis, bg);
    let _ = CURSOR_COMP_SHADOW;
}

#[test]
fn cursor_runtime_sync_slot_publishes_dims_and_gui_gate_atomically() {
    let slot: CursorRuntimeSyncSlot = CursorRuntimeSyncSlot {
        seq: core::sync::atomic::AtomicU32::new(0),
        gate_flags: core::sync::atomic::AtomicU32::new(0),
        eff_dims_pack: core::sync::atomic::AtomicU32::new(0),
        idle_wake_pack: core::sync::atomic::AtomicU32::new(0),
        config_epoch: core::sync::atomic::AtomicU32::new(0),
        geom_pack: core::sync::atomic::AtomicU32::new(0),
        style_pack: core::sync::atomic::AtomicU32::new(0),
        fill_bgrx: core::sync::atomic::AtomicU32::new(0),
        outline_bgrx: core::sync::atomic::AtomicU32::new(0),
        accent_bgrx: core::sync::atomic::AtomicU32::new(0),
        hsm_packed_states: core::sync::atomic::AtomicU32::new(0),
        r0_cursor_status: core::sync::atomic::AtomicU32::new(0),
        r0_idle_hides: core::sync::atomic::AtomicU32::new(0),
        r0_pointer_quiesced_drops: core::sync::atomic::AtomicU32::new(0),
        reserved: [
            core::sync::atomic::AtomicU32::new(0),
            core::sync::atomic::AtomicU32::new(0),
        ],
    };
    let mut spec = CursorConfigSpec::SYSTEM_NATIVE_DEFAULT;
    spec.config_epoch = 3;
    spec.size_pct = 110;
    spec.seal_in_place();

    slot.publish_from_spec(&spec, 2, false, 0x0102_0304);
    assert!(!slot.gui_pointer_active_fast());
    let s0 = slot.read_consistent();
    assert!(!s0.gui_pointer_active());
    assert!(s0.virtual_idle_hide_enabled());
    assert_eq!(s0.size_pct, 110);
    assert_eq!((s0.eff_w, s0.eff_h), (35, 44));
    assert_eq!(s0.hsm_packed_states, 0x0102_0304);

    slot.publish_from_spec(&spec, 2, true, 0x0506_0708);
    assert!(slot.gui_pointer_active_fast());
    let s1 = slot.read_consistent();
    assert_eq!(
        s1.gate_flags & (CURSOR_GATE_GUI_POINTER_ACTIVE | CURSOR_GATE_VIRTUAL_IDLE_HIDE),
        CURSOR_GATE_GUI_POINTER_ACTIVE | CURSOR_GATE_VIRTUAL_IDLE_HIDE
    );
    assert_eq!(s1.config_epoch, 3);
}

#[test]
fn peripheral_classification_separates_gui_pointer_from_console_keyboard() {
    assert_eq!(
        PeripheralClass::classify_virtio_input_caps(true, false, false),
        PeripheralClass::ConsoleTextInput
    );
    assert_eq!(
        PeripheralClass::classify_virtio_input_caps(false, true, false),
        PeripheralClass::GuiPointer
    );
    assert_eq!(
        PeripheralClass::classify_virtio_input_caps(false, false, true),
        PeripheralClass::GuiPointer
    );
    assert_eq!(
        PeripheralClass::classify_virtio_input_caps(true, false, true),
        PeripheralClass::GuiPointer
    );
    assert_eq!(
        PeripheralClass::GuiPointer.activation_policy(),
        PeripheralActivationPolicy::Ring2GuiOnly
    );
    assert_eq!(
        PeripheralClass::ConsoleTextInput.activation_policy(),
        PeripheralActivationPolicy::AlwaysActive
    );

    let mut d_kbd = DeviceDesc::empty();
    d_kbd.bus_kind = BUS_KIND_PCIE_ECAM;
    d_kbd.vendor_id = VIRTIO_SPEC_PCI_VENDOR_ID;
    d_kbd.device_id = VIRTIO_SPEC_DEV_INPUT;
    d_kbd.class_code = 0x09;
    d_kbd.subclass = 0x01;
    assert_eq!(
        PeripheralClass::classify_device(&d_kbd),
        PeripheralClass::ConsoleTextInput
    );

    let mut d_ptr = d_kbd;
    d_ptr.subclass = 0x02;
    assert_eq!(
        PeripheralClass::classify_device(&d_ptr),
        PeripheralClass::GuiPointer
    );

    let mut d_gpu = DeviceDesc::empty();
    d_gpu.bus_kind = BUS_KIND_PCIE_ECAM;
    d_gpu.vendor_id = VIRTIO_SPEC_PCI_VENDOR_ID;
    d_gpu.device_id = VIRTIO_SPEC_DEV_GPU;
    d_gpu.class_code = 0x03;
    assert_eq!(
        PeripheralClass::classify_device(&d_gpu),
        PeripheralClass::DisplayScanout
    );

    let mut d_blk = DeviceDesc::empty();
    d_blk.bus_kind = BUS_KIND_PCIE_ECAM;
    d_blk.vendor_id = VIRTIO_SPEC_PCI_VENDOR_ID;
    d_blk.device_id = VIRTIO_SPEC_DEV_BLK_MODERN;
    d_blk.class_code = 0x01;
    assert_eq!(
        PeripheralClass::classify_device(&d_blk),
        PeripheralClass::BlockStorage
    );
}
