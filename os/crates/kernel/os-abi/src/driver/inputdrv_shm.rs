//! Dedicated 4 KiB SHM portal between Ring 0/1 and isolated CPL3 `INPUTDRV.ELF` (`CR3 #5 / ASID=5`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, and completely unmapped from
//! Ring 2 `CONSOLE.ELF` / `EXPLORER.ELF`. Tier 0 emergency COM1 + PS/2 fallback stays in Ring 0
//! so an `INPUTDRV.ELF` crash never locks out the operator.

use crate::constants::ABI_VERSION;
use crate::input_abi::KeyEvent;
use crate::pointer_abi::PointerEvent;

/// 4-byte portal magic (`0x494E_5054`) for [`InputDrvPortal`].
pub const INPUTDRV_PORTAL_MAGIC: u32 = 0x494E_5054;
/// Total mapped SHM portal size (single 4 KiB page).
pub const INPUTDRV_SHM_BYTES: usize = 4096;

/// Lifecycle state constants for `InputDrvPortal::state`.
pub const INPUTDRV_STATE_UNBOUND: u16 = 0;
pub const INPUTDRV_STATE_READY: u16 = 1;
pub const INPUTDRV_STATE_FAULTED: u16 = 2;
pub const INPUTDRV_STATE_QUARANTINED: u16 = 3;

/// Input transport protocol selector for raw 8-byte packets or PCIe Modern VirtIO-Input grants.
pub const INPUTDRV_TRANSPORT_VIRTIO_INPUT: u16 = 1;
pub const INPUTDRV_TRANSPORT_XHCI_HID_KBD: u16 = 2;
pub const INPUTDRV_TRANSPORT_XHCI_HID_MOUSE: u16 = 3;
/// Modern VirtIO 1.2 `EV_ABS` absolute tablet (`virtio-tablet-pci`) active inside `drv.input`.
pub const INPUTDRV_TRANSPORT_VIRTIO_TABLET: u16 = 4;

/// High bit of `InputDeviceGrant::device_uid` indicating mandatory VT-d `VIRTIO_F_ACCESS_PLATFORM`.
pub const INPUT_DEV_UID_FLAG_IOMMU: u32 = 1 << 31;

/// Fixed bounded ring capacities inside the single 4 KiB portal page.
pub const INPUTDRV_RAW_RING_SLOTS: usize = 64;
pub const INPUTDRV_KEY_RING_SLOTS: usize = 32;
pub const INPUTDRV_PTR_RING_SLOTS: usize = 32;
/// Maximum simultaneous PCIe Modern VirtIO-Input devices granted into `INPUTDRV.ELF` (kbd + mouse + tablet).
pub const INPUTDRV_MAX_DEVICES: usize = 3;
/// Stride in bytes of one [`InputDeviceGrant`] inside `InputDrvPortal::device_grants`.
pub const INPUTPORTAL_DEV_GRANT_STRIDE: usize = 48;

/// Canonical byte offsets for zero-unsafe `CheckedMmioWindow` access in `os-inputdrv-bin`.
pub const INPUTPORTAL_OFF_MAGIC: usize = 0;
pub const INPUTPORTAL_OFF_ABI_VER: usize = 4;
pub const INPUTPORTAL_OFF_STATE: usize = 6;
pub const INPUTPORTAL_OFF_GRANT_EPOCH: usize = 8;
pub const INPUTPORTAL_OFF_TRANSPORT_KIND: usize = 12;
pub const INPUTPORTAL_OFF_DRIVER_READY: usize = 14;
pub const INPUTPORTAL_OFF_DEVICE_COUNT: usize = 15;
pub const INPUTPORTAL_OFF_RAW_PROD_HEAD: usize = 16;
pub const INPUTPORTAL_OFF_RAW_CONS_TAIL: usize = 20;
pub const INPUTPORTAL_OFF_KEY_PROD_HEAD: usize = 24;
pub const INPUTPORTAL_OFF_KEY_CONS_TAIL: usize = 28;
pub const INPUTPORTAL_OFF_PTR_PROD_HEAD: usize = 32;
pub const INPUTPORTAL_OFF_PTR_CONS_TAIL: usize = 36;
pub const INPUTPORTAL_OFF_PROCESSED_EVENTS: usize = 40;
pub const INPUTPORTAL_OFF_MALFORMED_DROPS: usize = 48;
pub const INPUTPORTAL_OFF_FOCUS_GEN: usize = 56;
pub const INPUTPORTAL_OFF_RAW_RING: usize = 64;
pub const INPUTPORTAL_OFF_KEY_RING: usize = 576;
pub const INPUTPORTAL_OFF_PTR_RING: usize = 1600;
pub const INPUTPORTAL_OFF_DEV_GRANTS: usize = 2624;
/// GUI peripheral gate word (`bit 0 = GuiPointer active`; `0` quiesces all `GuiPointer` hardware).
pub const INPUTPORTAL_OFF_PERIPHERAL_GATE: usize = 2768;
/// Counter of hardware pointer polls skipped while `GuiPointer` is quiesced outside Ring 2 GUI.
pub const INPUTPORTAL_OFF_GUI_QUIESCED_SKIPS: usize = 2772;
/// Bitmask of `PeripheralClass` active transports (`bit 0..3`: per-slot `PeripheralClass` byte).
pub const INPUTPORTAL_OFF_DEV_CLASSES: usize = 2776;
/// Active hardware transport capability bits (`INPUT_TRANSPORT_FLAG_*`) reported truthfully by `INPUTDRV`.
pub const INPUTPORTAL_OFF_HW_TRANSPORT_MASK: usize = 2780;
/// Symmetric 16-slot control SQ/CQ header & ring offsets inside existing 4 KiB page (`2784..3840`, +0 pages).
pub const INPUTDRV_CTRL_RING_SLOTS: usize = 16;
pub const INPUTPORTAL_OFF_CTRL_SQ_HEAD: usize = 2784;
pub const INPUTPORTAL_OFF_CTRL_SQ_TAIL: usize = 2788;
pub const INPUTPORTAL_OFF_CTRL_CQ_HEAD: usize = 2792;
pub const INPUTPORTAL_OFF_CTRL_CQ_TAIL: usize = 2796;
pub const INPUTPORTAL_OFF_CTRL_ACK_EPOCH: usize = 2800;
pub const INPUTPORTAL_OFF_HOST_STATE: usize = 2804;
pub const INPUTPORTAL_OFF_CTRL_SQ_RING: usize = 2816;
pub const INPUTPORTAL_OFF_CTRL_CQ_RING: usize = 3328;

/// Symmetric `InputCtrlSqeDesc::opcode` values (`Ring 0/1 -> INPUTDRV`).
pub const INPUT_CTRL_OP_NOP: u16 = 0;
pub const INPUT_CTRL_OP_GATE_SYNC: u16 = 1;
pub const INPUT_CTRL_OP_RESET_TRANSIENT: u16 = 2;
pub const INPUT_CTRL_OP_QUERY_HEALTH: u16 = 3;

/// 32-byte symmetric control SQE submitted to `INPUTDRV.ELF` (`16 x 32 B = 512 B`).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InputCtrlSqeDesc {
    pub req_seq: u32,
    pub opcode: u16,
    pub flags: u16,
    pub arg0: u64,
    pub arg1: u64,
    pub gate_epoch: u32,
    pub reserved: u32,
}

/// 32-byte symmetric control CQE completed by `INPUTDRV.ELF` (`16 x 32 B = 512 B`).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InputCtrlCqeDesc {
    pub req_seq: u32,
    pub ack_epoch: u32,
    pub dev_mask: u32,
    pub status: u16,
    pub host_state: u16,
    pub err_code: u32,
    pub processed_lo: u32,
    pub reserved: [u32; 2],
}

const _: () = {
    assert!(core::mem::size_of::<InputCtrlSqeDesc>() == 32);
    assert!(core::mem::size_of::<InputCtrlCqeDesc>() == 32);
    assert!(
        INPUTPORTAL_OFF_CTRL_SQ_RING + INPUTDRV_CTRL_RING_SLOTS * 32
            == INPUTPORTAL_OFF_CTRL_CQ_RING
    );
    assert!(INPUTPORTAL_OFF_CTRL_CQ_RING + INPUTDRV_CTRL_RING_SLOTS * 32 <= INPUTDRV_SHM_BYTES);
};

/// Bit inside `INPUTPORTAL_OFF_PERIPHERAL_GATE` permitting `GuiPointer` motion/click polling.
pub const INPUT_GATE_BIT_GUI_POINTER_ACTIVE: u32 = 1 << 0;
/// Bit inside `INPUTPORTAL_OFF_PERIPHERAL_GATE` permitting wheel-only viewport scrolling
/// (enabled in both Ring 2 GUI and `SESS_FULLSCREEN_CONSOLE` while Tier 6 cursor stays hidden).
pub const INPUT_GATE_BIT_VIEWPORT_SCROLL: u32 = 1 << 1;
/// Diagnostic mirror bit indicating Domain 4 `CursorLifecycleHsm` permits Tier 6 cursor plane visibility.
pub const INPUT_GATE_BIT_CURSOR_PLANE_VISIBLE: u32 = 1 << 2;

/// 48-byte PCIe Modern VirtIO-Input BAR/DMA grant descriptor written by Ring 0 into `InputDrvPortal`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputDeviceGrant {
    pub bar_user_va: u64,
    pub dma_user_va: u64,
    pub dma_iova_base: u64,
    pub bar_len_bytes: u32,
    pub common_off: u32,
    pub notify_off: u32,
    pub notify_mult: u32,
    pub device_off: u32,
    pub device_uid: u32,
}

impl InputDeviceGrant {
    pub const EMPTY: Self = Self {
        bar_user_va: 0,
        dma_user_va: 0,
        dma_iova_base: 0,
        bar_len_bytes: 0,
        common_off: 0,
        notify_off: 0,
        notify_mult: 0,
        device_off: 0,
        device_uid: 0,
    };
}

/// Single-page (4 KiB) portal for isolated Tier 1 `INPUTDRV.ELF` (VirtIO-Input / xHCI HID).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct InputDrvPortal {
    pub magic: u32,
    pub abi_version: u16,
    pub state: u16,
    pub grant_epoch: u32,
    pub transport_kind: u16,
    pub driver_ready: u8,
    pub device_count: u8,
    pub raw_prod_head: u32,
    pub raw_cons_tail: u32,
    pub key_prod_head: u32,
    pub key_cons_tail: u32,
    pub ptr_prod_head: u32,
    pub ptr_cons_tail: u32,
    pub processed_events: u64,
    pub malformed_drops: u64,
    pub focus_generation: u64,
    pub raw_packets: [[u8; 8]; INPUTDRV_RAW_RING_SLOTS],
    pub key_events: [KeyEvent; INPUTDRV_KEY_RING_SLOTS],
    pub ptr_events: [PointerEvent; INPUTDRV_PTR_RING_SLOTS],
    pub device_grants: [InputDeviceGrant; INPUTDRV_MAX_DEVICES],
    pub peripheral_gate: u32,
    pub gui_quiesced_skips: u32,
    pub dev_classes_packed: u32,
    pub hw_transport_mask: u32,
}

const _: () = {
    assert!(core::mem::size_of::<KeyEvent>() == 32);
    assert!(core::mem::size_of::<PointerEvent>() == 32);
    assert!(core::mem::size_of::<InputDeviceGrant>() == 48);
    assert!(core::mem::offset_of!(InputDrvPortal, raw_packets) == INPUTPORTAL_OFF_RAW_RING);
    assert!(core::mem::offset_of!(InputDrvPortal, key_events) == INPUTPORTAL_OFF_KEY_RING);
    assert!(core::mem::offset_of!(InputDrvPortal, ptr_events) == INPUTPORTAL_OFF_PTR_RING);
    assert!(core::mem::offset_of!(InputDrvPortal, device_grants) == INPUTPORTAL_OFF_DEV_GRANTS);
    assert!(
        core::mem::offset_of!(InputDrvPortal, peripheral_gate) == INPUTPORTAL_OFF_PERIPHERAL_GATE
    );
    assert!(
        core::mem::offset_of!(InputDrvPortal, gui_quiesced_skips)
            == INPUTPORTAL_OFF_GUI_QUIESCED_SKIPS
    );
    assert!(
        core::mem::offset_of!(InputDrvPortal, dev_classes_packed) == INPUTPORTAL_OFF_DEV_CLASSES
    );
    assert!(
        core::mem::offset_of!(InputDrvPortal, hw_transport_mask)
            == INPUTPORTAL_OFF_HW_TRANSPORT_MASK
    );
    assert!(core::mem::size_of::<InputDrvPortal>() <= INPUTDRV_SHM_BYTES);
};

impl InputDrvPortal {
    #[must_use]
    pub const fn new_empty(transport_kind: u16, grant_epoch: u32) -> Self {
        Self {
            magic: INPUTDRV_PORTAL_MAGIC,
            abi_version: ABI_VERSION,
            state: INPUTDRV_STATE_UNBOUND,
            grant_epoch,
            transport_kind,
            driver_ready: 0,
            device_count: 0,
            raw_prod_head: 0,
            raw_cons_tail: 0,
            key_prod_head: 0,
            key_cons_tail: 0,
            ptr_prod_head: 0,
            ptr_cons_tail: 0,
            processed_events: 0,
            malformed_drops: 0,
            focus_generation: 1,
            raw_packets: [[0u8; 8]; INPUTDRV_RAW_RING_SLOTS],
            key_events: [KeyEvent::empty(); INPUTDRV_KEY_RING_SLOTS],
            ptr_events: [PointerEvent::empty(); INPUTDRV_PTR_RING_SLOTS],
            device_grants: [InputDeviceGrant::EMPTY; INPUTDRV_MAX_DEVICES],
            peripheral_gate: 0,
            gui_quiesced_skips: 0,
            dev_classes_packed: 0,
            hw_transport_mask: 0,
        }
    }
}
