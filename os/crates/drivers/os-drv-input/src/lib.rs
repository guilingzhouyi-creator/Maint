//! `os-drv-input`: Isolated CPL3 Input Driver Domain (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, depends strictly on `os-abi`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub use virtio_input::scancode_fsm;
pub use virtio_mmio::class_mgr;
pub use virtio_mmio::pointer_fsm;
pub use xhci_hid::host_loop;
pub use xhci_hid::pointer_monitor;
pub mod virtio_input;
pub mod virtio_mmio;
pub mod xhci_hid;

pub use class_mgr::{
    InputClassManager, default_input_match_rules, default_multi_input_match_rules,
};
pub use host_loop::InputDriverHost;
pub use pointer_fsm::{PointerSample, Ps2IntelliMouseFsm, VirtioPointerDecoder};
pub use pointer_monitor::{DualPointerArbitrator, PointerDeviceSlot};
pub use scancode_fsm::{ScancodeSet1Fsm, VirtioInputEventRaw, keycode_to_ascii};
pub use virtio_input::{
    DecodedInputEvent, VIRTIO_SYN_DROPPED, VirtioInputDecoder, map_evdev_to_keycode,
};
pub use virtio_mmio::{
    VIRTIO_INPUT_DMA_BYTES, VIRTIO_INPUT_EVENT_BUFS_OFF, VIRTIO_INPUT_QUEUE_SIZE,
    VIRTIO_INPUT_USED_RING_OFF, VirtioInputBarLayout, VirtioInputDeviceCaps,
    VirtioInputModernTransport,
};
pub use xhci_hid::{
    HighHzPointerPoller, XHCI_HID_MAX_EVENTS_PER_REPORT, XhciHidKeyboardDecoder,
    XhciHidMouseDecoder, hid_usage_to_keycode,
};

/// Declarative capability manifest for the Tier 1 isolated multi-source input driver domain.
pub const INPUT_DRIVER_MANIFEST: os_drv_core::DriverCapabilityManifest =
    os_drv_core::DriverCapabilityManifest {
        class_id: os_abi::device_abi::DriverClassId::INPUT,
        bus_kind: os_abi::device_abi::BusKind::USB_XHCI_HID,
        abi_version: os_abi::constants::ABI_VERSION,
        max_queue_depth: 64,
        max_dma_windows: 8,
        required_grant_flags: os_abi::driver_grant::DRIVER_GRANT_FLAG_HAS_IRQ,
        coherency: os_drv_core::DmaCoherencyPolicy::HardwareCoherent,
        supports_polling: true,
        supports_irq: true,
        poll_spins_budget: 4,
        driver_name: "os-drv-input",
    };
