//! `os-drv-input`: Isolated CPL3 Input Driver Domain (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, depends strictly on `os-abi`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod class_mgr;
pub mod host_loop;
pub mod pointer_fsm;
pub mod pointer_monitor;
pub mod scancode_fsm;
pub mod virtio_input;
pub mod xhci_hid;

pub use class_mgr::{
    InputClassManager, default_input_match_rules, default_multi_input_match_rules,
};
pub use host_loop::InputDriverHost;
pub use pointer_fsm::{PointerSample, Ps2IntelliMouseFsm, VirtioPointerDecoder};
pub use pointer_monitor::{DualPointerArbitrator, PointerDeviceSlot};
pub use scancode_fsm::{ScancodeSet1Fsm, VirtioInputEventRaw, keycode_to_ascii};
pub use virtio_input::{DecodedInputEvent, VirtioInputDecoder, map_evdev_to_keycode};
pub use xhci_hid::{
    XHCI_HID_MAX_EVENTS_PER_REPORT, XhciHidKeyboardDecoder, XhciHidMouseDecoder,
    hid_usage_to_keycode,
};
