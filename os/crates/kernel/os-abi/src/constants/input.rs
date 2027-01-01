//! Centralized hardware-neutral input event keycodes, modifier masks, and queue limits.

/// Maximum events buffered in one isolated `os-drv-input` SPSC driver ring (power of two).
pub const UI_INPUT_RING_CAPACITY: usize = 64;
/// Maximum raw scancode bytes drained per bounded `DriverDomainLoop` tick.
pub const UI_INPUT_MAX_DRAIN_PER_TICK: usize = 32;

/// Key event action variants (`KeyEvent::action`).
pub const KEY_ACTION_RELEASE: u8 = 0;
pub const KEY_ACTION_PRESS: u8 = 1;
pub const KEY_ACTION_REPEAT: u8 = 2;

/// Modifier bitmask (`KeyEvent::modifiers`).
pub const KEY_MOD_SHIFT: u8 = 1 << 0;
pub const KEY_MOD_CTRL: u8 = 1 << 1;
pub const KEY_MOD_ALT: u8 = 1 << 2;
pub const KEY_MOD_SUPER: u8 = 1 << 3;
pub const KEY_MOD_CAPS: u8 = 1 << 4;
pub const KEY_MOD_ALL: u8 = 0x1F;

/// Canonical hardware-neutral logical keycodes (`KeyCode`).
pub const KEY_NONE: u16 = 0;
pub const KEY_ESC: u16 = 1;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_W: u16 = 17;
pub const KEY_E: u16 = 18;
pub const KEY_T: u16 = 20;
pub const KEY_U: u16 = 22;
pub const KEY_I: u16 = 23;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LCTRL: u16 = 29;
pub const KEY_RCTRL: u16 = 97;
pub const KEY_D: u16 = 32;
pub const KEY_F: u16 = 33;
pub const KEY_L: u16 = 38;
pub const KEY_LSHIFT: u16 = 42;
pub const KEY_X: u16 = 45;
pub const KEY_C: u16 = 46;
pub const KEY_B: u16 = 48;
pub const KEY_RSHIFT: u16 = 54;
pub const KEY_LALT: u16 = 56;
pub const KEY_SPACE: u16 = 57;
pub const KEY_CAPSLOCK: u16 = 58;
pub const KEY_F1: u16 = 59;
pub const KEY_F2: u16 = 60;
pub const KEY_F3: u16 = 61;
pub const KEY_F4: u16 = 62;
pub const KEY_RALT: u16 = 100;
pub const KEY_HOME: u16 = 102;
pub const KEY_UP: u16 = 103;
pub const KEY_PGUP: u16 = 104;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_END: u16 = 107;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PGDN: u16 = 109;
pub const KEY_DELETE: u16 = 111;
pub const KEY_LSUPER: u16 = 125;
pub const KEY_RSUPER: u16 = 126;
pub const KEY_MENU: u16 = 127;

/// Ring 0 -> Ring 1 global system hotkey identifiers (`KernelUpcallKind::GlobalHotkey` detail_code).
pub const HOTKEY_ID_QUICK_MENU: u32 = 1;
pub const HOTKEY_ID_FOCUS_CYCLE: u32 = 2;

/// Domain B global hotkey enable bitmask published by Ring 1 (`SurfaceLeaseSyncSlot`).
pub const GLOBAL_HOTKEY_BIT_SUPER_X: u32 = 1 << 0;
pub const GLOBAL_HOTKEY_BIT_ALT_X: u32 = 1 << 1;
pub const GLOBAL_HOTKEY_BIT_ALT_TAB: u32 = 1 << 2;
pub const GLOBAL_HOTKEY_BIT_CUSTOM: u32 = 1 << 3;
/// Default enables BOTH `Win+X` and `Alt+X` (so WSLg/Windows hosts never lock out the quick menu) + `Alt+Tab`.
pub const GLOBAL_HOTKEY_MASK_DEFAULT: u32 =
    GLOBAL_HOTKEY_BIT_SUPER_X | GLOBAL_HOTKEY_BIT_ALT_X | GLOBAL_HOTKEY_BIT_ALT_TAB;

/// Live active input transport bitflags projected into `KernelRuntimeTelemetry`.
pub const INPUT_TRANSPORT_FLAG_PS2_TIER0: u16 = 1 << 0;
pub const INPUT_TRANSPORT_FLAG_COM1_SERIAL: u16 = 1 << 1;
pub const INPUT_TRANSPORT_FLAG_VIRTIO_KBD: u16 = 1 << 2;
pub const INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE: u16 = 1 << 3;
/// Dedicated flag distinguishing 1:1 `EV_ABS` `virtio-tablet-pci` from relative mice.
pub const INPUT_TRANSPORT_FLAG_VIRTIO_TABLET_ABS: u16 = 1 << 4;

/// Input queue grant flags (`InputQueueGrant::flags`).
pub const UI_INPUT_FLAG_PS2_LEGACY: u16 = 1 << 0;
pub const UI_INPUT_FLAG_VIRTIO_INPUT: u16 = 1 << 1;
pub const UI_INPUT_FLAG_ALL: u16 = 0x0003;
