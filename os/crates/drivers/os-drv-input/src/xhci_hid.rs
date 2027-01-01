//! USB HID 1.11 Boot Protocol keyboard & mouse decoders for xHCI (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).
//!
//! Decodes standard 8-byte boot keyboard reports (with 6-key rollover diffing and `0x01` phantom
//! error filtering) and 3/4-byte boot mouse reports into GateOS `KeyEvent` and `PointerEvent`.

use os_abi::constants::{
    KEY_BACKSPACE, KEY_CAPSLOCK, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_F1,
    KEY_HOME, KEY_LEFT, KEY_MOD_ALT, KEY_MOD_CAPS, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_PGDN, KEY_PGUP,
    KEY_RIGHT, KEY_SPACE, KEY_TAB, KEY_UP,
};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::pointer_abi::{
    PTR_BTN_ALL, PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole,
};

use crate::scancode_fsm::keycode_to_ascii;

/// Bounded output batch from one 8-byte USB HID Boot Keyboard report (up to 6 releases + 6 presses).
pub const XHCI_HID_MAX_EVENTS_PER_REPORT: usize = 12;

/// USB HID Usage ID `0x01` (`ErrorRollOver`): ignore entire report without mutating state.
const HID_ERR_ROLLOVER: u8 = 0x01;

/// Pure safe USB HID 1.11 Boot Protocol keyboard decoder (8-byte `[mods, resv, k0..k5]`).
#[derive(Debug, Clone, Copy, Default)]
pub struct XhciHidKeyboardDecoder {
    prev_keys: [u8; 6],
    caps_lock: bool,
    rollover_drops: u64,
}

impl XhciHidKeyboardDecoder {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            prev_keys: [0u8; 6],
            caps_lock: false,
            rollover_drops: 0,
        }
    }

    #[must_use]
    pub const fn rollover_drops(&self) -> u64 {
        self.rollover_drops
    }

    /// Decode one 8-byte boot keyboard report into `out`, returning the number of emitted `KeyEvent`s.
    pub fn decode_report(
        &mut self,
        report: [u8; 8],
        focus_generation: u64,
        now_tick: u64,
        out: &mut [KeyEvent; XHCI_HID_MAX_EVENTS_PER_REPORT],
    ) -> usize {
        let cur_keys = [
            report[2], report[3], report[4], report[5], report[6], report[7],
        ];
        for &u in &cur_keys {
            if u == HID_ERR_ROLLOVER {
                self.rollover_drops = self.rollover_drops.saturating_add(1);
                return 0;
            }
        }

        let mut mods = hid_mod_byte_to_gateos(report[0]);
        if self.caps_lock {
            mods |= KEY_MOD_CAPS;
        }
        let mut emitted = 0usize;

        // 1. Emit releases for usages present in `prev_keys` but absent in `cur_keys`.
        for &old_u in &self.prev_keys {
            if old_u == 0 || cur_keys.contains(&old_u) {
                continue;
            }
            let kc = hid_usage_to_keycode(old_u);
            if kc != 0 && emitted < XHCI_HID_MAX_EVENTS_PER_REPORT {
                out[emitted] = KeyEvent::new(
                    KeyCode(kc),
                    KeyAction::Release,
                    KeyModifiers(mods),
                    0,
                    focus_generation,
                    now_tick,
                );
                emitted += 1;
            }
        }

        // 2. Emit presses for usages present in `cur_keys` but absent in `prev_keys`.
        for &new_u in &cur_keys {
            if new_u == 0 || self.prev_keys.contains(&new_u) {
                continue;
            }
            let kc = hid_usage_to_keycode(new_u);
            if kc == KEY_CAPSLOCK {
                self.caps_lock = !self.caps_lock;
                if self.caps_lock {
                    mods |= KEY_MOD_CAPS;
                } else {
                    mods &= !KEY_MOD_CAPS;
                }
            }
            if kc != 0 && emitted < XHCI_HID_MAX_EVENTS_PER_REPORT {
                let scalar = u32::from(keycode_to_ascii(kc, mods));
                out[emitted] = KeyEvent::new(
                    KeyCode(kc),
                    KeyAction::Press,
                    KeyModifiers(mods),
                    scalar,
                    focus_generation,
                    now_tick,
                );
                emitted += 1;
            }
        }

        self.prev_keys = cur_keys;
        emitted
    }
}

/// High-Hz (`500..=1000 Hz`) pointer report coalescing rate tracker & quiesce guard
/// shared across VirtIO-Input (`EV_REL`/`EV_ABS`) and xHCI HID mouse pipelines (`0` heap, `0` unsafe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighHzPointerPoller {
    pub poll_interval_us: u32,
    pub quiesced: bool,
    pub reports_ingested: u64,
    pub reports_coalesced: u64,
}

impl Default for HighHzPointerPoller {
    fn default() -> Self {
        Self::new_1000hz()
    }
}

impl HighHzPointerPoller {
    #[must_use]
    pub const fn new_1000hz() -> Self {
        Self {
            poll_interval_us: os_abi::constants::INPUT_POLL_1000HZ_US,
            quiesced: false,
            reports_ingested: 0,
            reports_coalesced: 0,
        }
    }

    pub fn set_poll_rate_hz(&mut self, hz: u16) -> Result<u32, os_abi::error::KernelErrorCode> {
        if !(125..=1000).contains(&hz) {
            return Err(os_abi::error::KernelErrorCode::InvalidField);
        }
        self.poll_interval_us = 1_000_000u32 / u32::from(hz);
        Ok(self.poll_interval_us)
    }

    /// Quiesce polling immediately on `DriverHostPort::quiesce_host` / revocation.
    pub fn quiesce(&mut self) {
        self.quiesced = true;
    }

    /// Coalesce a burst of raw xHCI HID 3/4-byte relative mouse reports into a single smooth
    /// `PointerEvent` whenever buttons are unchanged (preserving clicks & wheels in order).
    pub fn ingest_xhci_burst(
        &mut self,
        decoder: &mut XhciHidMouseDecoder,
        reports: &[[u8; 4]],
        focus_generation: u64,
        out: &mut [PointerEvent],
    ) -> usize {
        if self.quiesced {
            return 0;
        }
        let mut out_n = 0usize;
        for rep in reports {
            let Some(ev) = decoder.decode_report(rep, focus_generation) else {
                continue;
            };
            self.reports_ingested = self.reports_ingested.saturating_add(1);
            let is_move =
                ev.event_kind == PointerEventKind::Move as u8 && ev.wheel_v == 0 && ev.wheel_h == 0;
            if is_move && out_n > 0 {
                let prev = &mut out[out_n - 1];
                if prev.event_kind == PointerEventKind::Move as u8
                    && prev.buttons == ev.buttons
                    && prev.wheel_v == 0
                    && prev.wheel_h == 0
                {
                    prev.dx = prev.dx.saturating_add(ev.dx);
                    prev.dy = prev.dy.saturating_add(ev.dy);
                    self.reports_coalesced = self.reports_coalesced.saturating_add(1);
                    continue;
                }
            }
            if out_n < out.len() {
                out[out_n] = ev;
                out_n += 1;
            }
        }
        out_n
    }
}

/// Pure safe USB HID 1.11 Boot Protocol mouse decoder (3-byte or 4-byte `[btn, dx, dy, wheel]`).
#[derive(Debug, Clone, Copy)]
pub struct XhciHidMouseDecoder {
    device_uid: u32,
    pointer_slot: u8,
    last_buttons: u8,
}

impl Default for XhciHidMouseDecoder {
    fn default() -> Self {
        Self::new(0x0001_0002, 0)
    }
}

impl XhciHidMouseDecoder {
    #[must_use]
    pub const fn new(device_uid: u32, pointer_slot: u8) -> Self {
        Self {
            device_uid,
            pointer_slot,
            last_buttons: 0,
        }
    }

    /// Decode a 3-byte or 4-byte boot mouse HID report into a [`PointerEvent`].
    pub fn decode_report(&mut self, report: &[u8], focus_generation: u64) -> Option<PointerEvent> {
        if report.len() < 3 {
            return None;
        }
        let buttons = report[0] & PTR_BTN_ALL;
        let dx = i16::from(report[1] as i8);
        let dy = i16::from(report[2] as i8);
        let wheel_v = if report.len() >= 4 {
            i16::from(report[3] as i8)
        } else {
            0
        };
        let btn_changed = buttons != self.last_buttons;
        self.last_buttons = buttons;
        if !btn_changed && dx == 0 && dy == 0 && wheel_v == 0 {
            return None;
        }
        let kind = if wheel_v != 0 {
            PointerEventKind::Wheel
        } else if btn_changed && dx == 0 && dy == 0 {
            PointerEventKind::Button
        } else {
            PointerEventKind::Move
        };
        Some(PointerEvent::new(
            kind,
            PTR_FLAG_RELATIVE,
            self.device_uid,
            buttons,
            self.pointer_slot,
            dx,
            dy,
            wheel_v,
            0,
            PointerSeatRole::Primary,
            focus_generation,
        ))
    }
}

#[inline]
const fn hid_mod_byte_to_gateos(b: u8) -> u8 {
    let mut m = 0u8;
    if (b & 0x22) != 0 {
        m |= KEY_MOD_SHIFT;
    }
    if (b & 0x11) != 0 {
        m |= KEY_MOD_CTRL;
    }
    if (b & 0x44) != 0 {
        m |= KEY_MOD_ALT;
    }
    m
}

/// Map USB HID Usage Page 0x07 (Keyboard/Keypad) usage IDs to GateOS Set-1 logical keycodes.
#[inline]
#[must_use]
pub const fn hid_usage_to_keycode(usage: u8) -> u16 {
    match usage {
        0x04 => 0x1E,                                // A
        0x05 => 0x30,                                // B
        0x06 => 0x2E,                                // C
        0x07 => 0x20,                                // D
        0x08 => 0x12,                                // E
        0x09 => 0x21,                                // F
        0x0A => 0x22,                                // G
        0x0B => 0x23,                                // H
        0x0C => 0x17,                                // I
        0x0D => 0x24,                                // J
        0x0E => 0x25,                                // K
        0x0F => 0x26,                                // L
        0x10 => 0x32,                                // M
        0x11 => 0x31,                                // N
        0x12 => 0x18,                                // O
        0x13 => 0x19,                                // P
        0x14 => 0x10,                                // Q
        0x15 => 0x13,                                // R
        0x16 => 0x1F,                                // S
        0x17 => 0x14,                                // T
        0x18 => 0x16,                                // U
        0x19 => 0x2F,                                // V
        0x1A => 0x11,                                // W
        0x1B => 0x2D,                                // X
        0x1C => 0x15,                                // Y
        0x1D => 0x2C,                                // Z
        0x1E..=0x27 => (usage - 0x1E + 0x02) as u16, // 1..0
        0x28 => KEY_ENTER,
        0x29 => KEY_ESC,
        0x2A => KEY_BACKSPACE,
        0x2B => KEY_TAB,
        0x2C => KEY_SPACE,
        0x2D => 0x0C, // -
        0x2E => 0x0D, // =
        0x2F => 0x1A, // [
        0x30 => 0x1B, // ]
        0x31 => 0x2B, // \
        0x33 => 0x27, // ;
        0x34 => 0x28, // '
        0x35 => 0x29, // `
        0x36 => 0x33, // ,
        0x37 => 0x34, // .
        0x38 => 0x35, // /
        0x39 => KEY_CAPSLOCK,
        0x3A..=0x43 => KEY_F1 + (usage - 0x3A) as u16, // F1..F10
        0x4A => KEY_HOME,
        0x4B => KEY_PGUP,
        0x4C => KEY_DELETE,
        0x4D => KEY_END,
        0x4E => KEY_PGDN,
        0x4F => KEY_RIGHT,
        0x50 => KEY_LEFT,
        0x51 => KEY_DOWN,
        0x52 => KEY_UP,
        _ => 0,
    }
}

// ── Consolidated Submodule: `pointer_monitor` ─────────────────────────────────────
/// Zero-heap multi-pointer & dual-mouse scroll-wheel monitor (`DualPointerArbitrator<MAX_MICE>`,
/// `#![no_std]`, `#![forbid(unsafe_code)]`).
///
/// Supports simultaneous physical mice (e.g. PS/2 + VirtIO + dual USB-HID mice) in both
/// [`MultiPointerMode::MergedAggregate`] (console default: all mice scroll while preserving
/// hardware `device_uid` provenance) and [`MultiPointerMode::IndependentDual`] (Mouse #0 `Primary`
/// + Mouse #1 `Secondary` with isolated per-mouse state, coordinates, and fault teardown).
pub mod pointer_monitor {
    use os_abi::error::KernelErrorCode;
    use os_abi::pointer_abi::{
        INPUT_CAP_ALL, MultiPointerMode, PTR_FLAG_COALESCED, PTR_FLAG_RELATIVE, PointerEvent,
        PointerEventKind, PointerSeatRole,
    };

    use crate::pointer_fsm::PointerSample;

    /// Per-mouse live runtime slot tracked inside [`DualPointerArbitrator`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PointerDeviceSlot {
        pub active: bool,
        pub device_uid: u32,
        pub bus_kind: u8,
        pub seat_role: PointerSeatRole,
        pub pointer_slot: u8,
        pub cap_flags: u32,
        pub buttons: u8,
        pub abs_x: i32,
        pub abs_y: i32,
        pub events_emitted: u64,
        pub wheel_ticks_total: i64,
        pub fault_count: u32,
    }

    /// Zero-heap dual/multi-mouse monitor with policy-switchable arbitration and wheel coalescing.
    #[derive(Debug, Clone)]
    pub struct DualPointerArbitrator<const MAX_MICE: usize = 4> {
        mode: MultiPointerMode,
        slots: [PointerDeviceSlot; MAX_MICE],
        active_count: usize,
        total_events: u64,
        coalesced_events: u64,
    }

    impl<const MAX_MICE: usize> Default for DualPointerArbitrator<MAX_MICE> {
        fn default() -> Self {
            Self::new(MultiPointerMode::MergedAggregate)
        }
    }

    impl<const MAX_MICE: usize> DualPointerArbitrator<MAX_MICE> {
        #[must_use]
        pub const fn new(mode: MultiPointerMode) -> Self {
            assert!(MAX_MICE > 0 && MAX_MICE <= 16);
            Self {
                mode,
                slots: [PointerDeviceSlot {
                    active: false,
                    device_uid: 0,
                    bus_kind: 0,
                    seat_role: PointerSeatRole::Aux,
                    pointer_slot: 0,
                    cap_flags: 0,
                    buttons: 0,
                    abs_x: 0,
                    abs_y: 0,
                    events_emitted: 0,
                    wheel_ticks_total: 0,
                    fault_count: 0,
                }; MAX_MICE],
                active_count: 0,
                total_events: 0,
                coalesced_events: 0,
            }
        }

        #[inline]
        #[must_use]
        pub const fn mode(&self) -> MultiPointerMode {
            self.mode
        }

        pub fn set_mode(&mut self, mode: MultiPointerMode) {
            self.mode = mode;
        }

        #[inline]
        #[must_use]
        pub const fn active_count(&self) -> usize {
            self.active_count
        }

        #[inline]
        #[must_use]
        pub const fn total_events(&self) -> u64 {
            self.total_events
        }

        #[inline]
        #[must_use]
        pub const fn coalesced_events(&self) -> u64 {
            self.coalesced_events
        }

        #[must_use]
        pub fn slot_by_uid(&self, device_uid: u32) -> Option<&PointerDeviceSlot> {
            self.slots
                .iter()
                .find(|s| s.active && s.device_uid == device_uid)
        }

        #[must_use]
        pub fn slot_by_index(&self, idx: usize) -> Option<&PointerDeviceSlot> {
            self.slots.get(idx).filter(|s| s.active)
        }

        fn assign_seat_role(&self) -> PointerSeatRole {
            let has_primary = self
                .slots
                .iter()
                .any(|s| s.active && s.seat_role == PointerSeatRole::Primary);
            if !has_primary {
                return PointerSeatRole::Primary;
            }
            let has_secondary = self
                .slots
                .iter()
                .any(|s| s.active && s.seat_role == PointerSeatRole::Secondary);
            if !has_secondary {
                return PointerSeatRole::Secondary;
            }
            PointerSeatRole::Aux
        }

        /// Attach a physical pointer device dynamically (assigns `Primary` -> `Secondary` -> `Aux`).
        pub fn attach_device(
            &mut self,
            device_uid: u32,
            bus_kind: u8,
            cap_flags: u32,
            focus_generation: u64,
        ) -> Result<PointerEvent, KernelErrorCode> {
            if device_uid == 0 || (cap_flags & !INPUT_CAP_ALL) != 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.slot_by_uid(device_uid).is_some() {
                return Err(KernelErrorCode::ProviderConflict);
            }
            let Some(idx) = self.slots.iter().position(|s| !s.active) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let role = self.assign_seat_role();
            self.slots[idx] = PointerDeviceSlot {
                active: true,
                device_uid,
                bus_kind,
                seat_role: role,
                pointer_slot: idx as u8,
                cap_flags,
                buttons: 0,
                abs_x: 0,
                abs_y: 0,
                events_emitted: 0,
                wheel_ticks_total: 0,
                fault_count: 0,
            };
            self.active_count += 1;
            Ok(PointerEvent::new(
                PointerEventKind::DeviceAttach,
                0,
                device_uid,
                0,
                idx as u8,
                0,
                0,
                0,
                0,
                role,
                focus_generation,
            ))
        }

        /// Detach or fault-isolate one physical mouse without affecting any sibling pointer slot.
        pub fn detach_device(
            &mut self,
            device_uid: u32,
            faulted: bool,
            focus_generation: u64,
        ) -> Option<PointerEvent> {
            let idx = self
                .slots
                .iter()
                .position(|s| s.active && s.device_uid == device_uid)?;
            let role = self.slots[idx].seat_role;
            self.slots[idx].active = false;
            self.slots[idx].buttons = 0;
            if faulted {
                self.slots[idx].fault_count = self.slots[idx].fault_count.saturating_add(1);
            }
            self.active_count = self.active_count.saturating_sub(1);
            Some(PointerEvent::new(
                PointerEventKind::DeviceDetach,
                0,
                device_uid,
                0,
                idx as u8,
                0,
                0,
                0,
                0,
                role,
                focus_generation,
            ))
        }

        /// Ingest one normalized [`PointerSample`] from `device_uid` and emit a validated [`PointerEvent`].
        pub fn ingest_sample(
            &mut self,
            device_uid: u32,
            sample: PointerSample,
            focus_generation: u64,
        ) -> Result<PointerEvent, KernelErrorCode> {
            let Some(slot) = self
                .slots
                .iter_mut()
                .find(|s| s.active && s.device_uid == device_uid)
            else {
                return Err(KernelErrorCode::InvalidField);
            };
            let btn_changed = sample.buttons != slot.buttons;
            slot.buttons = sample.buttons;
            slot.abs_x = slot.abs_x.saturating_add(i32::from(sample.dx));
            slot.abs_y = slot.abs_y.saturating_add(i32::from(sample.dy));
            slot.events_emitted = slot.events_emitted.saturating_add(1);
            slot.wheel_ticks_total = slot
                .wheel_ticks_total
                .saturating_add(i64::from(sample.wheel_v));
            let kind = if sample.wheel_v != 0 || sample.wheel_h != 0 {
                PointerEventKind::Wheel
            } else if btn_changed {
                PointerEventKind::Button
            } else {
                PointerEventKind::Move
            };
            let out_slot = match self.mode {
                MultiPointerMode::MergedAggregate => 0,
                MultiPointerMode::IndependentDual => slot.pointer_slot,
            };
            self.total_events = self.total_events.saturating_add(1);
            Ok(PointerEvent::new(
                kind,
                PTR_FLAG_RELATIVE,
                device_uid,
                sample.buttons,
                out_slot,
                sample.dx,
                sample.dy,
                sample.wheel_v,
                sample.wheel_h,
                slot.seat_role,
                focus_generation,
            ))
        }

        /// Coalesce consecutive scroll-wheel events from the same `device_uid` inside a bounded batch
        /// to prevent burst queue overflow while preserving exact net vertical/horizontal wheel totals.
        pub fn push_coalesced(
            &mut self,
            batch: &mut [PointerEvent],
            len: &mut usize,
            ev: PointerEvent,
        ) -> bool {
            if ev.event_kind == PointerEventKind::Wheel as u8 && *len > 0 {
                let prev = &mut batch[*len - 1];
                if prev.event_kind == PointerEventKind::Wheel as u8
                    && prev.device_uid == ev.device_uid
                    && prev.pointer_slot == ev.pointer_slot
                    && prev.buttons == ev.buttons
                    && prev.focus_generation == ev.focus_generation
                {
                    prev.wheel_v = prev.wheel_v.saturating_add(ev.wheel_v);
                    prev.wheel_h = prev.wheel_h.saturating_add(ev.wheel_h);
                    prev.flags |= PTR_FLAG_COALESCED;
                    self.coalesced_events = self.coalesced_events.saturating_add(1);
                    return true;
                }
            }
            if *len >= batch.len() {
                return false;
            }
            batch[*len] = ev;
            *len += 1;
            true
        }
    }
}

// ── Consolidated Submodule: `host_loop` ─────────────────────────────────────
/// Isolated CPL3 Input Driver Loop Host (`InputDriverHost`, `#![no_std]`, `#![forbid(unsafe_code)]`).
pub mod host_loop {
    use os_abi::constants::{UI_INPUT_MAX_DRAIN_PER_TICK, UI_INPUT_RING_CAPACITY};
    use os_abi::device_abi::DriverClassId;
    use os_abi::driver_loop::{
        DriverControlCmd, DriverHostControlState, DriverHostHealth, DriverHostPort, PollBudget,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::fixed_ring::FixedRing;
    use os_abi::input_abi::{InputQueueGrant, KeyEvent};
    use os_abi::procmgr_abi::HeartbeatFrame;

    use crate::scancode_fsm::ScancodeSet1Fsm;

    /// CPL3 Input Driver Domain Loop Host aligned 1:1 with `DriverDomainLoop` `D0..=D5`.
    #[derive(Debug, Clone)]
    pub struct InputDriverHost<const Q: usize = UI_INPUT_RING_CAPACITY> {
        grant: Option<InputQueueGrant>,
        ctrl: DriverHostControlState,
        raw_bytes: FixedRing<u8, Q>,
        events_out: FixedRing<KeyEvent, Q>,
        fsm: ScancodeSet1Fsm,
        focus_generation: u64,
        in_flight_raw: u16,
        events_emitted: u64,
        dropped_overflow: u64,
    }

    impl<const Q: usize> Default for InputDriverHost<Q> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const Q: usize> InputDriverHost<Q> {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                grant: None,
                ctrl: DriverHostControlState::new(),
                raw_bytes: FixedRing::new_filled(0),
                events_out: FixedRing::new_filled(KeyEvent::empty()),
                fsm: ScancodeSet1Fsm::new(),
                focus_generation: 1,
                in_flight_raw: 0,
                events_emitted: 0,
                dropped_overflow: 0,
            }
        }

        pub fn attach_queue_grant(
            &mut self,
            grant: InputQueueGrant,
        ) -> Result<(), KernelErrorCode> {
            grant.validate()?;
            self.focus_generation = grant.focus_generation.max(1);
            self.grant = Some(grant);
            Ok(())
        }

        /// Update active compositor `focus_generation` and flush stale undelivered key events.
        pub fn set_focus_generation(&mut self, next_gen: u64) {
            if next_gen > self.focus_generation {
                self.focus_generation = next_gen;
                self.events_out.clear();
            }
        }

        pub fn push_control(&mut self, cmd: DriverControlCmd) {
            self.ctrl.push_control(cmd);
        }

        pub fn push_raw_scancode(&mut self, byte: u8) -> Result<(), KernelErrorCode> {
            if self.ctrl.is_quarantined() {
                return Err(KernelErrorCode::PermissionDenied);
            }
            self.raw_bytes.push(byte)
        }

        #[must_use]
        pub fn pop_key_event(&mut self) -> Option<KeyEvent> {
            self.events_out.pop()
        }

        #[must_use]
        pub const fn events_emitted(&self) -> u64 {
            self.events_emitted
        }

        #[must_use]
        pub const fn dropped_overflow(&self) -> u64 {
            self.dropped_overflow
        }

        #[must_use]
        pub const fn is_quarantined(&self) -> bool {
            self.ctrl.is_quarantined()
        }

        #[must_use]
        pub const fn last_heartbeat(&self) -> Option<HeartbeatFrame> {
            self.ctrl.last_heartbeat()
        }
    }

    impl<const Q: usize> DriverHostPort for InputDriverHost<Q> {
        fn driver_class_id(&self) -> DriverClassId {
            DriverClassId::INPUT
        }

        fn poll_control(&mut self) -> DriverControlCmd {
            self.ctrl.poll_control()
        }

        fn intake_and_submit(
            &mut self,
            max_sqes: usize,
            expected_epoch: u32,
        ) -> Result<usize, KernelErrorCode> {
            if self.ctrl.is_quarantined() {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if let Some(g) = self.grant
                && g.revocation_epoch != expected_epoch
            {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            let cap = max_sqes.min(UI_INPUT_MAX_DRAIN_PER_TICK);
            let avail = self.raw_bytes.len().min(cap);
            self.in_flight_raw = avail as u16;
            Ok(avail)
        }

        fn harvest_completions(&mut self, now_tick: u64) -> Result<usize, KernelErrorCode> {
            let mut produced = 0usize;
            let to_decode = usize::from(self.in_flight_raw);
            self.in_flight_raw = 0;
            for _ in 0..to_decode {
                let Some(b) = self.raw_bytes.pop() else {
                    break;
                };
                if let Some(ev) = self.fsm.feed_byte(b, self.focus_generation, now_tick) {
                    if self.events_out.push(ev).is_ok() {
                        self.events_emitted = self.events_emitted.saturating_add(1);
                        produced += 1;
                    } else {
                        self.dropped_overflow = self.dropped_overflow.saturating_add(1);
                    }
                }
            }
            Ok(produced)
        }

        fn in_flight_count(&self) -> u16 {
            self.in_flight_raw
        }

        fn abort_and_quarantine(&mut self, _fault_code: u16) {
            self.ctrl.mark_quarantined();
            self.grant = None;
            self.raw_bytes.clear();
            self.events_out.clear();
            self.in_flight_raw = 0;
        }

        fn emit_heartbeat(&mut self, frame: HeartbeatFrame) {
            self.ctrl.emit_heartbeat(frame);
        }

        fn poll_budget(&self) -> PollBudget {
            PollBudget {
                max_items: UI_INPUT_MAX_DRAIN_PER_TICK as u16,
                irq_rearm_watermark: 1,
            }
        }

        fn health_snapshot(&self) -> DriverHostHealth {
            DriverHostHealth {
                class_id: DriverClassId::INPUT,
                in_flight: self.in_flight_raw,
                irq_armed: self.in_flight_raw == 0,
                quarantined: self.ctrl.is_quarantined(),
                completed_total: self.events_emitted,
            }
        }
    }
}
