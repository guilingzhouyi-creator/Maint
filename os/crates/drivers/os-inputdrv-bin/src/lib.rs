//! Zero-unsafe Isolated CPL3 Input Driver Process (`os-inputdrv-bin`, `\EFI\OS\INPUTDRV.ELF`).
//!
//! Executes strictly in isolated hardware address space `ASID=5` (`ProcessRealm::DriverHost`):
//! - Zero Ring 1 service dependencies, zero `os-alloc`, zero access to `ConsoleShmPortal`.
//! - Decodes raw VirtIO-Input (`EV_KEY`/`EV_REL`/`EV_ABS`/`EV_SYN`) and xHCI HID Boot Protocol
//!   packets from its dedicated 4 KiB [`InputDrvPortal`] SHM into typed `KeyEvent`/`PointerEvent`
//!   frames, yielding cleanly via `sys_wait_notify(0)`.
//! - Tier 0 emergency COM1 + PS/2 fallback remains in Ring 0 so a crash here never locks out input.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use core::sync::atomic::{Ordering, fence};

use os_abi::block_abi::{MmioWidth, MmioWindowPort};
use os_abi::constants::{ABI_VERSION, KERN_DRV_INPUT_SHM_VA};
use os_abi::error::KernelErrorCode;
use os_abi::input_abi::KeyEvent;
use os_abi::inputdrv_shm::{
    INPUTDRV_KEY_RING_SLOTS, INPUTDRV_PORTAL_MAGIC, INPUTDRV_PTR_RING_SLOTS,
    INPUTDRV_RAW_RING_SLOTS, INPUTDRV_SHM_BYTES, INPUTDRV_STATE_READY,
    INPUTDRV_TRANSPORT_VIRTIO_INPUT, INPUTDRV_TRANSPORT_XHCI_HID_KBD,
    INPUTDRV_TRANSPORT_XHCI_HID_MOUSE, INPUTPORTAL_OFF_ABI_VER, INPUTPORTAL_OFF_DRIVER_READY,
    INPUTPORTAL_OFF_FOCUS_GEN, INPUTPORTAL_OFF_KEY_CONS_TAIL, INPUTPORTAL_OFF_KEY_PROD_HEAD,
    INPUTPORTAL_OFF_KEY_RING, INPUTPORTAL_OFF_MAGIC, INPUTPORTAL_OFF_MALFORMED_DROPS,
    INPUTPORTAL_OFF_PROCESSED_EVENTS, INPUTPORTAL_OFF_PTR_CONS_TAIL, INPUTPORTAL_OFF_PTR_PROD_HEAD,
    INPUTPORTAL_OFF_PTR_RING, INPUTPORTAL_OFF_RAW_CONS_TAIL, INPUTPORTAL_OFF_RAW_PROD_HEAD,
    INPUTPORTAL_OFF_RAW_RING, INPUTPORTAL_OFF_STATE, INPUTPORTAL_OFF_TRANSPORT_KIND,
};
use os_abi::pointer_abi::PointerEvent;
use os_abi::ports::{DRIVER_HOST_KIND_INPUT, DriverHealthDigest, DriverHostPort, DriverHostState};
use os_arch_x86_64::CheckedMmioWindow;
use os_drv_input::{
    DecodedInputEvent, VirtioInputDecoder, XHCI_HID_MAX_EVENTS_PER_REPORT, XhciHidKeyboardDecoder,
    XhciHidMouseDecoder,
};
use os_user_rt::{sys_clock_read, sys_exit_console, sys_wait_notify};

fn write_key_event(shm: &CheckedMmioWindow, slot: usize, ev: &KeyEvent) {
    let base = INPUTPORTAL_OFF_KEY_RING + (slot % INPUTDRV_KEY_RING_SLOTS) * 32;
    let w0 =
        u64::from(ev.magic) | (u64::from(ev.abi_version) << 32) | (u64::from(ev.keycode) << 48);
    let w1 = u64::from(ev.action)
        | (u64::from(ev.modifiers) << 8)
        | (u64::from(ev.reserved0) << 16)
        | (u64::from(ev.utf8_scalar) << 32);
    let _ = shm.write(base, MmioWidth::U64, w0);
    let _ = shm.write(base + 8, MmioWidth::U64, w1);
    let _ = shm.write(base + 16, MmioWidth::U64, ev.focus_generation);
    let _ = shm.write(base + 24, MmioWidth::U64, ev.timestamp_ticks);
}

fn write_pointer_event(shm: &CheckedMmioWindow, slot: usize, ev: &PointerEvent) {
    let base = INPUTPORTAL_OFF_PTR_RING + (slot % INPUTDRV_PTR_RING_SLOTS) * 32;
    let w0 = u64::from(ev.magic)
        | (u64::from(ev.abi_version) << 32)
        | (u64::from(ev.event_kind) << 48)
        | (u64::from(ev.flags) << 56);
    let w1 = u64::from(ev.device_uid)
        | (u64::from(ev.buttons) << 32)
        | (u64::from(ev.pointer_slot) << 40)
        | (u64::from(ev.dx as u16) << 48);
    let w2 = u64::from(ev.dy as u16)
        | (u64::from(ev.wheel_v as u16) << 16)
        | (u64::from(ev.wheel_h as u16) << 32)
        | (u64::from(ev.seat_role) << 48)
        | (u64::from(ev.reserved0) << 56);
    let _ = shm.write(base, MmioWidth::U64, w0);
    let _ = shm.write(base + 8, MmioWidth::U64, w1);
    let _ = shm.write(base + 16, MmioWidth::U64, w2);
    let _ = shm.write(base + 24, MmioWidth::U64, ev.focus_generation);
}

fn push_key_event(shm: &CheckedMmioWindow, ev: &KeyEvent) {
    let head = shm
        .read(INPUTPORTAL_OFF_KEY_PROD_HEAD, MmioWidth::U32)
        .unwrap_or(0) as u32;
    let tail = shm
        .read(INPUTPORTAL_OFF_KEY_CONS_TAIL, MmioWidth::U32)
        .unwrap_or(0) as u32;
    if head.wrapping_sub(tail) as usize >= INPUTDRV_KEY_RING_SLOTS {
        return;
    }
    write_key_event(shm, head as usize, ev);
    fence(Ordering::Release);
    let _ = shm.write(
        INPUTPORTAL_OFF_KEY_PROD_HEAD,
        MmioWidth::U32,
        u64::from(head.wrapping_add(1)),
    );
}

fn push_pointer_event(shm: &CheckedMmioWindow, ev: &PointerEvent) {
    let head = shm
        .read(INPUTPORTAL_OFF_PTR_PROD_HEAD, MmioWidth::U32)
        .unwrap_or(0) as u32;
    let tail = shm
        .read(INPUTPORTAL_OFF_PTR_CONS_TAIL, MmioWidth::U32)
        .unwrap_or(0) as u32;
    if head.wrapping_sub(tail) as usize >= INPUTDRV_PTR_RING_SLOTS {
        return;
    }
    write_pointer_event(shm, head as usize, ev);
    fence(Ordering::Release);
    let _ = shm.write(
        INPUTPORTAL_OFF_PTR_PROD_HEAD,
        MmioWidth::U32,
        u64::from(head.wrapping_add(1)),
    );
}

/// Zero-heap lifecycle & health state implementing [`DriverHostPort`] for `os-inputdrv-bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputDrvHostState {
    pub state: DriverHostState,
    pub grant_epoch: u32,
    pub processed_events: u64,
    pub malformed_drops: u32,
}

impl InputDrvHostState {
    pub const ZERO: Self = Self {
        state: DriverHostState::Unbound,
        grant_epoch: 0,
        processed_events: 0,
        malformed_drops: 0,
    };
}

impl DriverHostPort for InputDrvHostState {
    fn driver_kind(&self) -> u8 {
        DRIVER_HOST_KIND_INPUT
    }

    fn init_host(&mut self, grant_epoch: u32) -> Result<(), KernelErrorCode> {
        if grant_epoch == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.grant_epoch = grant_epoch;
        self.state = DriverHostState::Ready;
        Ok(())
    }

    fn step_once(&mut self) -> Result<u32, KernelErrorCode> {
        if self.state != DriverHostState::Ready {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(0)
    }

    fn health_digest(&self) -> DriverHealthDigest {
        DriverHealthDigest {
            driver_kind: DRIVER_HOST_KIND_INPUT,
            state: self.state as u8,
            restart_count: 0,
            grant_epoch: self.grant_epoch,
            ops_completed: self.processed_events,
            fault_count: self.malformed_drops,
            last_err_code: 0,
            reserved0: 0,
            queue_depth: 0,
            reserved1: 0,
        }
    }

    fn quiesce_host(&mut self) -> Result<(), KernelErrorCode> {
        self.state = DriverHostState::Quiesced;
        Ok(())
    }
}

/// Safe entry point executed inside isolated CPL3 `INPUTDRV.ELF` (`ASID=5`, `ProcessRealm::DriverHost`).
pub fn run_inputdrv(shm_va: u64) -> ! {
    let base = if shm_va != 0 {
        shm_va
    } else {
        KERN_DRV_INPUT_SHM_VA
    };
    let Ok(shm) = CheckedMmioWindow::new_checked(base, INPUTDRV_SHM_BYTES) else {
        sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR);
    };
    let magic = shm.read(INPUTPORTAL_OFF_MAGIC, MmioWidth::U32).unwrap_or(0) as u32;
    let ver = shm
        .read(INPUTPORTAL_OFF_ABI_VER, MmioWidth::U16)
        .unwrap_or(0) as u16;
    if magic != INPUTDRV_PORTAL_MAGIC || ver != ABI_VERSION {
        sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR);
    }

    let _ = shm.write(INPUTPORTAL_OFF_DRIVER_READY, MmioWidth::U8, 1);
    let _ = shm.write(
        INPUTPORTAL_OFF_STATE,
        MmioWidth::U16,
        u64::from(INPUTDRV_STATE_READY),
    );
    fence(Ordering::Release);

    let mut virtio = VirtioInputDecoder::default();
    let mut hid_kbd = XhciHidKeyboardDecoder::new();
    let mut hid_mouse = XhciHidMouseDecoder::default();
    let mut processed = 0u64;
    let mut kbd_batch = [KeyEvent::empty(); XHCI_HID_MAX_EVENTS_PER_REPORT];

    let _ = sys_wait_notify(0);
    loop {
        fence(Ordering::Acquire);
        let head = shm
            .read(INPUTPORTAL_OFF_RAW_PROD_HEAD, MmioWidth::U32)
            .unwrap_or(0) as u32;
        let mut tail = shm
            .read(INPUTPORTAL_OFF_RAW_CONS_TAIL, MmioWidth::U32)
            .unwrap_or(0) as u32;
        if head == tail {
            let _ = sys_wait_notify(0);
            continue;
        }
        let transport = shm
            .read(INPUTPORTAL_OFF_TRANSPORT_KIND, MmioWidth::U16)
            .unwrap_or(0) as u16;
        let focus_gen = shm
            .read(INPUTPORTAL_OFF_FOCUS_GEN, MmioWidth::U64)
            .unwrap_or(1)
            .max(1);
        let now_tick = sys_clock_read();

        while tail != head {
            let off = INPUTPORTAL_OFF_RAW_RING + ((tail as usize) % INPUTDRV_RAW_RING_SLOTS) * 8;
            let raw_u64 = shm.read(off, MmioWidth::U64).unwrap_or(0);
            let bytes = raw_u64.to_le_bytes();
            match transport {
                INPUTDRV_TRANSPORT_VIRTIO_INPUT => {
                    let pkt = VirtioInputDecoder::parse_raw_bytes(bytes);
                    match virtio.feed_raw(pkt, focus_gen, now_tick) {
                        Some(DecodedInputEvent::Key(k)) => push_key_event(&shm, &k),
                        Some(DecodedInputEvent::Pointer(p)) => push_pointer_event(&shm, &p),
                        None => {}
                    }
                }
                INPUTDRV_TRANSPORT_XHCI_HID_KBD => {
                    let n = hid_kbd.decode_report(bytes, focus_gen, now_tick, &mut kbd_batch);
                    for ev in &kbd_batch[..n] {
                        push_key_event(&shm, ev);
                    }
                }
                INPUTDRV_TRANSPORT_XHCI_HID_MOUSE => {
                    if let Some(p) = hid_mouse.decode_report(&bytes[..4], focus_gen) {
                        push_pointer_event(&shm, &p);
                    }
                }
                _ => {}
            }
            processed = processed.saturating_add(1);
            tail = tail.wrapping_add(1);
        }

        let drops = virtio
            .malformed_drops()
            .saturating_add(hid_kbd.rollover_drops());
        let _ = shm.write(INPUTPORTAL_OFF_PROCESSED_EVENTS, MmioWidth::U64, processed);
        let _ = shm.write(INPUTPORTAL_OFF_MALFORMED_DROPS, MmioWidth::U64, drops);
        fence(Ordering::Release);
        let _ = shm.write(
            INPUTPORTAL_OFF_RAW_CONS_TAIL,
            MmioWidth::U32,
            u64::from(tail),
        );
        let _ = sys_wait_notify(0);
    }
}
