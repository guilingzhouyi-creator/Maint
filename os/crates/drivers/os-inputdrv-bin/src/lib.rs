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
use os_abi::constants::{
    ABI_VERSION, INPUT_TRANSPORT_FLAG_VIRTIO_KBD, INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE,
    INPUT_TRANSPORT_FLAG_VIRTIO_TABLET_ABS, KERN_DRV_INPUT_SHM_VA,
};
use os_abi::device_abi::PeripheralClass;
use os_abi::error::KernelErrorCode;
use os_abi::input_abi::KeyEvent;
use os_abi::inputdrv_shm::{
    INPUT_CTRL_OP_GATE_SYNC, INPUT_CTRL_OP_QUERY_HEALTH, INPUT_CTRL_OP_RESET_TRANSIENT,
    INPUT_DEV_UID_FLAG_IOMMU, INPUT_GATE_BIT_GUI_POINTER_ACTIVE, INPUT_GATE_BIT_VIEWPORT_SCROLL,
    INPUTDRV_CTRL_RING_SLOTS, INPUTDRV_KEY_RING_SLOTS, INPUTDRV_MAX_DEVICES, INPUTDRV_PORTAL_MAGIC,
    INPUTDRV_PTR_RING_SLOTS, INPUTDRV_RAW_RING_SLOTS, INPUTDRV_SHM_BYTES, INPUTDRV_STATE_READY,
    INPUTDRV_TRANSPORT_VIRTIO_INPUT, INPUTDRV_TRANSPORT_VIRTIO_TABLET,
    INPUTDRV_TRANSPORT_XHCI_HID_KBD, INPUTDRV_TRANSPORT_XHCI_HID_MOUSE,
    INPUTPORTAL_DEV_GRANT_STRIDE, INPUTPORTAL_OFF_ABI_VER, INPUTPORTAL_OFF_CTRL_ACK_EPOCH,
    INPUTPORTAL_OFF_CTRL_CQ_HEAD, INPUTPORTAL_OFF_CTRL_CQ_RING, INPUTPORTAL_OFF_CTRL_CQ_TAIL,
    INPUTPORTAL_OFF_CTRL_SQ_HEAD, INPUTPORTAL_OFF_CTRL_SQ_RING, INPUTPORTAL_OFF_CTRL_SQ_TAIL,
    INPUTPORTAL_OFF_DEV_CLASSES, INPUTPORTAL_OFF_DEV_GRANTS, INPUTPORTAL_OFF_DEVICE_COUNT,
    INPUTPORTAL_OFF_DRIVER_READY, INPUTPORTAL_OFF_FOCUS_GEN, INPUTPORTAL_OFF_GUI_QUIESCED_SKIPS,
    INPUTPORTAL_OFF_HOST_STATE, INPUTPORTAL_OFF_HW_TRANSPORT_MASK, INPUTPORTAL_OFF_KEY_CONS_TAIL,
    INPUTPORTAL_OFF_KEY_PROD_HEAD, INPUTPORTAL_OFF_KEY_RING, INPUTPORTAL_OFF_MAGIC,
    INPUTPORTAL_OFF_MALFORMED_DROPS, INPUTPORTAL_OFF_PERIPHERAL_GATE,
    INPUTPORTAL_OFF_PROCESSED_EVENTS, INPUTPORTAL_OFF_PTR_CONS_TAIL, INPUTPORTAL_OFF_PTR_PROD_HEAD,
    INPUTPORTAL_OFF_PTR_RING, INPUTPORTAL_OFF_RAW_CONS_TAIL, INPUTPORTAL_OFF_RAW_PROD_HEAD,
    INPUTPORTAL_OFF_RAW_RING, INPUTPORTAL_OFF_STATE, INPUTPORTAL_OFF_TRANSPORT_KIND,
};
use os_abi::pointer_abi::{PointerEvent, PointerEventKind};
use os_abi::ports::{DRIVER_HOST_KIND_INPUT, DriverHealthDigest, DriverHostPort, DriverHostState};
use os_arch_x86_64::{CheckedMmioWindow, WindowDmaRegion};
use os_drv_input::{
    DecodedInputEvent, HighHzPointerPoller, VIRTIO_INPUT_DMA_BYTES, VirtioInputBarLayout,
    VirtioInputDecoder, VirtioInputModernTransport, XHCI_HID_MAX_EVENTS_PER_REPORT,
    XhciHidKeyboardDecoder, XhciHidMouseDecoder,
};
use os_user_rt::{sys_clock_read, sys_exit_console, sys_wait_notify};

// ── SPSC Key & Pointer Event Ring Emitters ───────────────────────────────────
//
// Ring 1.5 `INPUTDRV.ELF` publishes decoded `KeyEvent` (32 B) and `PointerEvent` (32 B)
// frames into dedicated lock-free SPSC rings inside `InputDrvPortal` (4 KiB SHM).
// Each ring maintains cacheline-ordered producer head / consumer tail indices with an
// explicit `Release` fence before publishing `prod_head`, ensuring Ring 0 observes a
// fully initialized descriptor without locks or heap allocation.

/// Serialize a 32-byte `KeyEvent` into the `slot % 32` entry of `InputDrvPortal::KeyEventRing`.
fn write_key_event(shm: &CheckedMmioWindow, slot: usize, ev: &KeyEvent) {
    let base = INPUTPORTAL_OFF_KEY_RING + (slot & (INPUTDRV_KEY_RING_SLOTS - 1)) * 32;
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

/// Serialize a 32-byte `PointerEvent` into the `slot % 32` entry of `InputDrvPortal::PtrEventRing`.
fn write_pointer_event(shm: &CheckedMmioWindow, slot: usize, ev: &PointerEvent) {
    let base = INPUTPORTAL_OFF_PTR_RING + (slot & (INPUTDRV_PTR_RING_SLOTS - 1)) * 32;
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

/// Enqueue one `KeyEvent` onto the lock-free `KeyEventRing` if capacity remains.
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

/// Enqueue one `PointerEvent` onto the lock-free `PtrEventRing` if capacity remains.
///
/// Only invoked when `INPUT_GATE_BIT_GUI_POINTER_ACTIVE` is armed (Ring 2 GUI with no
/// active Layer 2 T2 modal). Fullscreen Console uses `push_wheel_only_event` instead.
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

type HwInputTransport = VirtioInputModernTransport<CheckedMmioWindow, WindowDmaRegion>;

fn push_wheel_only_event(shm: &CheckedMmioWindow, ev: &PointerEvent) {
    if ev.event_kind == PointerEventKind::Wheel as u8 && (ev.wheel_v != 0 || ev.wheel_h != 0) {
        let mut sanitized = *ev;
        sanitized.dx = 0;
        sanitized.dy = 0;
        sanitized.buttons = 0;
        push_pointer_event(shm, &sanitized);
    }
}

fn init_granted_virtio_inputs(
    shm: &CheckedMmioWindow,
) -> (
    [Option<HwInputTransport>; INPUTDRV_MAX_DEVICES],
    [PeripheralClass; INPUTDRV_MAX_DEVICES],
    [bool; INPUTDRV_MAX_DEVICES],
    bool,
) {
    let mut transports: [Option<HwInputTransport>; INPUTDRV_MAX_DEVICES] = [None, None, None];
    let mut classes = [PeripheralClass::PlatformAux; INPUTDRV_MAX_DEVICES];
    let mut wheel_only = [false; INPUTDRV_MAX_DEVICES];
    let count = (shm
        .read(INPUTPORTAL_OFF_DEVICE_COUNT, MmioWidth::U8)
        .unwrap_or(0) as usize)
        .min(INPUTDRV_MAX_DEVICES);
    let mut abs_active = false;
    let mut abs_has_wheel = false;
    let mut hw_tr_mask = 0u32;
    let mut i = 0usize;
    while i < count {
        let off = INPUTPORTAL_OFF_DEV_GRANTS + i * INPUTPORTAL_DEV_GRANT_STRIDE;
        let bar_va = shm.read(off, MmioWidth::U64).unwrap_or(0);
        let dma_va = shm.read(off + 8, MmioWidth::U64).unwrap_or(0);
        let dma_iova = shm.read(off + 16, MmioWidth::U64).unwrap_or(0);
        let bar_len = shm.read(off + 24, MmioWidth::U32).unwrap_or(0) as usize;
        let common_off = shm.read(off + 28, MmioWidth::U32).unwrap_or(0) as usize;
        let notify_off = shm.read(off + 32, MmioWidth::U32).unwrap_or(0) as usize;
        let notify_mult = shm.read(off + 36, MmioWidth::U32).unwrap_or(0) as u32;
        let device_off = shm.read(off + 40, MmioWidth::U32).unwrap_or(0) as usize;
        let raw_uid = shm.read(off + 44, MmioWidth::U32).unwrap_or(0) as u32;
        let req_iommu = (raw_uid & INPUT_DEV_UID_FLAG_IOMMU) != 0;
        let dev_uid = (raw_uid & !INPUT_DEV_UID_FLAG_IOMMU).max(0x0105_2001 + i as u32);
        if bar_va != 0
            && dma_va != 0
            && dma_iova != 0
            && bar_len >= 4096
            && let Ok(mmio) = CheckedMmioWindow::new_checked(bar_va, bar_len)
            && let Ok(dma_win) = CheckedMmioWindow::new_checked(dma_va, VIRTIO_INPUT_DMA_BYTES)
            && let Ok(dma) = WindowDmaRegion::new(dma_iova, dma_win)
        {
            let layout = VirtioInputBarLayout {
                common_off,
                notify_off,
                notify_off_multiplier: notify_mult,
                device_off,
            };
            if let Ok(tr) = HwInputTransport::init(mmio, dma, layout, dev_uid, i as u8, req_iommu) {
                let c = tr.caps();
                classes[i] =
                    PeripheralClass::classify_virtio_input_caps(c.has_key, c.has_rel, c.has_abs);
                if tr.supports_abs_pointer() {
                    abs_active = true;
                    abs_has_wheel |= c.has_wheel;
                }
                transports[i] = Some(tr);
            }
        }
        i += 1;
    }
    // When an `EV_ABS` tablet (`virtio-tablet-pci`) is active, suppress motion from relative mice
    // (`has_rel && !has_abs && !has_key`). If the tablet lacks wheel capability and the relative
    // mouse provides wheel axes, retain the relative mouse in `wheel_only` mode instead of killing it.
    let mut cls_packed = 0u32;
    let mut j = 0usize;
    while j < INPUTDRV_MAX_DEVICES {
        if let Some(tr) = transports[j].as_mut() {
            let c = tr.caps();
            if abs_active && c.has_rel && !c.has_abs && !c.has_key {
                if !abs_has_wheel && c.has_wheel {
                    wheel_only[j] = true;
                    cls_packed |= u32::from(classes[j] as u8) << (j * 8);
                    hw_tr_mask |= u32::from(INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE);
                } else {
                    let _ = tr.quiesce_and_reset();
                    transports[j] = None;
                    classes[j] = PeripheralClass::PlatformAux;
                }
            } else {
                cls_packed |= u32::from(classes[j] as u8) << (j * 8);
                if c.has_abs {
                    hw_tr_mask |= u32::from(INPUT_TRANSPORT_FLAG_VIRTIO_TABLET_ABS);
                } else if c.has_rel && !c.has_key {
                    hw_tr_mask |= u32::from(INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE);
                }
                if c.has_key && !c.has_abs {
                    hw_tr_mask |= u32::from(INPUT_TRANSPORT_FLAG_VIRTIO_KBD);
                }
            }
        }
        j += 1;
    }
    if abs_active {
        let _ = shm.write(
            INPUTPORTAL_OFF_TRANSPORT_KIND,
            MmioWidth::U16,
            u64::from(INPUTDRV_TRANSPORT_VIRTIO_TABLET),
        );
    }
    let _ = shm.write(
        INPUTPORTAL_OFF_DEV_CLASSES,
        MmioWidth::U32,
        u64::from(cls_packed),
    );
    let _ = shm.write(
        INPUTPORTAL_OFF_HW_TRANSPORT_MASK,
        MmioWidth::U32,
        u64::from(hw_tr_mask),
    );
    (transports, classes, wheel_only, abs_active)
}

fn drain_input_ctrl_sq(
    shm: &CheckedMmioWindow,
    host: &InputDrvHostState,
    hw_transports: &mut [Option<HwInputTransport>; INPUTDRV_MAX_DEVICES],
    virtio: &mut VirtioInputDecoder,
) -> bool {
    let sq_head = shm
        .read(INPUTPORTAL_OFF_CTRL_SQ_HEAD, MmioWidth::U32)
        .unwrap_or(0) as u32;
    let mut sq_tail = shm
        .read(INPUTPORTAL_OFF_CTRL_SQ_TAIL, MmioWidth::U32)
        .unwrap_or(0) as u32;
    if sq_head == sq_tail {
        return false;
    }
    let mut cq_head = shm
        .read(INPUTPORTAL_OFF_CTRL_CQ_HEAD, MmioWidth::U32)
        .unwrap_or(0) as u32;
    let cq_tail = shm
        .read(INPUTPORTAL_OFF_CTRL_CQ_TAIL, MmioWidth::U32)
        .unwrap_or(0) as u32;
    let dev_mask = shm
        .read(INPUTPORTAL_OFF_HW_TRANSPORT_MASK, MmioWidth::U32)
        .unwrap_or(0) as u32;
    let mut budget = INPUTDRV_CTRL_RING_SLOTS;
    while sq_tail != sq_head && budget > 0 {
        budget -= 1;
        let s_off = INPUTPORTAL_OFF_CTRL_SQ_RING
            + ((sq_tail as usize) & (INPUTDRV_CTRL_RING_SLOTS - 1)) * 32;
        let w0 = shm.read(s_off, MmioWidth::U64).unwrap_or(0);
        let req_seq = w0 as u32;
        let opcode = (w0 >> 32) as u16;
        let gate_epoch = shm.read(s_off + 24, MmioWidth::U32).unwrap_or(0) as u32;
        let status: u16 = match opcode {
            INPUT_CTRL_OP_RESET_TRANSIENT => {
                for tr in hw_transports.iter_mut().flatten() {
                    tr.reset_transient_state();
                }
                virtio.reset_transient_state();
                0
            }
            INPUT_CTRL_OP_GATE_SYNC | INPUT_CTRL_OP_QUERY_HEALTH | 0 => 0,
            _ => KernelErrorCode::Unsupported.as_u16(),
        };
        if gate_epoch != 0 {
            let _ = shm.write(
                INPUTPORTAL_OFF_CTRL_ACK_EPOCH,
                MmioWidth::U32,
                u64::from(gate_epoch),
            );
        }
        if cq_head.wrapping_sub(cq_tail) < INPUTDRV_CTRL_RING_SLOTS as u32 {
            let c_off = INPUTPORTAL_OFF_CTRL_CQ_RING
                + ((cq_head as usize) & (INPUTDRV_CTRL_RING_SLOTS - 1)) * 32;
            let _ = shm.write(
                c_off,
                MmioWidth::U64,
                u64::from(req_seq) | (u64::from(gate_epoch) << 32),
            );
            let _ = shm.write(
                c_off + 8,
                MmioWidth::U64,
                u64::from(dev_mask)
                    | (u64::from(status) << 32)
                    | (u64::from(host.state as u16) << 48),
            );
            let _ = shm.write(
                c_off + 16,
                MmioWidth::U64,
                u64::from(host.processed_events as u32) << 32,
            );
            let _ = shm.write(c_off + 24, MmioWidth::U64, 0);
            cq_head = cq_head.wrapping_add(1);
        }
        sq_tail = sq_tail.wrapping_add(1);
    }
    fence(Ordering::Release);
    let _ = shm.write(
        INPUTPORTAL_OFF_CTRL_SQ_TAIL,
        MmioWidth::U32,
        u64::from(sq_tail),
    );
    let _ = shm.write(
        INPUTPORTAL_OFF_CTRL_CQ_HEAD,
        MmioWidth::U32,
        u64::from(cq_head),
    );
    true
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

    let mut host = InputDrvHostState::ZERO;
    let _ = host.init_host(1);
    let (mut hw_transports, hw_classes, hw_wheel_only, _abs_active) =
        init_granted_virtio_inputs(&shm);

    let _ = shm.write(INPUTPORTAL_OFF_DRIVER_READY, MmioWidth::U8, 1);
    let _ = shm.write(
        INPUTPORTAL_OFF_STATE,
        MmioWidth::U16,
        u64::from(INPUTDRV_STATE_READY),
    );
    let _ = shm.write(
        INPUTPORTAL_OFF_HOST_STATE,
        MmioWidth::U32,
        u64::from(host.state as u8),
    );
    fence(Ordering::Release);

    let mut virtio = VirtioInputDecoder::default();
    let mut hid_kbd = XhciHidKeyboardDecoder::new();
    let mut hid_mouse = XhciHidMouseDecoder::default();
    let mut ptr_poller = HighHzPointerPoller::new_1000hz();
    let mut processed = 0u64;
    let mut kbd_batch = [KeyEvent::empty(); XHCI_HID_MAX_EVENTS_PER_REPORT];
    let mut hw_batch: [Option<DecodedInputEvent>; 32] = [None; 32];
    let mut ptr_raw_batch = [[0u8; 4]; 8];
    let mut ptr_raw_n = 0usize;
    let mut ptr_out_batch = [PointerEvent::empty(); 8];
    let mut last_focus_gen = 0u64;
    let mut last_gui_ptr_active = false;
    let mut last_scroll_active = false;
    let mut quiesced_skips = 0u32;

    let _ = sys_wait_notify(0);
    loop {
        fence(Ordering::Acquire);
        let focus_gen = shm
            .read(INPUTPORTAL_OFF_FOCUS_GEN, MmioWidth::U64)
            .unwrap_or(1)
            .max(1);
        let gate_word = shm
            .read(INPUTPORTAL_OFF_PERIPHERAL_GATE, MmioWidth::U32)
            .unwrap_or(0) as u32;
        let gui_ptr_active = (gate_word & INPUT_GATE_BIT_GUI_POINTER_ACTIVE) != 0;
        let scroll_active = gui_ptr_active || (gate_word & INPUT_GATE_BIT_VIEWPORT_SCROLL) != 0;
        if (last_focus_gen != 0 && focus_gen != last_focus_gen)
            || (last_gui_ptr_active && !gui_ptr_active)
            || (last_scroll_active && !scroll_active)
        {
            for tr in hw_transports.iter_mut().flatten() {
                tr.reset_transient_state();
            }
            virtio.reset_transient_state();
        }
        last_focus_gen = focus_gen;
        last_gui_ptr_active = gui_ptr_active;
        last_scroll_active = scroll_active;
        let now_tick = sys_clock_read();
        let mut any_work = false;

        // Strictly classify and gate hardware drivers:
        // - Full `GuiPointer` motion/buttons ONLY when `gui_ptr_active` (Ring 2 GUI, no T2 modal);
        // - Wheel-only scroll events permitted when `scroll_active` (including Fullscreen Console)
        //   with `dx = 0, dy = 0, buttons = 0` so Tier 6 cursor stays strictly hidden.
        let mut hw_drops = 0u64;
        for (idx, slot) in hw_transports.iter_mut().enumerate() {
            let Some(tr) = slot.as_mut() else {
                continue;
            };
            let is_ptr_dev = hw_classes[idx] == PeripheralClass::GuiPointer;
            if is_ptr_dev && !scroll_active {
                quiesced_skips = quiesced_skips.wrapping_add(1);
                continue;
            }
            let wheel_only_now = hw_wheel_only[idx] || !gui_ptr_active;
            if let Ok(n) = tr.poll_decoded(focus_gen, now_tick, &mut hw_batch) {
                for ev in hw_batch.iter().take(n).flatten() {
                    match ev {
                        DecodedInputEvent::Key(k) => push_key_event(&shm, k),
                        DecodedInputEvent::Pointer(p) if gui_ptr_active && !wheel_only_now => {
                            push_pointer_event(&shm, p);
                        }
                        DecodedInputEvent::Pointer(p) if scroll_active => {
                            push_wheel_only_event(&shm, p);
                        }
                        DecodedInputEvent::Pointer(_) => {}
                    }
                    processed = processed.saturating_add(1);
                    any_work = true;
                }
            }
            hw_drops = hw_drops.saturating_add(tr.malformed_drops());
        }
        if !gui_ptr_active {
            let _ = shm.write(
                INPUTPORTAL_OFF_GUI_QUIESCED_SKIPS,
                MmioWidth::U32,
                u64::from(quiesced_skips),
            );
        }

        // ── Raw SHM Fallback Ring (Legacy / Synthetic QMP / xHCI HID Reports) ──
        //
        // Drains up to `INPUTDRV_RAW_RING_SLOTS` raw 8-byte packets injected via Ring 0
        // SHM fallback when PCI modern VirtIO transports are not directly attached.
        // Enforces identical GUI pointer vs wheel-only viewport scroll gating as hardware
        // VirtIO transports so fullscreen console never exposes Tier 6 cursor motion.
        let head = shm
            .read(INPUTPORTAL_OFF_RAW_PROD_HEAD, MmioWidth::U32)
            .unwrap_or(0) as u32;
        let mut tail = shm
            .read(INPUTPORTAL_OFF_RAW_CONS_TAIL, MmioWidth::U32)
            .unwrap_or(0) as u32;
        if head != tail {
            let transport = shm
                .read(INPUTPORTAL_OFF_TRANSPORT_KIND, MmioWidth::U16)
                .unwrap_or(0) as u16;
            while tail != head {
                let off = INPUTPORTAL_OFF_RAW_RING
                    + ((tail as usize) & (INPUTDRV_RAW_RING_SLOTS - 1)) * 8;
                let raw_u64 = shm.read(off, MmioWidth::U64).unwrap_or(0);
                let bytes = raw_u64.to_le_bytes();
                match transport {
                    INPUTDRV_TRANSPORT_VIRTIO_INPUT | INPUTDRV_TRANSPORT_VIRTIO_TABLET => {
                        let pkt = VirtioInputDecoder::parse_raw_bytes(bytes);
                        match virtio.feed_raw(pkt, focus_gen, now_tick) {
                            Some(DecodedInputEvent::Key(k)) => push_key_event(&shm, &k),
                            Some(DecodedInputEvent::Pointer(p)) if gui_ptr_active => {
                                push_pointer_event(&shm, &p);
                            }
                            Some(DecodedInputEvent::Pointer(p)) if scroll_active => {
                                push_wheel_only_event(&shm, &p);
                            }
                            _ => {}
                        }
                    }
                    INPUTDRV_TRANSPORT_XHCI_HID_KBD => {
                        let n = hid_kbd.decode_report(bytes, focus_gen, now_tick, &mut kbd_batch);
                        for ev in &kbd_batch[..n] {
                            push_key_event(&shm, ev);
                        }
                    }
                    INPUTDRV_TRANSPORT_XHCI_HID_MOUSE if scroll_active => {
                        ptr_raw_batch[ptr_raw_n].copy_from_slice(&bytes[..4]);
                        ptr_raw_n += 1;
                        if ptr_raw_n == ptr_raw_batch.len() {
                            let out_n = ptr_poller.ingest_xhci_burst(
                                &mut hid_mouse,
                                &ptr_raw_batch[..ptr_raw_n],
                                focus_gen,
                                &mut ptr_out_batch,
                            );
                            for p in &ptr_out_batch[..out_n] {
                                if gui_ptr_active {
                                    push_pointer_event(&shm, p);
                                } else {
                                    push_wheel_only_event(&shm, p);
                                }
                            }
                            ptr_raw_n = 0;
                        }
                    }
                    _ => {}
                }
                processed = processed.saturating_add(1);
                tail = tail.wrapping_add(1);
                any_work = true;
            }
            fence(Ordering::Release);
            let _ = shm.write(
                INPUTPORTAL_OFF_RAW_CONS_TAIL,
                MmioWidth::U32,
                u64::from(tail),
            );
        }
        // ── Flush Buffered xHCI Mouse Burst & Update DriverHostPort Telemetry ──
        //
        // Coalesced high-Hz mouse bursts are flushed before updating processed/drop counters
        // and draining the symmetric 16-slot `InputCtrlSqRing -> InputCtrlCqRing` control plane.
        if ptr_raw_n > 0 {
            let out_n = ptr_poller.ingest_xhci_burst(
                &mut hid_mouse,
                &ptr_raw_batch[..ptr_raw_n],
                focus_gen,
                &mut ptr_out_batch,
            );
            for p in &ptr_out_batch[..out_n] {
                if gui_ptr_active {
                    push_pointer_event(&shm, p);
                } else if scroll_active {
                    push_wheel_only_event(&shm, p);
                }
            }
            ptr_raw_n = 0;
        }

        if any_work {
            let drops = hw_drops
                .saturating_add(virtio.malformed_drops())
                .saturating_add(hid_kbd.rollover_drops());
            host.processed_events = processed;
            host.malformed_drops = drops.min(u64::from(u32::MAX)) as u32;
            let _ = host.step_once();
            let _ = shm.write(INPUTPORTAL_OFF_PROCESSED_EVENTS, MmioWidth::U64, processed);
            let _ = shm.write(INPUTPORTAL_OFF_MALFORMED_DROPS, MmioWidth::U64, drops);
            fence(Ordering::Release);
        }
        let _ = drain_input_ctrl_sq(&shm, &host, &mut hw_transports, &mut virtio);
        let _ = sys_wait_notify(0);
    }
}
