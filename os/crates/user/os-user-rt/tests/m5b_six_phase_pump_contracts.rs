//! M5-B contracts: Deterministic 6-phase `Ring2LoopHost::step_once` pump (bounded alternating
//! key/pointer polling `MAX_INPUT_EVENTS_PER_STEP = 16`, `on_shell_state_changed` absolute sync).

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::client_mailbox::{
    ClientControlMailbox, ClientShellState, SHELL_STATE_HW_CURSOR_ACTIVE,
    SHELL_STATE_QUICK_MENU_OPEN,
};
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_HAS_GOP, ConsoleShmPortalHeader,
};
use os_abi::constants::*;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::pointer_abi::{PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole};
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_user_rt::app::{
    FrameBandContext, MAX_INPUT_EVENTS_PER_STEP, Ring2AppCore, Ring2LoopHost, Ring2RenderSurface,
};
use os_user_rt::portal::{Ring2PortalRegions, Ring2PortalView};

const TEST_SHM_PAGES: usize = (KERN_CONSOLE_SHM_SURFACE_OFF as usize + 64 * 64 * 4).div_ceil(4096);
const TEST_SHM_BYTES: usize = TEST_SHM_PAGES * 4096;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct ShmPage([u8; 4096]);

struct AlternatingPumpProbe {
    order: [u8; 32],
    order_len: usize,
    shell_events: u32,
    last_shell: ClientShellState,
}

impl AlternatingPumpProbe {
    const ZERO: Self = Self {
        order: [0; 32],
        order_len: 0,
        shell_events: 0,
        last_shell: ClientShellState::ZERO,
    };
}

impl Ring2AppCore for AlternatingPumpProbe {
    fn init(
        &mut self,
        _hdr: ConsoleShmPortalHeader,
        _regions: &Ring2PortalRegions<'_>,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }
    fn on_fast_status(
        &mut self,
        _seq: u32,
        _snap: KernelFastStatusSnapshot,
        _locale_bytes: &[u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    ) {
    }
    fn on_key_event(&mut self, _ev: KeyEvent, _now_tick: u64, _host: &mut Ring2LoopHost<'_>) {
        if self.order_len < self.order.len() {
            self.order[self.order_len] = b'K';
            self.order_len += 1;
        }
    }
    fn on_pointer_event(&mut self, _ev: PointerEvent, _now_tick: u64) {
        if self.order_len < self.order.len() {
            self.order[self.order_len] = b'P';
            self.order_len += 1;
        }
    }
    fn on_shell_state_changed(&mut self, state: ClientShellState, _host: &mut Ring2LoopHost<'_>) {
        self.shell_events += 1;
        self.last_shell = state;
    }
}

impl Ring2RenderSurface for AlternatingPumpProbe {
    fn backdrop_color_rgb(&self) -> u32 {
        0
    }
    fn active_theme_preset(&self) -> u16 {
        0
    }
    fn has_pending_dirty(&self) -> bool {
        false
    }
    fn prepare_dirty_frame(&mut self, _fb_w: u16, _fb_h: u16, _force_full: bool) -> bool {
        false
    }
    fn next_dirty_band(&self, _after_y: u16, _band_h: u16, _fb_h: u16) -> Option<(u16, u16)> {
        None
    }
    fn rasterize_band(&self, _ctx: &mut FrameBandContext<'_>) -> usize {
        0
    }
    fn on_frame_committed(&mut self, _hb: &StreamRenderHeartbeat, _now_tick: u64, _seq: u64) {}
}

#[test]
fn six_phase_pump_bounds_alternating_input_to_16_and_propagates_shell_state() {
    let mut shm = vec![ShmPage([0u8; 4096]); TEST_SHM_PAGES];
    let base_va = shm.as_mut_ptr() as u64;
    let hdr = ConsoleShmPortalHeader {
        magic: 0,
        abi_version: 0,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        fb_width: 64,
        fb_height: 64,
        fb_stride_pixels: 64,
        boot_mode_flags: CONSOLE_PORTAL_FLAG_HAS_GOP | CONSOLE_PORTAL_FLAG_BAND_STAGING,
        input_ring_offset: KERN_CONSOLE_SHM_INPUT_RING_OFF,
        input_ring_slots: KERN_CONSOLE_SHM_INPUT_SLOTS,
        theme_preset_id: ConsoleThemePreset::SlateDark as u16,
        idl_req_offset: KERN_CONSOLE_SHM_IDL_REQ_OFF,
        idl_rep_offset: KERN_CONSOLE_SHM_IDL_REP_OFF,
        idl_buf_bytes: KERN_CONSOLE_SHM_IDL_BUF_BYTES,
        surface_offset: KERN_CONSOLE_SHM_SURFACE_OFF,
        surface_bytes: 64 * 64 * 4,
        total_shm_bytes: TEST_SHM_BYTES as u32,
        surface_cap_slot: 1,
        surface_cap_gen: 1,
        input_cap_slot: 2,
        input_cap_gen: 1,
        idl_cap_slot: 3,
        idl_cap_gen: 1,
        portal_user_va: KERN_USER_CONSOLE_SHM_VA,
        portal_phys_base: 0x0040_0000,
        boot_tick: 1,
        session_id: 1,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        session_entropy_lo: 1,
        session_entropy_hi: 2,
        principal_kind: 0,
        session_max_tier: 2,
        session_realm: 2,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();

    // SAFETY: `shm` is 4 KiB-aligned and covers `total_shm_bytes` for all SHM domain offsets.
    unsafe {
        core::ptr::write(base_va as *mut ConsoleShmPortalHeader, hdr);
        let mb = &*((base_va as usize + KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF)
            as *const ClientControlMailbox);
        mb.publish_shell_state(
            SHELL_STATE_QUICK_MENU_OPEN | SHELL_STATE_HW_CURSOR_ACTIVE,
            4,
        );
        let k_base = base_va as usize + KERN_CONSOLE_SHM_INPUT_RING_OFF as usize;
        let k_prod = &*(k_base as *const AtomicU32);
        let k_slots = (k_base + 64) as *mut KeyEvent;
        let p_base = base_va as usize + KERN_CONSOLE_SHM_POINTER_RING_OFF;
        let p_prod = &*(p_base as *const AtomicU32);
        let p_slots = (p_base + 64) as *mut PointerEvent;
        for idx in 0..12usize {
            let seq = (idx + 1) as u64;
            core::ptr::write(
                k_slots.add(idx),
                KeyEvent::new(
                    KeyCode(KEY_I),
                    KeyAction::Press,
                    KeyModifiers(0),
                    u32::from(b'i'),
                    seq,
                    seq,
                ),
            );
            core::ptr::write(
                p_slots.add(idx),
                PointerEvent::new(
                    PointerEventKind::Move,
                    PTR_FLAG_RELATIVE,
                    1,
                    0,
                    0,
                    2,
                    1,
                    0,
                    0,
                    PointerSeatRole::Primary,
                    seq,
                ),
            );
        }
        k_prod.store(12, Ordering::Release);
        p_prod.store(12, Ordering::Release);
    }

    let Ok(mut portal) = Ring2PortalView::from_user_va(base_va) else {
        assert_eq!(0, 1);
        return;
    };
    let mut app = AlternatingPumpProbe::ZERO;
    assert!(portal.with_regions(|r| app.init(hdr, &r)).is_ok());
    let mut host = Ring2LoopHost::new(&mut portal);
    assert!(host.hw_cursor_active());

    // Step 1 must poll exactly MAX_INPUT_EVENTS_PER_STEP (16) alternating K,P,K,P... events!
    assert!(host.step_once(&mut app, 100));
    assert_eq!(app.order_len, MAX_INPUT_EVENTS_PER_STEP);
    for (i, &actual) in app.order.iter().enumerate().take(MAX_INPUT_EVENTS_PER_STEP) {
        let expected = if i % 2 == 0 { b'K' } else { b'P' };
        assert_eq!(actual, expected, "alternating fairness at idx={i}");
    }

    // Mutate shell_state_word and verify Phase 2 triggers `on_shell_state_changed` + Step 2 drains remaining 8.
    // SAFETY: `shm` remains valid and aligned for the duration of the test.
    unsafe {
        let mb = &*((base_va as usize + KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF)
            as *const ClientControlMailbox);
        mb.publish_shell_state(SHELL_STATE_HW_CURSOR_ACTIVE, 5);
    }
    assert!(host.step_once(&mut app, 110));
    assert_eq!(app.shell_events, 1);
    assert!(!app.last_shell.quick_menu_open);
    assert!(app.last_shell.hw_cursor_active);
    assert_eq!(app.last_shell.menu_state_epoch, 5);
    assert_eq!(app.order_len, 24);
}
