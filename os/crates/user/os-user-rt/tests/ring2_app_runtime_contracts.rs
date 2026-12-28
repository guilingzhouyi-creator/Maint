//! Stage W2 contracts: `StaticBssSlot` exclusive `.bss` ownership & re-entry rejection,
//! `Ring2PortalView` zero-copy asymmetric projection, and a second heterogeneous `Ring2App`
//! (`StatusMonitorApp`) reusing `Ring2LoopHost` with zero duplicated event-loop code (Miri-safe).

use core::sync::atomic::Ordering;

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_HAS_GOP, ConsoleShmPortalHeader,
    SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLease, SurfaceLeaseSyncSlot, SurfaceLeaseTable,
};
use os_abi::console_shm::{SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF};
use os_abi::constants::{
    KERN_CAP_RIGHT_ALL, KERN_CONSOLE_SHM_FAST_STATUS_OFF, KERN_CONSOLE_SHM_HEARTBEAT_OFF,
    KERN_CONSOLE_SHM_IDL_BUF_BYTES, KERN_CONSOLE_SHM_IDL_REP_OFF, KERN_CONSOLE_SHM_IDL_REQ_OFF,
    KERN_CONSOLE_SHM_INPUT_RING_OFF, KERN_CONSOLE_SHM_INPUT_SLOTS, KERN_CONSOLE_SHM_LOCALE_BYTES,
    KERN_CONSOLE_SHM_SURFACE_OFF, KERN_USER_CONSOLE_SHM_VA, UI_PIXEL_FMT_BGRX8888,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::{KernelFastStatus, KernelFastStatusSnapshot};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::pointer_abi::PointerEvent;
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_user_rt::app::{
    FrameBandContext, HeadlessApp, Ring2AppCore, Ring2LoopHost, Ring2RenderSurface,
};
use os_user_rt::mem::StaticBssSlot;
use os_user_rt::portal::{Ring2PortalRegions, Ring2PortalView};

#[repr(align(4096))]
#[derive(Clone, Copy)]
struct Page4K([u8; 4096]);

struct StatusMonitorApp {
    initialized: bool,
    last_procs: u16,
    keys_seen: u32,
    pointers_seen: u32,
    theme_id: u16,
    dirty: bool,
    needs_backdrop: bool,
    committed_frames: u64,
}

impl StatusMonitorApp {
    const fn new() -> Self {
        Self {
            initialized: false,
            last_procs: 0,
            keys_seen: 0,
            pointers_seen: 0,
            theme_id: ConsoleThemePreset::SlateDark as u16,
            dirty: false,
            needs_backdrop: false,
            committed_frames: 0,
        }
    }
}

impl Ring2AppCore for StatusMonitorApp {
    fn init(
        &mut self,
        hdr: ConsoleShmPortalHeader,
        _regions: &Ring2PortalRegions<'_>,
    ) -> Result<(), KernelErrorCode> {
        self.initialized = true;
        self.theme_id = hdr.theme_preset_id;
        Ok(())
    }

    fn on_fast_status(
        &mut self,
        _seq: u32,
        snap: KernelFastStatusSnapshot,
        _locale_bytes: &[u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    ) {
        if snap.active_procs != self.last_procs {
            self.last_procs = snap.active_procs;
            self.dirty = true;
        }
    }

    fn on_key_event(&mut self, ev: KeyEvent, _now_tick: u64, _host: &mut Ring2LoopHost<'_>) {
        self.keys_seen += 1;
        if ev.utf8_scalar == u32::from(b't') {
            self.theme_id = ConsoleThemePreset::MidnightBlue as u16;
            self.needs_backdrop = true;
        } else {
            self.dirty = true;
        }
    }

    fn on_pointer_event(&mut self, _ev: PointerEvent, _now_tick: u64) {
        self.pointers_seen += 1;
        self.dirty = true;
    }
}

impl Ring2RenderSurface for StatusMonitorApp {
    fn backdrop_color_rgb(&self) -> u32 {
        0x000F_172A
    }

    fn active_theme_preset(&self) -> u16 {
        self.theme_id
    }

    fn take_needs_backdrop_flush(&mut self) -> bool {
        core::mem::replace(&mut self.needs_backdrop, false)
    }

    fn has_pending_dirty(&self) -> bool {
        self.dirty
    }

    fn prepare_dirty_frame(&mut self, _fb_width: u16, _fb_height: u16, force_full: bool) -> bool {
        force_full || self.dirty
    }

    fn next_dirty_band(&self, after_y: u16, band_h: u16, fb_height: u16) -> Option<(u16, u16)> {
        if self.dirty && after_y == 0 && fb_height > 0 {
            Some((0, band_h.min(fb_height)))
        } else {
            None
        }
    }

    fn rasterize_band(&self, ctx: &mut FrameBandContext<'_>) -> usize {
        if ctx.surface.len() >= 16 && !ctx.out_rects.is_empty() {
            ctx.surface[..16].fill(0x0011_2233);
            ctx.out_rects[0] = DirtyRect {
                x: 0,
                y: ctx.band_y_origin,
                width: 16,
                height: 1,
            };
            1
        } else {
            0
        }
    }

    fn on_frame_committed(&mut self, hb: &StreamRenderHeartbeat, now_tick: u64, frame_seq: u64) {
        self.dirty = false;
        self.committed_frames = frame_seq;
        hb.record_commit(now_tick, frame_seq, 0, 1);
    }
}

static TEST_SLOT: StaticBssSlot<StatusMonitorApp> = StaticBssSlot::new(StatusMonitorApp::new());

#[test]
fn static_bss_slot_enforces_exclusive_borrow_and_rejects_reentry() {
    let out = TEST_SLOT.with_exclusive(|app| {
        assert!(!app.initialized);
        // Re-entering the same StaticBssSlot while borrowed MUST return None (fail-closed).
        assert!(TEST_SLOT.with_exclusive(|_| 1usize).is_none());
        app.keys_seen = 7;
        app.keys_seen
    });
    assert_eq!(out, Some(7));
    // After guard drop, slot is cleanly reusable and preserves state across borrows.
    assert_eq!(TEST_SLOT.with_exclusive(|app| app.keys_seen), Some(7));
}

#[test]
fn second_heterogeneous_ring2_app_runs_on_generic_loop_host() {
    let pages = (KERN_CONSOLE_SHM_SURFACE_OFF as usize + 64 * 64 * 4).div_ceil(4096);
    let mut shm = vec![Page4K([0u8; 4096]); pages];
    let base_va = shm[0].0.as_mut_ptr() as u64;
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
        total_shm_bytes: KERN_CONSOLE_SHM_SURFACE_OFF + 64 * 64 * 4,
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
    // SAFETY: `shm.0` is 4 KiB-aligned and sized >= `total_shm_bytes`; writing sealed header,
    // fast-status snapshot, and 1 input event simulates Ring 0 HHDM producer writes.
    unsafe {
        core::ptr::write(base_va as *mut ConsoleShmPortalHeader, hdr);
        let fast =
            &*((base_va as usize + KERN_CONSOLE_SHM_FAST_STATUS_OFF) as *const KernelFastStatus);
        fast.publish(&KernelFastStatusSnapshot {
            active_procs: 5,
            online_cpus: 2,
            ..KernelFastStatusSnapshot::EMPTY
        });
        let ring_base = base_va as usize + KERN_CONSOLE_SHM_INPUT_RING_OFF as usize;
        let slot0 = (ring_base + SHM_INPUT_RING_SLOTS_OFF) as *mut KeyEvent;
        core::ptr::write(
            slot0,
            KeyEvent::new(
                KeyCode(0x14),
                KeyAction::Press,
                KeyModifiers(0),
                u32::from(b't'),
                1,
                10,
            ),
        );
        let prod =
            &*((ring_base + SHM_INPUT_RING_PROD_HEAD_OFF) as *const core::sync::atomic::AtomicU32);
        prod.store(1, Ordering::Release);
    }

    let portal_res = Ring2PortalView::from_user_va(base_va);
    assert!(portal_res.is_ok(), "valid SHM portal");
    let Ok(mut portal) = portal_res else {
        return;
    };
    let mut app = StatusMonitorApp::new();
    assert!(portal.with_regions(|r| app.init(hdr, &r)).is_ok());
    let mut host = Ring2LoopHost::new(&mut portal);
    assert!(host.step_once(&mut app, 20));
    assert_eq!(app.last_procs, 5);
    assert_eq!(app.keys_seen, 1);
    assert_eq!(app.committed_frames, 1);
    let hb_theme = host
        .portal_mut()
        .with_regions(|r| r.heartbeat.active_theme(0));
    assert_eq!(
        hb_theme,
        ConsoleThemePreset::MidnightBlue as u16,
        "Ring2LoopHost backdrop flush must sync active_theme atomically to Domain C2"
    );
    // Verify raw Domain C2 heartbeat memory reflects the theme preset directly.
    // SAFETY: `KERN_CONSOLE_SHM_HEARTBEAT_OFF` lies in validated `shm.0`.
    let raw_hb = unsafe {
        &*((base_va as usize + KERN_CONSOLE_SHM_HEARTBEAT_OFF) as *const StreamRenderHeartbeat)
    };
    assert_eq!(
        raw_hb.active_theme(0),
        ConsoleThemePreset::MidnightBlue as u16
    );
}

struct HeadlessMetricsWatcher {
    seen_procs: u16,
    seen_keys: u32,
}

impl Ring2AppCore for HeadlessMetricsWatcher {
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
        snap: KernelFastStatusSnapshot,
        _locale_bytes: &[u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    ) {
        self.seen_procs = snap.active_procs;
    }

    fn on_key_event(&mut self, _ev: KeyEvent, _now_tick: u64, _host: &mut Ring2LoopHost<'_>) {
        self.seen_keys += 1;
    }

    fn on_pointer_event(&mut self, _ev: PointerEvent, _now_tick: u64) {}
}

#[test]
fn headless_app_implements_only_core_trait_without_touching_pixel_surface() {
    let pages = (KERN_CONSOLE_SHM_SURFACE_OFF as usize + 64 * 64 * 4).div_ceil(4096);
    let mut shm = vec![Page4K([0u8; 4096]); pages];
    let base_va = shm[0].0.as_mut_ptr() as u64;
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
        total_shm_bytes: KERN_CONSOLE_SHM_SURFACE_OFF + 64 * 64 * 4,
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
    // SAFETY: `shm` is 4 KiB-aligned and covers `total_shm_bytes`.
    unsafe {
        core::ptr::write(base_va as *mut ConsoleShmPortalHeader, hdr);
        let fast =
            &*((base_va as usize + KERN_CONSOLE_SHM_FAST_STATUS_OFF) as *const KernelFastStatus);
        fast.publish(&KernelFastStatusSnapshot {
            active_procs: 9,
            ..KernelFastStatusSnapshot::EMPTY
        });
    }
    let portal_res = Ring2PortalView::from_user_va(base_va);
    assert!(portal_res.is_ok(), "valid portal");
    let Ok(mut portal) = portal_res else {
        return;
    };
    let mut app = HeadlessApp(HeadlessMetricsWatcher {
        seen_procs: 0,
        seen_keys: 0,
    });
    assert!(portal.with_regions(|r| app.init(hdr, &r)).is_ok());
    let mut host = Ring2LoopHost::new(&mut portal);
    host.fill_backdrop_and_flush(&mut app);
    let _ = host.step_once(&mut app, 30);
    assert_eq!(app.0.seen_procs, 9);
    // Pixel surface must remain completely untouched (all zero) by a headless Ring 2 app.
    let touched = host
        .portal_mut()
        .with_regions(|r| r.surface.iter().any(|&px| px != 0));
    assert!(!touched);
}

#[test]
fn surface_lease_sync_slot_excludes_ring1_l2_modal_pixels_from_ring2_blits() {
    let mut slot = SurfaceLeaseSyncSlot::new_zeroed();
    let modal_card = DirtyRect {
        x: 320,
        y: 200,
        width: 400,
        height: 220,
    };
    let mut l0_lease = SurfaceLease {
        surface_id: 1,
        owner_gen: 1,
        owner_pid: 2,
        z_tier: 0,
        occluder_count: 0,
        active: 1,
        sub_order: 0,
        reserved0: 0,
        clip_rect: DirtyRect {
            x: 0,
            y: 0,
            width: 1280,
            height: 720,
        },
        occluders: [DirtyRect::default(); os_abi::compositor_abi::SURFACE_LEASE_MAX_OCCLUDERS],
    };
    assert!(l0_lease.push_occluder(modal_card));
    let ep = slot.publish_leases(&[l0_lease], true);
    assert_eq!(ep, 2);
    assert!(slot.is_trusted_modal_active());
    assert!(!slot.is_watchdog_rerender_acked());
    slot.mark_watchdog_rerender_acked();
    assert!(slot.is_watchdog_rerender_acked());

    // Simulate Ring 0 syncing Domain B slot into SurfaceLeaseTable and clipping a malicious
    // fullscreen Ring 2 blit (`pid = 2`).
    let mut snap = [SurfaceLease::EMPTY; SURFACE_LEASE_SYNC_MAX_SLOTS];
    let (snap_ep, count, modal) = slot.read_snapshot(&mut snap);
    assert_eq!((snap_ep, count, modal), (2, 1, true));
    // Odd in-flight seqlock epoch MUST be rejected fail-closed (`(0, 0, modal)`), never returning torn leases.
    slot.begin_lease_write();
    let mut torn_snap = [l0_lease; SURFACE_LEASE_SYNC_MAX_SLOTS];
    let (torn_ep, torn_count, _) = slot.read_snapshot(&mut torn_snap);
    assert_eq!((torn_ep, torn_count), (0, 0));
    let ep2 = slot.commit_published_leases(1, true);
    assert_eq!(ep2, 4);
    let mut table = SurfaceLeaseTable::<8>::new();
    table.replace_all(&snap[..count]);

    let malicious_full = DirtyRect {
        x: 0,
        y: 0,
        width: 1280,
        height: 720,
    };
    let mut strips = [DirtyRect::default(); 8];
    let n = table.clip_owner_rect(2, 1280, 720, malicious_full, &mut strips);
    assert_eq!(
        n, 4,
        "subtracting centered L2 card yields 4 disjoint outer strips"
    );
    for s in strips.iter().take(n) {
        assert!(
            s.intersect(modal_card).is_empty(),
            "Ring 2 clip strip must NEVER overlap Layer 2 Trusted Approval card"
        );
    }
    // Ring 1 (`pid = 1`) has no restrictive client lease and can blit directly over the card rect.
    let n_r1 = table.clip_owner_rect(1, 1280, 720, modal_card, &mut strips);
    assert_eq!(n_r1, 1);
    assert_eq!(strips[0], modal_card);
}
