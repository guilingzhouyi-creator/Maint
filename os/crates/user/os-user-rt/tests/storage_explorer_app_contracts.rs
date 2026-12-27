//! Stage S2 contracts: decoupled graphical Ring 2 `StorageExplorerApp` consuming
//! `os_user_rt::storage::*` and Domain D `StorageWatchRing` (`R2:RO`) with zero `os-console`
//! or Ring 1 dependencies, multi-reader broadcast isolation, and overflow gap accounting (Miri-safe).

use core::sync::atomic::Ordering;

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_HAS_GOP, ConsoleShmPortalHeader,
};
use os_abi::console_shm::{SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF};
use os_abi::constants::{
    KERN_CAP_RIGHT_ALL, KERN_CONSOLE_SHM_FAST_STATUS_OFF, KERN_CONSOLE_SHM_IDL_BUF_BYTES,
    KERN_CONSOLE_SHM_IDL_REP_OFF, KERN_CONSOLE_SHM_IDL_REQ_OFF, KERN_CONSOLE_SHM_INPUT_RING_OFF,
    KERN_CONSOLE_SHM_INPUT_SLOTS, KERN_CONSOLE_SHM_LOCALE_BYTES,
    KERN_CONSOLE_SHM_STORAGE_WATCH_OFF, KERN_CONSOLE_SHM_SURFACE_OFF, KERN_USER_CONSOLE_SHM_VA,
    UI_PIXEL_FMT_BGRX8888,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::{KernelFastStatus, KernelFastStatusSnapshot};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::pointer_abi::PointerEvent;
use os_abi::storage_fs_abi::{
    StorageEntryKind, StorageWatchEvent, StorageWatchKind, StorageWatchRing,
};
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_user_rt::app::{FrameBandContext, Ring2AppCore, Ring2LoopHost, Ring2RenderSurface};
use os_user_rt::portal::{Ring2PortalRegions, Ring2PortalView};
use os_user_rt::storage::{
    StorageCreateSpec, StorageListQuery, create_entry, delete_or_restore_entry, list_entries_page,
    poll_watch_events, query_partitions, stat_entry,
};

#[repr(align(4096))]
#[derive(Clone, Copy)]
struct Page4K([u8; 4096]);

fn build_mock_portal_shm(fb_w: u32, fb_h: u32) -> (Vec<Page4K>, ConsoleShmPortalHeader) {
    let surf_bytes = fb_w * fb_h * 4;
    let pages = (KERN_CONSOLE_SHM_SURFACE_OFF as usize + surf_bytes as usize).div_ceil(4096);
    let mut shm = vec![Page4K([0u8; 4096]); pages];
    let base_va = shm[0].0.as_mut_ptr() as u64;
    let hdr = ConsoleShmPortalHeader {
        magic: 0,
        abi_version: 0,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        fb_width: fb_w,
        fb_height: fb_h,
        fb_stride_pixels: fb_w,
        boot_mode_flags: CONSOLE_PORTAL_FLAG_HAS_GOP | CONSOLE_PORTAL_FLAG_BAND_STAGING,
        input_ring_offset: KERN_CONSOLE_SHM_INPUT_RING_OFF,
        input_ring_slots: KERN_CONSOLE_SHM_INPUT_SLOTS,
        theme_preset_id: ConsoleThemePreset::SlateDark as u16,
        idl_req_offset: KERN_CONSOLE_SHM_IDL_REQ_OFF,
        idl_rep_offset: KERN_CONSOLE_SHM_IDL_REP_OFF,
        idl_buf_bytes: KERN_CONSOLE_SHM_IDL_BUF_BYTES,
        surface_offset: KERN_CONSOLE_SHM_SURFACE_OFF,
        surface_bytes: surf_bytes,
        total_shm_bytes: KERN_CONSOLE_SHM_SURFACE_OFF + surf_bytes,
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
    }
    (shm, hdr)
}

fn simulate_ring1_publish_watch(
    base_va: u64,
    kind: StorageWatchKind,
    vol_id: u16,
    parent_id: u64,
    entry_id: u64,
    gen_epoch: u64,
) -> u32 {
    // SAFETY: caller holds no active portal projection while simulating Ring 1 producer writes
    // into Domain D Page 5 (`KERN_CONSOLE_SHM_STORAGE_WATCH_OFF`).
    unsafe {
        let ring = &mut *((base_va as usize + KERN_CONSOLE_SHM_STORAGE_WATCH_OFF)
            as *mut StorageWatchRing);
        ring.publish(kind, vol_id, parent_id, entry_id, gen_epoch)
    }
}

/// Decoupled graphical Ring 2 visual storage explorer app (`0` `os-console` or Ring 1 deps).
struct StorageExplorerApp {
    last_storage_epoch: u8,
    watch_cursor: u32,
    events_seen: u32,
    last_entry_id: u64,
    dropped_gaps: u32,
    selected_row: usize,
    dirty: bool,
    committed_frames: u64,
}

impl StorageExplorerApp {
    const fn new() -> Self {
        Self {
            last_storage_epoch: 0,
            watch_cursor: 0,
            events_seen: 0,
            last_entry_id: 0,
            dropped_gaps: 0,
            selected_row: 0,
            dirty: true,
            committed_frames: 0,
        }
    }
}

impl Ring2AppCore for StorageExplorerApp {
    fn init(
        &mut self,
        _hdr: ConsoleShmPortalHeader,
        regions: &Ring2PortalRegions<'_>,
    ) -> Result<(), KernelErrorCode> {
        let mut init_ev = [StorageWatchEvent::ZERO; 4];
        let (n, gap) = regions
            .storage_watch
            .drain_since(&mut self.watch_cursor, &mut init_ev);
        self.events_seen = self.events_seen.saturating_add(n as u32);
        self.dropped_gaps = self.dropped_gaps.saturating_add(gap);
        if n > 0 {
            self.last_entry_id = init_ev[n - 1].entry_id;
        }
        Ok(())
    }

    fn on_fast_status(
        &mut self,
        _seq: u32,
        snap: KernelFastStatusSnapshot,
        _locale_bytes: &[u8; KERN_CONSOLE_SHM_LOCALE_BYTES],
    ) {
        if snap.storage_epoch != self.last_storage_epoch {
            self.last_storage_epoch = snap.storage_epoch;
            self.dirty = true;
        }
    }

    fn on_key_event(&mut self, ev: KeyEvent, _now_tick: u64, host: &mut Ring2LoopHost<'_>) {
        match ev.utf8_scalar as u8 {
            b'j' => {
                self.selected_row = self.selected_row.saturating_add(1);
                self.dirty = true;
            }
            b'k' => {
                self.selected_row = self.selected_row.saturating_sub(1);
                self.dirty = true;
            }
            b'r' => {
                let mut buf = [StorageWatchEvent::ZERO; 8];
                let (n, gap) = poll_watch_events(host, &mut self.watch_cursor, &mut buf);
                self.events_seen = self.events_seen.saturating_add(n as u32);
                self.dropped_gaps = self.dropped_gaps.saturating_add(gap);
                if n > 0 {
                    self.last_entry_id = buf[n - 1].entry_id;
                    self.dirty = true;
                }
            }
            _ => {}
        }
    }

    fn on_pointer_event(&mut self, ev: PointerEvent, _now_tick: u64) {
        if ev.wheel_v < 0 {
            self.selected_row = self.selected_row.saturating_add(1);
            self.dirty = true;
        } else if ev.wheel_v > 0 {
            self.selected_row = self.selected_row.saturating_sub(1);
            self.dirty = true;
        }
    }
}

impl Ring2RenderSurface for StorageExplorerApp {
    fn backdrop_color_rgb(&self) -> u32 {
        0x000F_172A
    }

    fn active_theme_preset(&self) -> u16 {
        ConsoleThemePreset::SlateDark as u16
    }

    fn take_needs_backdrop_flush(&mut self) -> bool {
        false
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
        let row_color = if self.selected_row > 0 {
            0x001E_3A5F
        } else {
            0x0025_63EB
        };
        if ctx.surface.len() >= 32 && !ctx.out_rects.is_empty() {
            ctx.surface[..32].fill(row_color);
            ctx.out_rects[0] = DirtyRect {
                x: 0,
                y: ctx.band_y_origin,
                width: 32,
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

#[test]
fn storage_explorer_app_observes_watch_ring_and_renders_via_ring2_host() {
    let (mut shm, hdr) = build_mock_portal_shm(64, 64);
    let base_va = shm[0].0.as_mut_ptr() as u64;
    // Publish 1 initial watch event before app init + fast-status storage_epoch = 3 + 'r' & 'j' keys.
    assert_eq!(
        simulate_ring1_publish_watch(base_va, StorageWatchKind::Mounted, 1, 1, 1, 1),
        1
    );
    // SAFETY: `shm` covers Domain A + InputRing; no portal view borrowed yet.
    unsafe {
        let fast =
            &*((base_va as usize + KERN_CONSOLE_SHM_FAST_STATUS_OFF) as *const KernelFastStatus);
        fast.publish(&KernelFastStatusSnapshot {
            active_procs: 5,
            online_cpus: 1,
            storage_epoch: 3,
            ..KernelFastStatusSnapshot::EMPTY
        });
        let ring_base = base_va as usize + KERN_CONSOLE_SHM_INPUT_RING_OFF as usize;
        let slots = (ring_base + SHM_INPUT_RING_SLOTS_OFF) as *mut KeyEvent;
        core::ptr::write(
            slots.add(0),
            KeyEvent::new(
                KeyCode(0x13),
                KeyAction::Press,
                KeyModifiers(0),
                u32::from(b'r'),
                1,
                10,
            ),
        );
        core::ptr::write(
            slots.add(1),
            KeyEvent::new(
                KeyCode(0x24),
                KeyAction::Press,
                KeyModifiers(0),
                u32::from(b'j'),
                2,
                11,
            ),
        );
        let prod =
            &*((ring_base + SHM_INPUT_RING_PROD_HEAD_OFF) as *const core::sync::atomic::AtomicU32);
        prod.store(2, Ordering::Release);
    }

    let portal_res = Ring2PortalView::from_user_va(base_va);
    assert!(portal_res.is_ok(), "valid Ring2PortalView");
    let Ok(mut portal) = portal_res else {
        return;
    };
    let mut app = StorageExplorerApp::new();
    assert_eq!(portal.with_regions(|r| app.init(hdr, &r)), Ok(()));
    assert_eq!(app.events_seen, 1);
    assert_eq!(app.last_entry_id, 1);

    // Publish a second live watch event after init (simulating Ring 1 `storage.collection.create`).
    assert_eq!(
        simulate_ring1_publish_watch(base_va, StorageWatchKind::EntryCreated, 1, 1, 5, 2),
        2
    );

    let mut host = Ring2LoopHost::new(&mut portal);
    assert!(host.step_once(&mut app, 25));
    assert_eq!(app.last_storage_epoch, 3);
    assert_eq!(app.events_seen, 2);
    assert_eq!(app.last_entry_id, 5);
    assert_eq!(app.selected_row, 1);
    // C0 honest deferred-commit invariant: final band is staged pending commit, so
    // `on_frame_committed` must NOT have fired yet before `commit_pending_dirty_for()`.
    assert_eq!(app.committed_frames, 0);
    assert!(host.pending_dirty() > 0);
    assert!(host.commit_pending_dirty_for(&mut app, 26));
    assert_eq!(host.pending_dirty(), 0);
    assert_eq!(
        app.committed_frames, 1,
        "deferred commit acknowledgement MUST fire on_frame_committed exactly once"
    );
    let px0 = host.portal_mut().with_regions(|r| r.surface[0]);
    assert_eq!(px0, 0x001E_3A5F);
}

#[test]
fn idl_client_rejects_oversize_payload_without_silent_truncation() {
    use os_abi::error::KernelErrorCode;
    use os_abi::pipe_stage_abi::PipeStageList;
    use os_user_rt::{IDL_CLIENT_MAX_WIRE_ARGS, IdlCallSpec, try_invoke_ring1_idl};

    let (mut shm, _hdr) = build_mock_portal_shm(64, 64);
    let base_va = shm[0].0.as_mut_ptr() as u64;
    let Ok(mut portal) = Ring2PortalView::from_user_va(base_va) else {
        return;
    };
    let oversized = vec![0xAAu8; IDL_CLIENT_MAX_WIRE_ARGS + 1];
    let spec = IdlCallSpec {
        domain_id: 1,
        operation_id: 1,
        req_seq: 9,
        request_flags: 0,
        schema_fingerprint: 0,
        pipe_stages: PipeStageList::new(),
        wire_args: &oversized,
    };
    let res = try_invoke_ring1_idl(&mut portal, &spec, |_, _, _| ());
    assert_eq!(res, Err(KernelErrorCode::InvalidLength));
}

#[test]
fn storage_watch_ring_multi_reader_broadcast_and_overflow_gap_accounting() {
    let (mut shm, _hdr) = build_mock_portal_shm(64, 64);
    let base_va = shm[0].0.as_mut_ptr() as u64;
    for i in 1u64..=20 {
        let seq = simulate_ring1_publish_watch(base_va, StorageWatchKind::EntryCreated, 1, 1, i, i);
        assert_eq!(seq, i as u32);
    }
    let portal_res = Ring2PortalView::from_user_va(base_va);
    assert!(portal_res.is_ok(), "valid portal");
    let Ok(mut portal) = portal_res else {
        return;
    };
    // Two independent Ring 2 consumers drain the exact same ring with zero SHM mutation.
    let mut c1 = 0u32;
    let mut c2 = 0u32;
    let mut ev1 = [StorageWatchEvent::ZERO; 16];
    let mut ev2 = [StorageWatchEvent::ZERO; 16];
    let (n1, gap1) = portal.poll_storage_watch(&mut c1, &mut ev1);
    let (n2, gap2) = portal.poll_storage_watch(&mut c2, &mut ev2);
    assert_eq!((n1, gap1, c1), (16, 4, 20));
    assert_eq!((n2, gap2, c2), (16, 4, 20));
    assert_eq!(ev1[0].entry_id, 5);
    assert_eq!(ev1[15].entry_id, 20);
    assert_eq!(ev1, ev2);
    // Subsequent poll with no new publishes returns (0, 0).
    assert_eq!(portal.poll_storage_watch(&mut c1, &mut ev1), (0, 0));
}

#[test]
fn storage_sdk_fails_closed_when_catalog_does_not_expose_storage_ops() {
    let (mut shm, _hdr) = build_mock_portal_shm(64, 64);
    let base_va = shm[0].0.as_mut_ptr() as u64;
    let portal_res = Ring2PortalView::from_user_va(base_va);
    assert!(portal_res.is_ok(), "valid portal");
    let Ok(mut portal) = portal_res else {
        return;
    };
    let mut host = Ring2LoopHost::new(&mut portal);
    assert_eq!(
        query_partitions(&mut host, 1, None, |_| ()),
        Err(KernelErrorCode::ToolNotFound)
    );
    assert_eq!(
        list_entries_page(&mut host, 2, StorageListQuery::ROOT_FIRST_PAGE, |_| ()),
        Err(KernelErrorCode::ToolNotFound)
    );
    assert_eq!(
        stat_entry(&mut host, 3, 1, true, |_| ()),
        Err(KernelErrorCode::ToolNotFound)
    );
    assert_eq!(
        create_entry(
            &mut host,
            4,
            &StorageCreateSpec {
                parent_id: 1,
                name: "docs",
                kind: StorageEntryKind::Collection,
                purpose_id: 1,
            },
            |_| (),
        ),
        Err(KernelErrorCode::ToolNotFound)
    );
    assert_eq!(
        delete_or_restore_entry(&mut host, 5, 5, false, |_| ()),
        Err(KernelErrorCode::ToolNotFound)
    );
}
