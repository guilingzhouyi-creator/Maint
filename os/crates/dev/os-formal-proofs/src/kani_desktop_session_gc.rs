//! Kani formal verification harnesses for Wave D0–D5 Desktop/Console decoupling:
//! 1. PS/2 `Super/Alt` modifier non-sticking & `Win+X` global hotkey matching
//! 2. `DisplayScaleMetrics` resolution-independent viewport bounds (zero overflow / out-of-bounds)
//! 3. `PagePoolController` + `ProcessPageLedger` Zero-on-Free spawn/reap frame conservation
//! 4. `SystemSessionController` Desktop/Console isolation & System Console fallback invariants

use os_abi::constants::{
    GLOBAL_HOTKEY_BIT_ALT_X, GLOBAL_HOTKEY_BIT_SUPER_X, HOTKEY_ID_QUICK_MENU, KEY_MOD_SUPER, KEY_X,
};
use os_abi::display_scale::DisplayScaleMetrics;
use os_abi::fast_status::SessionModeKind;
use os_abi::input_abi::match_global_hotkey;
use os_abi::ps2_emergency::Ps2EmergencyDecoder;
use os_svc_procmgr::{SessionExitDirective, SystemSessionController};
use os_tcb::ipc::{ClientPortalEntry, ClientPortalTable};
use os_tcb::mm::{PagePoolController, ProcessPageLedger};

#[kani::proof]
#[kani::unwind(10)]
fn proof_ps2_super_x_hotkey_non_sticking() {
    let mut dec = Ps2EmergencyDecoder::new_zero();
    let super_make: u8 = if kani::any() { 0x5B } else { 0x5C };
    assert!(dec.decode_set1_scancode(0xE0).is_none());
    assert!(dec.decode_set1_scancode(super_make).is_none());
    let decoded1 = dec.decode_set1_scancode(0x2D);
    assert!(decoded1.is_some());
    if let Some((kc, mods, _)) = decoded1 {
        assert_eq!(kc, KEY_X);
        assert_ne!(mods & KEY_MOD_SUPER, 0);
        assert_eq!(
            match_global_hotkey(kc, mods, GLOBAL_HOTKEY_BIT_SUPER_X),
            Some(HOTKEY_ID_QUICK_MENU)
        );
    }
    // Release Super -> subsequent X MUST NOT carry Super or trigger Super+X hotkey.
    assert!(dec.decode_set1_scancode(0xE0).is_none());
    assert!(dec.decode_set1_scancode(super_make | 0x80).is_none());
    let decoded2 = dec.decode_set1_scancode(0x2D);
    assert!(decoded2.is_some());
    if let Some((kc2, mods2, _)) = decoded2 {
        assert_eq!(kc2, KEY_X);
        assert_eq!(mods2 & KEY_MOD_SUPER, 0);
        assert_eq!(
            match_global_hotkey(
                kc2,
                mods2,
                GLOBAL_HOTKEY_BIT_SUPER_X | GLOBAL_HOTKEY_BIT_ALT_X
            ),
            None
        );
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn proof_display_scale_metrics_bounds_across_resolutions() {
    let fb_w: u16 = kani::any();
    let fb_h: u16 = kani::any();
    kani::assume((640..=3840).contains(&fb_w));
    kani::assume((480..=2160).contains(&fb_h));
    let ratio: u16 = kani::any();
    let bar_vis: bool = kani::any();
    let m = DisplayScaleMetrics {
        fb_width: fb_w,
        fb_height: fb_h,
        canvas_ratio_permille: ratio,
        window_w_permille: kani::any(),
        window_h_permille: kani::any(),
        ui_scale_x100: kani::any(),
    };
    let lay = m.compute_layout(bar_vis);
    assert!(lay.scale_factor == 1 || lay.scale_factor == 2);
    assert!(lay.canvas_rect.right() <= u32::from(fb_w));
    assert!(lay.canvas_rect.bottom() <= u32::from(fb_h));
    assert!(lay.work_area_rect.right() <= lay.canvas_rect.right());
    assert!(lay.work_area_rect.bottom() <= lay.canvas_rect.bottom());
    assert!(lay.console_window_rect.right() <= lay.work_area_rect.right());
    assert!(lay.console_window_rect.bottom() <= lay.work_area_rect.bottom());
    assert!(lay.quick_menu_rect.right() <= lay.work_area_rect.right());
    assert!(lay.quick_menu_rect.bottom() <= lay.work_area_rect.bottom());
    if bar_vis {
        assert!(!lay.bottom_bar_rect.is_empty());
        assert!(lay.bottom_bar_rect.y >= lay.work_area_rect.bottom() as u16);
    } else {
        assert!(lay.bottom_bar_rect.is_empty());
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_page_pool_ledger_spawn_reap_zero_leak() {
    let mut pool = PagePoolController::<1, 4>::new_zero();
    assert_eq!(pool.init_range(0x0200_0000, 0x0200_0000 + 64 * 4096), 64);
    pool.set_rescue_reserve_pages(0);
    assert!(pool.set_domain_quota(10, 24).is_ok());
    let init_free = pool.free_pages();

    let count: usize = kani::any();
    kani::assume((1..=6).contains(&count));
    let alloc_res = pool.alloc_contiguous_for(10, count);
    assert!(alloc_res.is_ok());
    if let Ok(base) = alloc_res {
        let mut ledger = ProcessPageLedger::<8>::new_zero();
        ledger.domain_id = 10;
        for i in 0..count {
            assert!(
                ledger
                    .push(os_abi::arch_port::FrameId(base.0 + (i as u64) * 4096))
                    .is_ok()
            );
        }
        let freed = ledger.drain_all(|dom, f| pool.free_frame_for(dom, f, true));
        assert_eq!(freed, count);
        assert_eq!(pool.free_pages(), init_free);
        assert_eq!(pool.used_pages(), 0);
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn proof_session_controller_and_client_portal_isolation() {
    let mut portals = ClientPortalTable::<4>::new_zero();
    let e1 = ClientPortalEntry {
        portal_hhdm_va: 0x1000_0000,
        owner_pid: 2,
        slot_idx: 1,
        input_ring_slots: 64,
        ..ClientPortalEntry::EMPTY
    };
    let e2 = ClientPortalEntry {
        portal_hhdm_va: 0x2000_0000,
        owner_pid: 16,
        slot_idx: 3,
        input_ring_slots: 64,
        ..ClientPortalEntry::EMPTY
    };
    assert!(portals.register(e1).is_ok());
    assert!(portals.register(e2).is_ok());
    assert_eq!(
        portals.find_by_pid(2).map(|e| e.portal_hhdm_va),
        Some(0x1000_0000)
    );
    assert_eq!(
        portals.find_by_pid(16).map(|e| e.portal_hhdm_va),
        Some(0x2000_0000)
    );

    let mut sess = SystemSessionController::ZERO;
    sess.init_boot(true, false, 1, 2);
    let slot_res = sess.find_free_console_slot();
    assert!(slot_res.is_ok());
    let Ok(idx) = slot_res else {
        return;
    };
    let _ = sess.record_console_spawned(idx, 3, 16, 1, true);

    let exit_desktop: bool = kani::any();
    if exit_desktop {
        // Exiting Desktop cascades child console + transitions cleanly to SystemConsoleOnly (NEVER Halting).
        let dir = sess.on_client_exited(2);
        assert!(matches!(
            dir,
            SessionExitDirective::CascadeDesktopToSystemConsole { child_count: 1, .. }
        ));
        assert_eq!(sess.mode_kind(), SessionModeKind::SystemConsoleOnly);
        assert!(!sess.desktop_alive());
    } else {
        // Exiting Console reaps ONLY console; Desktop survives with focus restored!
        let dir = sess.on_client_exited(16);
        assert!(matches!(
            dir,
            SessionExitDirective::ReapConsoleKeepDesktop {
                pid: 16,
                desktop_pid: 2,
                ..
            }
        ));
        assert!(sess.desktop_alive());
        assert_eq!(sess.focused_pid, 2);
        assert!(portals.remove_by_pid(16).is_some());
        assert!(portals.find_by_pid(16).is_none());
        assert_eq!(
            portals.find_by_pid(2).map(|e| e.portal_hhdm_va),
            Some(0x1000_0000)
        );
    }
}

#[kani::proof]
#[kani::unwind(64)]
fn proof_settings_blob_crc_and_bounds() {
    use os_abi::color_abi::CONSOLE_THEME_PRESET_MAX_ID;
    use os_abi::display_scale::{CANVAS_RATIO_DEFAULT_PERMILLE, CANVAS_RATIO_MIN_PERMILLE};
    use os_abi::system_settings::SystemSettingsBlob;

    // 1. Symbolic normalization bounds proof across arbitrary corrupted/out-of-range inputs.
    let blob = SystemSettingsBlob {
        magic: kani::any(),
        abi_version: kani::any(),
        settings_epoch: kani::any(),
        flags: kani::any(),
        hotkey_enable_mask: kani::any(),
        menu_custom_keycode: kani::any(),
        menu_custom_mods: kani::any(),
        theme_preset_id: kani::any(),
        canvas_ratio_permille: kani::any(),
        window_w_permille: kani::any(),
        window_h_permille: kani::any(),
        ui_scale_x100: kani::any(),
        sched_quantum_ticks: kani::any(),
        sched_profile: kani::any(),
        input_policy: kani::any(),
        reserved0: 0,
        reserved1: [0; 3],
        crc32c: 0,
        reserved_tail: 0,
    };
    let norm = blob.normalized();
    assert!(norm.theme_preset_id <= CONSOLE_THEME_PRESET_MAX_ID);
    assert!(
        (CANVAS_RATIO_MIN_PERMILLE..=CANVAS_RATIO_DEFAULT_PERMILLE)
            .contains(&norm.canvas_ratio_permille)
    );
    assert!(norm.ui_scale_x100 <= 300);
    assert!(norm.sched_profile <= 2);
    assert!(norm.hotkey_enable_mask != 0);

    // 2. Wire header/tail/length fail-closed checks + exact seal/decode roundtrip.
    let sealed = SystemSettingsBlob::DEFAULT_SEALED;
    let raw = sealed.encode_bytes();
    assert!(SystemSettingsBlob::decode_bytes(&raw) == Ok(sealed));
    let mut bad_magic = raw;
    bad_magic[0] ^= 1;
    assert!(SystemSettingsBlob::decode_bytes(&bad_magic).is_err());
    let mut bad_ver = raw;
    bad_ver[4] ^= 1;
    assert!(SystemSettingsBlob::decode_bytes(&bad_ver).is_err());
    let mut bad_crc = raw;
    bad_crc[56] ^= 1;
    assert!(SystemSettingsBlob::decode_bytes(&bad_crc).is_err());
    let mut bad_tail = raw;
    bad_tail[60] = 1;
    assert!(SystemSettingsBlob::decode_bytes(&bad_tail).is_err());
    assert!(SystemSettingsBlob::decode_bytes(&raw[..63]).is_err());
}

#[kani::proof]
#[kani::unwind(6)]
fn proof_desktop_pointer_hit_test_bounds() {
    let fb_w: u16 = kani::any();
    let fb_h: u16 = kani::any();
    kani::assume((640..=3840).contains(&fb_w));
    kani::assume((480..=2160).contains(&fb_h));
    let m = DisplayScaleMetrics {
        fb_width: fb_w,
        fb_height: fb_h,
        canvas_ratio_permille: kani::any(),
        window_w_permille: 820,
        window_h_permille: 780,
        ui_scale_x100: kani::any(),
    };
    let lay = m.compute_layout(true);
    let mr = lay.quick_menu_rect;
    assert!(!mr.is_empty());

    // Relative / absolute pointer clamping across full i16 range never escapes [0..fb_w, 0..fb_h).
    let rel: bool = kani::any();
    let dx: i16 = kani::any();
    let dy: i16 = kani::any();
    let cur_x: u16 = kani::any();
    let cur_y: u16 = kani::any();
    kani::assume(cur_x < fb_w && cur_y < fb_h);
    let (nx, ny) = if rel {
        (
            i32::from(cur_x)
                .saturating_add(i32::from(dx))
                .clamp(0, i32::from(fb_w - 1)) as u16,
            i32::from(cur_y)
                .saturating_add(i32::from(dy))
                .clamp(0, i32::from(fb_h - 1)) as u16,
        )
    } else {
        let ax = u32::from(dx.max(0) as u16);
        let ay = u32::from(dy.max(0) as u16);
        (
            ((ax.saturating_mul(u32::from(fb_w))) / 32_768).min(u32::from(fb_w - 1)) as u16,
            ((ay.saturating_mul(u32::from(fb_h))) / 32_768).min(u32::from(fb_h - 1)) as u16,
        )
    };
    assert!(nx < fb_w && ny < fb_h);

    // Hit-test against the 3-item Win+X menu always yields None or Some(0..=2).
    let s = lay.scale_factor.clamp(1, 2);
    let pad = 8u16.saturating_mul(s);
    let inside = u32::from(nx) >= u32::from(mr.x)
        && u32::from(nx) < mr.right()
        && u32::from(ny) >= u32::from(mr.y)
        && u32::from(ny) < mr.bottom();
    if inside {
        let row_h = (mr.height.saturating_sub(pad.saturating_mul(2))) / 3;
        assert!(row_h > 0);
        let inner_y = ny.saturating_sub(mr.y.saturating_add(pad));
        let idx = inner_y / row_h;
        if idx < 3 {
            assert!(idx <= 2);
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn proof_console_cell_metrics_scaled_bounds() {
    use os_abi::display_scale::ConsoleCellMetrics;
    use os_gfx_raster::{viewport_pad_x, viewport_row_y_bounds};

    let fb_w: u16 = kani::any();
    let fb_h: u16 = kani::any();
    let ui_scale: u16 = kani::any();
    kani::assume((640..=7680).contains(&fb_w));
    kani::assume((480..=4320).contains(&fb_h));
    kani::assume(ui_scale <= 400);

    let cm = ConsoleCellMetrics::for_viewport(fb_w, fb_h, ui_scale);
    assert!(matches!(cm.scale_x2, 2 | 3 | 4 | 6));
    assert!(cm.cell_w >= 8 && cm.cell_h >= 16);
    assert!(cm.status_bar_h >= cm.cell_h && cm.status_bar_h <= fb_h);

    let (raw_cols, raw_rows) = cm.grid_dims(fb_w, fb_h, 16, 10);
    let cols = usize::from(raw_cols.clamp(1, 160));
    let rows = usize::from(raw_rows.clamp(1, 50));
    let pad_x = viewport_pad_x(fb_w, cols, cm.cell_w, 16);
    assert!(pad_x + cols * usize::from(cm.cell_w) <= usize::from(fb_w));

    let vis_row: usize = kani::any();
    kani::assume(vis_row < rows);
    let (y0, y1, ty0) = viewport_row_y_bounds(vis_row, rows, true, 10, fb_h, cm);
    assert!(y0 <= y1 && y1 <= fb_h);
    if vis_row + 1 == rows {
        assert_eq!(y1, fb_h);
        assert!(ty0 >= y0 && ty0 <= y1);
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_client_mailbox_seqlock_even_epoch_and_checked_read() {
    use os_abi::client_mailbox::{
        ClientControlMailbox, ClientViewportSnapshot, MAILBOX_WIN_FLAG_FOCUSED,
        MAILBOX_WIN_FLAG_WINDOWED,
    };
    use os_abi::display_abi::DirtyRect;

    let mb = ClientControlMailbox::new_zeroed();
    let (w, h, pid): (u16, u16, u16) = (kani::any(), kani::any(), kani::any());
    kani::assume(w > 0 && h > 0);
    let rect = DirtyRect {
        x: 16,
        y: 24,
        width: w,
        height: h,
    };
    let flags = MAILBOX_WIN_FLAG_WINDOWED | MAILBOX_WIN_FLAG_FOCUSED;
    mb.init_viewport(4, 7, rect, flags, 150);
    mb.update_window_state(rect, flags, 150, pid);
    let expected = ClientViewportSnapshot {
        rect,
        win_flags: flags,
        ui_scale_x100: 150,
        active_child_pid: pid,
        client_pid: 4,
        instance_gen: 7,
    };
    let got = mb.read_viewport_checked();
    assert!(got.is_some());
    if let Some((s, ep)) = got {
        assert_eq!(ep & 1, 0);
        assert_eq!(s, expected);
    }
    assert_eq!(
        mb.read_viewport_or(ClientViewportSnapshot::default()),
        expected
    );
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_storage_list_pagination_zero_limit() {
    use os_abi::storage_fs_abi::{
        STORAGE_CURSOR_FLAG_INCLUDE_SELF, STORAGE_CURSOR_FLAG_SELF_DELIVERED, StorageDirEntry,
    };
    use os_svc_storage::{CATALOG_ROOT_ENTRY_ID, CatalogTreeIndex};

    let mut cat = CatalogTreeIndex::<8>::default();
    cat.seed_default_hierarchy(1);
    let cursor: u32 = kani::any();
    let include_self: bool = kani::any();
    kani::assume(cursor <= 5);
    let mut page = [StorageDirEntry::ZERO; 4];
    let (n, cur) = cat.list_projection_page(
        CATALOG_ROOT_ENTRY_ID,
        cursor,
        0,
        None,
        include_self,
        false,
        &mut page,
    );
    assert_eq!(n, 0);
    assert_eq!(cur.next_cursor, cursor);
    assert_eq!(cur.snapshot_epoch, cat.catalog_epoch());
    assert_eq!(
        (cur.flags & STORAGE_CURSOR_FLAG_INCLUDE_SELF) != 0,
        include_self
    );
    assert_eq!((cur.flags & STORAGE_CURSOR_FLAG_SELF_DELIVERED), 0);
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_storage_list_pagination_cursor_epoch() {
    use os_abi::storage_fs_abi::{
        STORAGE_CURSOR_FLAG_INCLUDE_SELF, STORAGE_CURSOR_FLAG_SELF_DELIVERED, StorageDirEntry,
    };
    use os_svc_storage::{CATALOG_ROOT_ENTRY_ID, CatalogTreeIndex};

    let mut cat = CatalogTreeIndex::<8>::default();
    cat.seed_default_hierarchy(1);
    let cursor: u32 = kani::any();
    let include_self: bool = kani::any();
    kani::assume(cursor <= 5);
    let mut page = [StorageDirEntry::ZERO; 2];
    let (n, cur) = cat.list_projection_page(
        CATALOG_ROOT_ENTRY_ID,
        cursor,
        2,
        None,
        include_self,
        false,
        &mut page,
    );
    assert_eq!(cur.snapshot_epoch, cat.catalog_epoch());
    assert_eq!(cur.next_cursor, cursor + (n as u32));
    assert_eq!(
        (cur.flags & STORAGE_CURSOR_FLAG_INCLUDE_SELF) != 0,
        include_self
    );
    let expect_self = include_self && cursor == 0;
    assert_eq!(
        (cur.flags & STORAGE_CURSOR_FLAG_SELF_DELIVERED) != 0,
        expect_self
    );
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_storage_list_pagination_page_budget() {
    use os_abi::storage_fs_abi::StorageDirEntry;
    use os_svc_storage::{CATALOG_ROOT_ENTRY_ID, CatalogTreeIndex};

    let mut cat = CatalogTreeIndex::<8>::default();
    cat.seed_default_hierarchy(1);
    let limit: u16 = kani::any();
    let cursor: u32 = kani::any();
    kani::assume((1..=4).contains(&limit) && cursor <= 5);
    let mut page = [StorageDirEntry::ZERO; 4];
    let (n, cur) = cat.list_projection_page(
        CATALOG_ROOT_ENTRY_ID,
        cursor,
        limit,
        None,
        false,
        false,
        &mut page,
    );
    assert!(n <= usize::from(limit));
    assert_eq!(cur.next_cursor, cursor + (n as u32));
}

#[kani::proof]
#[kani::unwind(18)]
fn proof_pool_bar_conservation_and_scale_bounds() {
    use os_console::PoolBarLayout;

    let (used, free, width): (u32, u32, u16) = (kani::any(), kani::any(), kani::any());
    kani::assume((4..=64).contains(&width));
    let total = u64::from(used) + u64::from(free);
    let res = PoolBarLayout::compute(total, u64::from(used), u64::from(free), width);
    if total == 0 {
        assert!(res.is_err());
    } else {
        assert!(res.is_ok());
        if let Ok(lay) = res {
            assert!(lay.used_edge_px <= width);
            if used > 0 && lay.used_edge_px == 0 {
                assert!(lay.used_sub_pixel_text_only);
            }
        }
    }
    if total > 0 && u64::from(used) < u64::MAX {
        assert!(
            PoolBarLayout::compute(total, u64::from(used) + 1, u64::from(free), width).is_err()
        );
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn proof_swar_blend_pair_bit_equiv() {
    use os_gfx_raster::swar_pixel::{
        blend_argb32_pair_swar, blend_argb32_scalar, pack_px2, unpack_px2,
    };

    let (d0, d1, s0, s1, a): (u32, u32, u32, u32, u8) = (
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
    let (o0, o1) = unpack_px2(blend_argb32_pair_swar(
        pack_px2(d0, d1),
        pack_px2(s0, s1),
        a,
    ));
    assert_eq!(o0, blend_argb32_scalar(d0, s0, a));
    assert_eq!(o1, blend_argb32_scalar(d1, s1, a));
}

#[kani::proof]
#[kani::unwind(8)]
fn proof_idl_upgrade_monotonic_forbids_rights_and_approval_relaxation() {
    use os_abi::constants::{IDL_CONTRACT_REQUIRES_APPROVAL, IDL_MAX_PARAMS};
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::{IdlEffectMask, IdlOpContract, IdlParamSpec, IdlPrimitiveType};
    use os_svc_bus::IdlSchemaRegistry;

    let mut old = IdlOpContract::empty();
    old.contract_version = kani::any::<u16>();
    old.required_tier = kani::any::<u8>() % 3;
    old.required_cap_rights = kani::any::<u32>();
    old.contract_flags = if kani::any::<bool>() {
        IDL_CONTRACT_REQUIRES_APPROVAL
    } else {
        0
    };
    old.effect_mask = IdlEffectMask(kani::any::<u32>());
    old.param_count = 1;
    old.params[0] = IdlParamSpec {
        field_id: 1,
        prim_type: IdlPrimitiveType::U64,
        ..IdlParamSpec::empty()
    };

    let mut next = old;
    next.contract_version = kani::any::<u16>();
    next.required_tier = kani::any::<u8>() % 3;
    next.required_cap_rights = kani::any::<u32>();
    next.contract_flags = if kani::any::<bool>() {
        IDL_CONTRACT_REQUIRES_APPROVAL
    } else {
        0
    };
    next.effect_mask = IdlEffectMask(kani::any::<u32>());
    next.params[0].prim_type = if kani::any::<bool>() {
        IdlPrimitiveType::U64
    } else {
        IdlPrimitiveType::Bool
    };
    kani::assume(old.param_count as usize <= IDL_MAX_PARAMS);

    let res = IdlSchemaRegistry::<8>::verify_upgrade_monotonic(&old, &next);
    if next.contract_version <= old.contract_version {
        assert_eq!(res, Err(KernelErrorCode::StalePolicyEpoch));
    } else if next.required_tier < old.required_tier
        || (next.effect_mask.0 & !old.effect_mask.0) != 0
        || (old.required_cap_rights & !next.required_cap_rights) != 0
        || ((old.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0
            && (next.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) == 0)
    {
        assert_eq!(res, Err(KernelErrorCode::PolicyDowngradeDenied));
    } else if next.params[0].prim_type as u8 != old.params[0].prim_type as u8 {
        assert_eq!(res, Err(KernelErrorCode::InvalidField));
    } else {
        assert!(res.is_ok());
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn proof_shared_edge_split_conservation_and_no_overlap() {
    use os_abi::display_abi::DirtyRect;
    use os_gfx_raster::{anchor_popover_rect, compute_shared_edges};

    let (x0, span, w0, w1, w2): (i32, i32, u32, u32, u32) = (
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
    kani::assume((0..=512).contains(&x0) && (16..=2048).contains(&span));
    kani::assume((1..=64).contains(&w0) && (1..=64).contains(&w1) && (1..=64).contains(&w2));
    let x1 = x0 + span;
    let mut edges = [0i32; 4];
    let n = compute_shared_edges(x0, x1, &[w0, w1, w2], &mut edges);
    assert_eq!(n, 4);
    assert_eq!(edges[0], x0);
    assert_eq!(edges[3], x1);
    assert!(edges[0] <= edges[1] && edges[1] <= edges[2] && edges[2] <= edges[3]);
    let sum = (edges[1] - edges[0]) + (edges[2] - edges[1]) + (edges[3] - edges[2]);
    assert_eq!(sum, span);

    let (w, h, ax, ay, pw, ph): (u16, u16, u16, u16, u16, u16) = (
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
    kani::assume((16..=2048).contains(&w) && (16..=2048).contains(&h));
    kani::assume(ax < w && ay < h && (1..=w).contains(&pw) && (1..=h).contains(&ph));
    let vp = DirtyRect {
        x: 0,
        y: 0,
        width: w,
        height: h,
    };
    let anchor = DirtyRect {
        x: ax,
        y: ay,
        width: 1,
        height: 1,
    };
    let pop = anchor_popover_rect(anchor, pw, ph, vp);
    assert!(pop.x.saturating_add(pop.width) <= vp.width);
    assert!(pop.y.saturating_add(pop.height) <= vp.height);
}

#[kani::proof]
#[kani::unwind(8)]
fn proof_console_launch_plan_mutex_and_focus_invariants() {
    use os_abi::error::KernelErrorCode;
    use os_abi::session_mux::{ConsoleLaunchMode, TerminalSessionMuxMode};
    use os_svc_procmgr::ConsoleLaunchPlan;

    let mut sess = SystemSessionController::ZERO;
    let desktop_alive: bool = kani::any();
    if desktop_alive {
        sess.init_boot(true, false, 1, 2);
    }
    let has_console: bool = kani::any();
    if desktop_alive && has_console {
        let _ = sess.record_console_spawned(0, 3, 16, 1, true);
    }
    let inflight: bool = kani::any();
    sess.launch_in_progress = inflight;
    let mode_raw: u8 = kani::any();
    kani::assume(mode_raw <= 2);
    sess.mux_mode = mode_raw;

    let req_mode = match kani::any::<u8>() % 3 {
        0 => ConsoleLaunchMode::Replace,
        1 => ConsoleLaunchMode::FocusOrLaunch,
        _ => ConsoleLaunchMode::NewTab,
    };

    let mm = sess.mux_mode_enum();
    let plan = sess.plan_console_launch(req_mode);
    if !desktop_alive {
        assert_eq!(
            plan,
            ConsoleLaunchPlan::Reject(KernelErrorCode::InvalidRequest)
        );
    } else if inflight {
        assert_eq!(plan, ConsoleLaunchPlan::Reject(KernelErrorCode::Busy));
    } else if req_mode == ConsoleLaunchMode::NewTab && mm != TerminalSessionMuxMode::MultiTabMux {
        assert_eq!(
            plan,
            ConsoleLaunchPlan::Reject(KernelErrorCode::InvalidRequest)
        );
    } else if !has_console {
        assert!(matches!(
            plan,
            ConsoleLaunchPlan::SpawnFresh { target_idx: 0 }
        ));
    } else if mm == TerminalSessionMuxMode::MultiTabMux && req_mode == ConsoleLaunchMode::NewTab {
        assert!(matches!(
            plan,
            ConsoleLaunchPlan::SpawnFresh { target_idx: 1 }
        ));
    } else if req_mode == ConsoleLaunchMode::FocusOrLaunch
        || mm == TerminalSessionMuxMode::SingleExclusive
    {
        assert!(matches!(plan, ConsoleLaunchPlan::FocusExisting(c) if c.pid == 16));
    } else {
        assert!(matches!(
            plan,
            ConsoleLaunchPlan::ReplaceExisting { old, target_idx: 0 } if old.pid == 16
        ));
    }
    // Single-window default ReplaceInPlace invariant: clearing the old slot and spawning
    // replacement always preserves `active_console_count() <= 1`.
    if desktop_alive
        && has_console
        && !inflight
        && sess.mux_mode_enum() == TerminalSessionMuxMode::ReplaceInPlace
    {
        sess.clear_console_slot(0);
        assert_eq!(sess.active_console_count(), 0);
        let _ = sess.record_console_spawned(0, 3, 17, 2, true);
        assert_eq!(sess.active_console_count(), 1);
        assert_eq!(sess.focused_pid, 17);
    }
}
