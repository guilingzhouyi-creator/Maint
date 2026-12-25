//! Wave D1 contract tests: `BootImageCatalog`, `ClientControlMailbox`, contiguous `PagePoolController`
//! allocation + Zero-on-Free `ProcessPageLedger` reclamation (0 frame leak), and `ProcessSlotController`
//! window focus & `teardown_slot` generation monotonicity.

use os_abi::arch_port::FrameId;
use os_abi::boot_image_catalog::{
    BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP, BootImageCatalog, BootImageEntry,
};
use os_abi::client_mailbox::{
    ClientControlMailbox, MAILBOX_EVENT_CONFIG_SYNC, MAILBOX_EVENT_EXPOSE_DAMAGE,
    MAILBOX_EVENT_TOGGLE_QUICK_MENU, MAILBOX_WIN_FLAG_BAR_VISIBLE, MAILBOX_WIN_FLAG_WINDOWED,
};
use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::display_abi::DirtyRect;
use os_abi::operation_abi::ProcessRealm;
use os_tcb::mm::{PagePoolController, ProcessPageLedger};
use os_tcb::sched::{
    ProcessSlotController, ProcessSlotState, SLOT_CONSOLE, SLOT_DESKTOP, SLOT_SYSD,
};

#[test]
fn boot_image_catalog_seals_validates_and_finds_templates() {
    let mut cat = BootImageCatalog::empty();
    let con = BootImageEntry {
        image_id: BOOT_IMAGE_ID_CONSOLE,
        default_realm: ProcessRealm::UserApplication as u8,
        domain_id: 13,
        stack_pages: 12,
        entry_vaddr: 0x80_0040_1000,
        stack_guard_va: 0x80_0060_0000,
        ro_vaddr: 0x80_0040_0000,
        ro_phys: 0x20_0000,
        rx_vaddr: 0x80_0040_8000,
        rx_phys: 0x21_0000,
        rw_vaddr: 0x80_0042_0000,
        ro_pages: 4,
        rx_pages: 16,
        rw_pages: 6,
        ..BootImageEntry::EMPTY
    };
    let desk = BootImageEntry {
        image_id: BOOT_IMAGE_ID_DESKTOP,
        default_realm: ProcessRealm::UserSession as u8,
        rx_phys: 0x23_0000,
        ..con
    };
    assert!(cat.push(con).is_ok());
    assert!(cat.push(desk).is_ok());
    let sealed = cat.seal();
    assert!(sealed.validate().is_ok());
    assert_eq!(sealed.find(BOOT_IMAGE_ID_CONSOLE), Some(&con));
    assert_eq!(sealed.find(BOOT_IMAGE_ID_DESKTOP), Some(&desk));
    assert_eq!(sealed.find(99), None);
}

#[test]
fn client_mailbox_coalesces_expose_damage_and_preserves_viewport() {
    let mb = ClientControlMailbox::new_zeroed();
    let win = DirtyRect {
        x: 120,
        y: 60,
        width: 1024,
        height: 560,
    };
    mb.init_viewport(
        16,
        2,
        win,
        MAILBOX_WIN_FLAG_WINDOWED | MAILBOX_WIN_FLAG_BAR_VISIBLE,
        100,
    );
    let vp = mb.read_viewport();
    assert_eq!(vp.rect, win);
    assert_eq!(
        vp.win_flags,
        MAILBOX_WIN_FLAG_WINDOWED | MAILBOX_WIN_FLAG_BAR_VISIBLE
    );
    assert_eq!(vp.ui_scale_x100, 100);
    assert_eq!(vp.active_child_pid, 0);
    assert_eq!(vp.client_pid, 16);
    assert_eq!(vp.instance_gen, 2);

    mb.post_event(
        MAILBOX_EVENT_EXPOSE_DAMAGE,
        Some(DirtyRect {
            x: 10,
            y: 20,
            width: 100,
            height: 50,
        }),
    );
    mb.post_event(
        MAILBOX_EVENT_TOGGLE_QUICK_MENU | MAILBOX_EVENT_CONFIG_SYNC,
        Some(DirtyRect {
            x: 50,
            y: 40,
            width: 100,
            height: 60,
        }),
    );
    let (ev, dmg) = mb.consume_events();
    assert_eq!(
        ev,
        MAILBOX_EVENT_EXPOSE_DAMAGE | MAILBOX_EVENT_TOGGLE_QUICK_MENU | MAILBOX_EVENT_CONFIG_SYNC
    );
    assert_eq!(
        dmg,
        DirtyRect {
            x: 10,
            y: 20,
            width: 140,
            height: 80
        }
    );
    assert_eq!(mb.consume_events(), (0, DirtyRect::default()));
}

#[test]
fn contiguous_pool_and_page_ledger_reap_with_zero_frame_leak() {
    let mut pool: PagePoolController<16, 16> = PagePoolController::new_zero();
    assert_eq!(pool.init_range(0x100_0000, 0x140_0000), 1024); // 1024 pages = 4 MiB
    assert!(pool.set_domain_quota(13, 512).is_ok());
    let before = pool.used_pages();

    // Repeated spawn -> reap cycles must leave 0 leaked pages and reuse frames deterministically!
    for _ in 0..4 {
        let mut ledger: ProcessPageLedger<256> = ProcessPageLedger::new_zero();
        ledger.domain_id = 13;
        let Ok(base) = pool.alloc_contiguous_for(13, 94) else {
            assert_eq!(0, 1, "contiguous portal");
            return;
        };
        for i in 0..94u64 {
            assert!(ledger.push(FrameId(base.0 + i * 4096)).is_ok());
        }
        for _ in 0..20 {
            let Ok((f, _)) = pool.alloc_frame_for(13) else {
                assert_eq!(0, 1, "private frame");
                return;
            };
            assert!(ledger.push(f).is_ok());
        }
        assert_eq!(pool.used_pages(), before + 114);

        let freed = ledger.drain_all(|dom, f| pool.free_frame_for(dom, f, true));
        assert_eq!(freed, 114);
        assert!(ledger.is_empty());
        assert_eq!(pool.used_pages(), before);
    }
}

#[test]
fn process_slot_window_focus_and_teardown_return_focus_to_desktop() {
    let mut ctrl: ProcessSlotController<8> = ProcessSlotController::new_zero();
    let mk = |pml4, pid, realm: ProcessRealm| InitUserProcessDesc {
        magic: os_abi::constants::ABI_INIT_USER_MAGIC,
        abi_version: os_abi::constants::ABI_VERSION,
        asid: pid as u16,
        entry_vaddr: 0x80_0040_1000,
        stack_top_vaddr: 0x80_0060_C000,
        stack_guard_vaddr: 0x80_0060_0000,
        page_table_root_phys: pml4,
        shm_portal_vaddr: 0x80_0100_0000,
        shm_portal_phys: 0x40_0000,
        shm_total_bytes: 65_536,
        image_bytes: 4096,
        flags: 0,
        domain_id: 13,
        realm: realm as u8,
        pid,
        reserved0: 0,
        reserved1: [0; 4],
        image_sha256: [0xAB; 32],
        crc32c: 0,
    };
    assert!(ctrl.install_slot(
        SLOT_SYSD,
        &mk(0x1000, 1, ProcessRealm::GovernanceControl),
        1,
        ProcessRealm::GovernanceControl,
        ProcessSlotState::Runnable
    ));
    assert!(ctrl.install_slot(
        SLOT_DESKTOP,
        &mk(0x2000, 2, ProcessRealm::UserSession),
        2,
        ProcessRealm::UserSession,
        ProcessSlotState::Runnable
    ));
    assert!(ctrl.install_slot(
        SLOT_CONSOLE,
        &mk(0x3000, 16, ProcessRealm::UserApplication),
        16,
        ProcessRealm::UserApplication,
        ProcessSlotState::Runnable
    ));

    // Ring 1 grants interactive window focus to windowed Console (`UserApplication`)
    assert!(ctrl.set_window_focus_slot(SLOT_CONSOLE));
    assert_eq!(ctrl.focused_user_slot, SLOT_CONSOLE);
    assert_eq!(ctrl.cycle_window_focus_slot(), Some(SLOT_DESKTOP));
    assert!(ctrl.set_window_focus_slot(SLOT_CONSOLE));

    // Console exits and is reaped -> focus automatically returns to Desktop (`SLOT_DESKTOP`)!
    let gen1 = ctrl.exit_latch.slot_generation(SLOT_CONSOLE);
    assert!(ctrl.latch_slot_exit_flag(SLOT_CONSOLE, 16, 13, 0, 4, 100));
    assert_eq!(ctrl.teardown_slot(SLOT_CONSOLE, gen1), Some((16, 0x3000)));
    assert_eq!(ctrl.focused_user_slot, SLOT_DESKTOP);
    assert_eq!(ctrl.hot[SLOT_CONSOLE].state, ProcessSlotState::Empty);

    // Re-spawning Console in same slot increments generation monotonically (`gen2 == 2`)!
    assert!(ctrl.install_slot(
        SLOT_CONSOLE,
        &mk(0x4000, 17, ProcessRealm::UserApplication),
        17,
        ProcessRealm::UserApplication,
        ProcessSlotState::Runnable
    ));
    assert_eq!(ctrl.exit_latch.slot_generation(SLOT_CONSOLE), gen1 + 1);
}
