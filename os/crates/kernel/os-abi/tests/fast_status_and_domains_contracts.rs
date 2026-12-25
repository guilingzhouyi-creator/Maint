//! Contracts for M1 zero-syscall `KernelFastStatus` seqlock & asymmetric 4 KiB SHM domains.

use os_abi::constants::{
    KERN_CONSOLE_SHM_CATALOG_OFF, KERN_CONSOLE_SHM_FAST_STATUS_OFF, KERN_CONSOLE_SHM_IDL_REQ_OFF,
    KERN_CONSOLE_SHM_INPUT_CONS_OFF, KERN_CONSOLE_SHM_INPUT_RING_OFF,
    KERN_CONSOLE_SHM_IPC_REPLY_OFF, KERN_CONSOLE_SHM_LOCALE_OFF, KERN_CONSOLE_SHM_PEER_OFF,
    KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
};
use os_abi::fast_status::{
    CONSOLE_SHM_CONTROL_DOMAINS, KernelFastStatus, KernelFastStatusSnapshot,
};

#[test]
fn fast_status_seqlock_roundtrip_and_monotonic_sequence() {
    assert_eq!(core::mem::size_of::<KernelFastStatus>(), 128);
    assert_eq!(core::mem::align_of::<KernelFastStatus>(), 64);
    let cell = KernelFastStatus::new();
    let initial = cell.read_consistent();
    assert!(initial.is_some());
    assert_eq!(initial.unwrap_or_default().policy_epoch, 1);

    let snap = KernelFastStatusSnapshot {
        policy_epoch: 7,
        mem_committed_pages: 1024,
        mem_total_pages: 65_536,
        mem_free_pages: 64_512,
        ipc_switches: 42,
        ticks_executed: 9_999,
        async_completed: 17,
        attached_domains_mask: 0x05FF,
        snapshot_seq: 11,
        req_seq: 9,
        last_op_id: 3,
        active_procs: 6,
        active_timers: 2,
        devices_discovered: 11,
        devices_online: 9,
        fw_nodes_verified: 4,
        runnable_rt: 1,
        runnable_fair: 5,
        async_pending: 0,
        fb_width: 1280,
        fb_height: 720,
        theme_preset_id: 2,
        online_cpus: 2,
        disks_online: 1,
        storage_epoch: 3,
        freshness: 1,
        provider_ready_flags: 1,
        locale_ready: true,
        session_mode: os_abi::SessionModeKind::DesktopSession as u8,
        session_flags: os_abi::SESSION_FLAG_DESKTOP_ALIVE | os_abi::SESSION_FLAG_BOTTOM_BAR_VISIBLE,
        menu_hotkey_mode: 0,
        active_console_count: 1,
        focused_pid: 3,
        desktop_pid: 2,
        canvas_ratio_permille: 1000,
        window_w_permille: 800,
        window_h_permille: 780,
        ui_scale_x100: 100,
    };
    cell.publish(&snap);
    assert_eq!(cell.read_consistent(), Some(snap));
    assert_eq!(cell.sequence() & 1, 0);
    assert!(cell.sequence() >= 2);
}

#[test]
fn asymmetric_shm_control_domains_enforce_ring1_ring2_permissions() {
    let mut expected_page = 0u8;
    for d in CONSOLE_SHM_CONTROL_DOMAINS {
        assert_eq!(d.page_offset, expected_page);
        assert!(d.page_count > 0);
        expected_page = expected_page.saturating_add(d.page_count);
    }
    assert_eq!(expected_page, 16);

    let lookup = |byte_off: usize| {
        let p = (byte_off / 4096) as u8;
        CONSOLE_SHM_CONTROL_DOMAINS
            .iter()
            .find(|d| p >= d.page_offset && p < d.page_offset + d.page_count)
    };

    let ro = KERN_PAGE_PERM_READ;
    let rw = KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE;

    // Domain A (Page 0): R1 RO, R2 RO.
    let dom_a = lookup(KERN_CONSOLE_SHM_FAST_STATUS_OFF);
    assert_eq!(dom_a.map(|d| d.ring1_perms), Some(ro));
    assert_eq!(dom_a.map(|d| d.ring2_perms), Some(ro));

    // Domain B (Page 1): R1 RW, R2 UNMAPPED (`0`).
    let dom_b = lookup(KERN_CONSOLE_SHM_PEER_OFF);
    assert_eq!(dom_b.map(|d| d.ring1_perms), Some(rw));
    assert_eq!(dom_b.map(|d| d.ring2_perms), Some(0));

    // Domain C1 (Page 2): R1 RO, R2 RO.
    let dom_c1 = lookup(KERN_CONSOLE_SHM_INPUT_RING_OFF as usize);
    assert_eq!(dom_c1.map(|d| d.ring1_perms), Some(ro));
    assert_eq!(dom_c1.map(|d| d.ring2_perms), Some(ro));

    // Domain C2 (Page 3): R1 RW, R2 RW.
    let dom_c2 = lookup(KERN_CONSOLE_SHM_INPUT_CONS_OFF);
    assert_eq!(dom_c2.map(|d| d.ring1_perms), Some(rw));
    assert_eq!(dom_c2.map(|d| d.ring2_perms), Some(rw));

    // Domain C3 (Page 4): R1 RO, R2 RW.
    let dom_c3 = lookup(KERN_CONSOLE_SHM_IDL_REQ_OFF as usize);
    assert_eq!(dom_c3.map(|d| d.ring1_perms), Some(ro));
    assert_eq!(dom_c3.map(|d| d.ring2_perms), Some(rw));

    // Domain D (Pages 5..15): R1 RW, R2 RO.
    for off in [
        KERN_CONSOLE_SHM_IPC_REPLY_OFF,
        KERN_CONSOLE_SHM_CATALOG_OFF,
        KERN_CONSOLE_SHM_LOCALE_OFF,
    ] {
        let dom_d = lookup(off);
        assert_eq!(dom_d.map(|d| d.ring1_perms), Some(rw));
        assert_eq!(dom_d.map(|d| d.ring2_perms), Some(ro));
    }
}
