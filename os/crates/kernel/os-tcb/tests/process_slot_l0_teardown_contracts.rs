//! Wave A2 / L0 process slot teardown, unknown realm fail-closed, unacknowledged exit fence,
//! background `UserApplication` scheduling without focus, and no-user survival contracts.

use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::constants::ABI_INIT_USER_MAGIC;
use os_abi::operation_abi::ProcessRealm;
use os_tcb::sched::{
    ProcessSlotController, ProcessSlotState, SLOT_BLKDRV, SLOT_CONSOLE, SLOT_EXPLORER,
    SLOT_INPUTDRV, SLOT_SYSD, is_user_workload_realm, validate_cpl3_caller_realm,
};

fn desc(pml4: u64, pid: u8, domain_id: u32, realm: ProcessRealm) -> InitUserProcessDesc {
    InitUserProcessDesc {
        magic: ABI_INIT_USER_MAGIC,
        abi_version: os_abi::constants::ABI_VERSION,
        flags: 0,
        entry_vaddr: 0x0040_0000,
        stack_top_vaddr: 0x0050_0000,
        stack_guard_vaddr: 0x004E_0000,
        shm_portal_vaddr: 0x0060_0000,
        shm_portal_phys: 0x0200_0000,
        shm_total_bytes: 65_536,
        image_bytes: 32_768,
        domain_id,
        reserved0: 0,
        image_sha256: [0; 32],
        page_table_root_phys: pml4,
        asid: u16::from(pid),
        realm: realm as u8,
        pid,
        reserved1: [0; 4],
        crc32c: 0,
    }
}

#[test]
fn unknown_or_kernel_realm_is_rejected_and_never_falls_back_to_user_session() {
    assert_eq!(
        validate_cpl3_caller_realm(ProcessRealm::KernelCore as u8),
        None
    );
    assert_eq!(validate_cpl3_caller_realm(0xFF), None);
    assert_eq!(validate_cpl3_caller_realm(99), None);
    assert_eq!(
        validate_cpl3_caller_realm(ProcessRealm::UserSession as u8),
        Some(ProcessRealm::UserSession)
    );
    assert_eq!(
        validate_cpl3_caller_realm(ProcessRealm::UserApplication as u8),
        Some(ProcessRealm::UserApplication)
    );
    assert_eq!(
        validate_cpl3_caller_realm(ProcessRealm::SystemDaemon as u8),
        Some(ProcessRealm::SystemDaemon)
    );
    assert!(is_user_workload_realm(ProcessRealm::UserApplication as u8));
    assert!(!is_user_workload_realm(ProcessRealm::DriverHost as u8));
    assert!(!is_user_workload_realm(
        ProcessRealm::GovernanceControl as u8
    ));
}

#[test]
fn no_user_runnable_returns_none_and_background_user_app_runs_without_focus() {
    let mut ctrl = ProcessSlotController::<8>::new_zero();
    assert!(ctrl.install_slot(
        SLOT_SYSD,
        &desc(0x1000, 1, 3, ProcessRealm::GovernanceControl),
        1,
        ProcessRealm::GovernanceControl,
        ProcessSlotState::Runnable,
    ));

    // 1. Zero user slots installed -> MUST return None (never fall back to dead SLOT_CONSOLE).
    assert_eq!(ctrl.resolve_resume_user_slot(0), None);
    assert_eq!(ctrl.resolve_resume_user_slot(SLOT_CONSOLE), None);

    // 2. Install background UserApplication in SLOT_EXPLORER: cannot receive interactive focus,
    //    yet IS schedulable via EEVDF and `resolve_resume_user_slot`!
    assert!(ctrl.install_slot(
        SLOT_EXPLORER,
        &desc(0x3000, 4, 20, ProcessRealm::UserApplication),
        4,
        ProcessRealm::UserApplication,
        ProcessSlotState::Runnable,
    ));
    assert!(ctrl.is_user_workload_slot(SLOT_EXPLORER));
    assert!(!ctrl.is_user_session_slot(SLOT_EXPLORER));
    assert!(!ctrl.set_focused_user_slot(SLOT_EXPLORER));
    assert_eq!(ctrl.resolve_resume_user_slot(0), Some(SLOT_EXPLORER));

    // 3. Latch exit on SLOT_EXPLORER: slot cannot be resumed OR reused until exact generation ack.
    let gen1 = ctrl.exit_latch.slot_generation(SLOT_EXPLORER);
    assert_eq!(gen1, 1);
    let Some(rec) = ctrl.latch_slot_exit(SLOT_EXPLORER, 4, 20, 0, 0, 500) else {
        assert!(ctrl.exit_latch.has_pending_exit(SLOT_EXPLORER));
        return;
    };
    assert_eq!(rec.generation, gen1);
    assert_eq!(rec.pid, 4);
    ctrl.hot[SLOT_EXPLORER].state = ProcessSlotState::Empty;
    assert_eq!(ctrl.resolve_resume_user_slot(0), None);

    // Re-install MUST fail while exit record is unacknowledged.
    assert!(!ctrl.install_slot(
        SLOT_EXPLORER,
        &desc(0x4000, 5, 20, ProcessRealm::UserApplication),
        5,
        ProcessRealm::UserApplication,
        ProcessSlotState::Runnable,
    ));

    // Stale generation ack MUST fail.
    assert!(ctrl.exit_latch.ack_exit(SLOT_EXPLORER, gen1 + 9).is_none());
    // Exact generation ack succeeds, allowing reinstall with monotonic gen2 = 2.
    assert!(ctrl.exit_latch.ack_exit(SLOT_EXPLORER, gen1).is_some());
    assert!(ctrl.install_slot(
        SLOT_EXPLORER,
        &desc(0x4000, 5, 20, ProcessRealm::UserApplication),
        5,
        ProcessRealm::UserApplication,
        ProcessSlotState::Runnable,
    ));
    assert_eq!(ctrl.exit_latch.slot_generation(SLOT_EXPLORER), 2);
}

#[test]
fn find_free_user_slot_never_allocates_reserved_driver_or_sysd_slots_even_with_hint() {
    let ctrl = ProcessSlotController::<8>::new_zero();
    for forbidden in [SLOT_SYSD, SLOT_BLKDRV, SLOT_INPUTDRV, 8, 99] {
        let got = ctrl.find_free_user_slot(forbidden);
        assert_eq!(
            got,
            Some(SLOT_CONSOLE),
            "hint={forbidden} must skip reserved/out-of-bounds slots and return first eligible user slot"
        );
    }
    assert_eq!(ctrl.find_free_user_slot(SLOT_EXPLORER), Some(SLOT_EXPLORER));
}
