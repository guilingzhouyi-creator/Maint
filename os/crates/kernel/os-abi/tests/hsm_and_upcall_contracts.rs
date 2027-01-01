//! Contract tests for Multi-Domain Hierarchical Dynamic State Machine (`os_abi::hsm`)
//! and `UpcallRing` cache-line-separated offset & wrap-around invariants.

use os_abi::console_shm::{
    SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_DROPPED_OFF, SHM_UPCALL_RING_PROD_HEAD_OFF,
    SHM_UPCALL_RING_SLOTS_OFF,
};
use os_abi::constants::KERN_CONSOLE_SHM_UPCALL_SLOTS;
use os_abi::error::KernelErrorCode;
use os_abi::hsm::{
    DynamicHsm, HSM_FLAG_SHALLOW_HISTORY, HSM_FLAG_TERMINAL, HSM_ROOT, HsmDomainId, HsmRule,
    HsmStateNode, HsmTopology,
};

const SUPER_A: u8 = 0;
const LEAF_A1: u8 = 1;
const LEAF_A2: u8 = 2;
const SUPER_B: u8 = 3;
const LEAF_B1: u8 = 4;
const LEAF_TERM: u8 = 5;

const TEST_TOPO: HsmTopology<6> = HsmTopology::new([
    HsmStateNode::root_super(SUPER_A, HSM_FLAG_SHALLOW_HISTORY),
    HsmStateNode::child(LEAF_A1, SUPER_A, 1, 0),
    HsmStateNode::child(LEAF_A2, SUPER_A, 1, 0),
    HsmStateNode::root_super(SUPER_B, 0),
    HsmStateNode::child(LEAF_B1, SUPER_B, 1, 0),
    HsmStateNode::child(LEAF_TERM, SUPER_B, 1, HSM_FLAG_TERMINAL),
]);

const EV_A1_TO_A2: u16 = 1;
const EV_TO_B: u16 = 2;
const EV_BACK_TO_A: u16 = 3;
const EV_HALT: u16 = 4;
const EV_DYNAMIC: u16 = 5;

#[test]
fn hsm_lca_entry_exit_and_shallow_history_restore() {
    let base = [
        HsmRule::new(LEAF_A1, EV_A1_TO_A2, LEAF_A2, 10, 10),
        HsmRule::new(SUPER_A, EV_TO_B, LEAF_B1, 20, 10),
        HsmRule::new(LEAF_B1, EV_BACK_TO_A, SUPER_A, 30, 10).with_guards(1, 0, true),
        HsmRule::new(SUPER_B, EV_HALT, LEAF_TERM, 40, 20),
    ];
    let mut hsm: DynamicHsm<6, 8> = DynamicHsm::ZERO;
    hsm.init(HsmDomainId::SessionPresentation as u8, LEAF_A1, &base);
    assert!(TEST_TOPO.is_in(hsm.current, SUPER_A));

    let r1 = hsm.dispatch(&TEST_TOPO, EV_A1_TO_A2, 0);
    assert!(r1.is_ok());
    if let Ok(s1) = r1 {
        assert_eq!(s1.from, LEAF_A1);
        assert_eq!(s1.to, LEAF_A2);
        assert_eq!(s1.lca, SUPER_A);
        assert!(!s1.plan.exited(SUPER_A));
        assert!(s1.plan.exited(LEAF_A1));
        assert!(s1.plan.entered(LEAF_A2));
    }

    let r2 = hsm.dispatch(&TEST_TOPO, EV_TO_B, 0);
    assert!(r2.is_ok());
    if let Ok(s2) = r2 {
        assert_eq!(s2.lca, HSM_ROOT);
        assert_eq!(s2.plan.exit_len, 2);
        assert_eq!(s2.plan.exits[0], LEAF_A2);
        assert_eq!(s2.plan.exits[1], SUPER_A);
        assert_eq!(s2.plan.entry_len, 2);
        assert_eq!(s2.plan.entries[0], SUPER_B);
        assert_eq!(s2.plan.entries[1], LEAF_B1);
        assert_eq!(hsm.shallow_history(SUPER_A), Some(LEAF_A2));
    }

    assert_eq!(
        hsm.dispatch(&TEST_TOPO, EV_BACK_TO_A, 0),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(hsm.current, LEAF_B1);

    let r3 = hsm.dispatch(&TEST_TOPO, EV_BACK_TO_A, 1);
    assert!(r3.is_ok());
    if let Ok(s3) = r3 {
        assert!(s3.used_history);
        assert_eq!(s3.to, LEAF_A2);
        assert!(s3.plan.entered(SUPER_A));
        assert!(s3.plan.entered(LEAF_A2));
    }
}

#[test]
fn hsm_dynamic_rule_registration_priority_and_terminal_absorption() {
    let base = [
        HsmRule::new(SUPER_A, EV_TO_B, LEAF_B1, 20, 10),
        HsmRule::new(SUPER_B, EV_HALT, LEAF_TERM, 40, 20),
    ];
    let mut hsm: DynamicHsm<6, 6> = DynamicHsm::ZERO;
    hsm.init(HsmDomainId::ProcSupervision as u8, LEAF_A1, &base);

    assert_eq!(
        hsm.dispatch(&TEST_TOPO, EV_DYNAMIC, 0),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert_eq!(hsm.rejected_edges, 1);

    let rslot = hsm.register_dynamic_rule(HsmRule::new(LEAF_A1, EV_DYNAMIC, LEAF_A2, 77, 15));
    assert!(rslot.is_ok());
    if let Ok(slot) = rslot {
        let rout = hsm.dispatch(&TEST_TOPO, EV_DYNAMIC, 0);
        assert!(rout.is_ok());
        if let Ok(out) = rout {
            assert_eq!(out.to, LEAF_A2);
            assert_eq!(out.action_tag, 77);
        }
        assert!(hsm.revoke_rule(slot));
    }

    assert!(hsm.dispatch(&TEST_TOPO, EV_TO_B, 0).is_ok());
    assert!(hsm.dispatch(&TEST_TOPO, EV_HALT, 0).is_ok());
    assert_eq!(hsm.current, LEAF_TERM);
    assert_eq!(
        hsm.dispatch(&TEST_TOPO, EV_BACK_TO_A, 1),
        Err(KernelErrorCode::InvalidRequest)
    );
}

#[test]
fn upcall_ring_cache_line_offsets_support_unlimited_wraparound() {
    assert_eq!(SHM_UPCALL_RING_PROD_HEAD_OFF, 0);
    assert_eq!(SHM_UPCALL_RING_CONS_TAIL_OFF, 64);
    assert_eq!(SHM_UPCALL_RING_DROPPED_OFF, 68);
    assert_eq!(SHM_UPCALL_RING_SLOTS_OFF, 128);

    let cap = KERN_CONSOLE_SHM_UPCALL_SLOTS as u32;
    let mut mem = [0u32; 32];
    let prod_idx = SHM_UPCALL_RING_PROD_HEAD_OFF / 4;
    let cons_idx = SHM_UPCALL_RING_CONS_TAIL_OFF / 4;
    let drop_idx = SHM_UPCALL_RING_DROPPED_OFF / 4;
    assert_ne!(cons_idx, prod_idx + 1);
    assert_ne!(drop_idx, prod_idx + 2);

    for i in 0..128u32 {
        let head = mem[prod_idx];
        let tail = mem[cons_idx];
        assert!(
            head.wrapping_sub(tail) < cap,
            "ring wedged at event {i} (head={head}, tail={tail})"
        );
        mem[prod_idx] = head.wrapping_add(1);
        mem[cons_idx] = mem[cons_idx].wrapping_add(1);
    }
    assert_eq!(mem[prod_idx], 128);
    assert_eq!(mem[cons_idx], 128);
    assert_eq!(mem[drop_idx], 0);
}
