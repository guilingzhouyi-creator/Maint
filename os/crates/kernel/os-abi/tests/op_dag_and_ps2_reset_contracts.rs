//! Regression contracts for the 4-ring Causal Operation DAG Flight Recorder (`op_dag.rs`)
//! and Bug K2 PS/2 modifier latch reset (`Ps2EmergencyDecoder::reset_modifiers`).

use os_abi::constants::{KEY_MOD_ALT, KEY_MOD_SUPER};
use os_abi::op_dag::{
    DIAG_DAG_VAULT_OBJ_ID, OpDagEdge, OpDagKind, OpDagNode, OpDagRing, decode_op_dag_vault,
    encode_op_dag_vault,
};
use os_abi::ps2_emergency::Ps2EmergencyDecoder;

#[test]
fn op_dag_ring_wraparound_vault_roundtrip_and_crc_fail_closed() {
    assert_eq!(DIAG_DAG_VAULT_OBJ_ID, 0x1003);
    assert_eq!(core::mem::size_of::<OpDagNode>(), 64);

    let mut ring = OpDagRing::<16>::new_zero();
    let mut parent = 0u32;
    for i in 1..=24u32 {
        parent = ring.record(
            (i % 4) as u8,
            OpDagKind::ProcSpawn,
            OpDagEdge::Completed,
            100,
            parent,
            2,
            (i % 16) as u8,
            1,
            i | 0x1000,
            0,
            u64::from(i) * 10,
            u64::from(i) * 0x100,
            0,
        );
    }
    assert_eq!(ring.total_recorded(), 24);

    let mut vault_buf = [0u8; 2048];
    let n = ring.encode_recent_vault(8, &mut vault_buf);
    assert!(n > 12);
    let mut decoded = [OpDagNode::EMPTY; 8];
    let got = decode_op_dag_vault(&vault_buf[..n], &mut decoded);
    assert_eq!(got, 8);
    assert_eq!(decoded[0].seq, 17);
    assert_eq!(decoded[7].seq, 24);
    assert_eq!(decoded[7].parent_span_id, 23);
    assert_eq!(decoded[7].arg_a, 24 * 0x100);
    assert_eq!(decoded[7].kind(), OpDagKind::ProcSpawn);
    assert_eq!(decoded[7].edge(), OpDagEdge::Completed);

    // Direct slice encode/decode roundtrip.
    let mut direct_buf = [0u8; 512];
    let dn = encode_op_dag_vault(&decoded[..4], &mut direct_buf);
    assert!(dn > 12);
    let mut out4 = [OpDagNode::EMPTY; 4];
    assert_eq!(decode_op_dag_vault(&direct_buf[..dn], &mut out4), 4);
    assert_eq!(out4, decoded[..4]);

    // 1-bit flip MUST fail closed (returns 0 decoded nodes).
    let mut corrupted = direct_buf;
    corrupted[dn - 1] ^= 0x01;
    assert_eq!(decode_op_dag_vault(&corrupted[..dn], &mut out4), 0);
    // Truncated buffer MUST fail closed.
    assert_eq!(decode_op_dag_vault(&direct_buf[..dn - 4], &mut out4), 0);
}

#[test]
fn ps2_reset_modifiers_clears_stuck_alt_super_and_e0_prefix() {
    let mut dec = Ps2EmergencyDecoder::new_zero();
    // Press Left Alt (0x38), press Left Super (0xE0 0x5B), then leave stray 0xE0 prefix armed.
    assert!(dec.decode_set1_scancode(0x38).is_none());
    assert!(dec.decode_set1_scancode(0xE0).is_none());
    assert!(dec.decode_set1_scancode(0x5B).is_none());
    assert!(dec.decode_set1_scancode(0xE0).is_none());

    // Simulate host-swallowed break code recovery via reset_modifiers().
    dec.reset_modifiers();

    // Pressing 'a' (0x1E) MUST decode cleanly with modifiers == 0 (neither Alt nor Super stuck!).
    let res = dec.decode_set1_scancode(0x1E);
    assert_eq!(res, Some((0x1E, 0, b'a')));
    if let Some((_, mods, _)) = res {
        assert_eq!(mods & (KEY_MOD_ALT | KEY_MOD_SUPER), 0);
    }
}
