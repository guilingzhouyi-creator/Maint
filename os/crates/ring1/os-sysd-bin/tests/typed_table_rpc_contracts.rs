//! M2 contracts for single-CRC32C [`ConsoleTypedTableReply`] direct Ring 1 -> Ring 2 delivery.

use os_abi::console_shm::{
    ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply, REPLY_KIND_TYPED_TABLE,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_sysd_bin::SysdRuntimeState;

fn human_peer() -> AuthenticatedPeer {
    AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: 14,
        caller_realm: ProcessRealm::UserSession as u8,
        principal_kind: 0,
        session_max_tier: 2,
        reserved0: 0,
        caller_proc_gen: 1,
        session_id: 1,
        session_rights_mask: u32::MAX,
        channel_id: 1,
        focus_generation: 1,
    }
}

#[test]
fn sys_status_emits_single_crc_typed_table_without_ring1_ascii_chunks() {
    let mut state = SysdRuntimeState::new();
    assert!(state.init_default().is_ok());

    let spec = state.registry.lookup_by_name("sys.status");
    assert!(spec.is_some());
    let Some(spec) = spec else {
        return;
    };
    let req = ConsoleIpcRequest {
        req_seq: 42,
        domain_id: spec.domain_id,
        operation_id: spec.operation_id,
        schema_fingerprint: spec.schema_fingerprint(),
        ..ConsoleIpcRequest::empty()
    };
    let telem = KernelFastStatusSnapshot {
        active_procs: 6,
        mem_committed_pages: 900,
        mem_total_pages: 65_536,
        policy_epoch: 1,
        freshness: DataFreshness::Live as u8,
        ..KernelFastStatusSnapshot::EMPTY
    };
    let mut reply = ConsoleIpcReply::empty();
    let mut typed = ConsoleTypedTableReply::empty();

    assert!(state.handle_non_t2_with_typed_table(
        &req,
        human_peer(),
        telem,
        1_000,
        &[],
        Some(&mut typed),
        &mut reply,
    ));
    assert_eq!(reply.reply_kind, REPLY_KIND_TYPED_TABLE);
    assert_eq!(reply.chunk_count, 0);
    assert_eq!(reply.status, 0);
    assert_eq!(typed.validate(42), Ok(()));
    assert_eq!(typed.table.col_count, 3);
    assert!(typed.table.row_count >= 4);

    // Reject wrong req_seq and tampered payload cell.
    assert_eq!(typed.validate(99), Err(KernelErrorCode::InvalidField));
    typed.table.row_count = typed.table.row_count.saturating_sub(1);
    assert_eq!(typed.validate(42), Err(KernelErrorCode::InvalidCrc));
}
