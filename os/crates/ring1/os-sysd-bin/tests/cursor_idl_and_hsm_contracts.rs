//! End-to-end Ring 1 `SysdRuntimeState` integration tests for `cursor.status`, `cursor.size`,
//! `cursor.config`, `cursor.conflicts`, and multi-layer DAG conflict arbitration.

use os_abi::console_shm::{ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, KERN_CAP_RIGHT_ALL, OP_COMPOSITOR_CURSOR_CONFIG,
    OP_COMPOSITOR_CURSOR_CONFLICTS, OP_COMPOSITOR_CURSOR_SIZE, OP_COMPOSITOR_CURSOR_STATUS,
    SVC_TIER_MAX,
};
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlCell, IdlPrimitiveType, IdlWireWriter};
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_sysd_bin::{SysdBootManifest, SysdRuntimeState};

fn peer() -> AuthenticatedPeer {
    AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: 13,
        caller_realm: ProcessRealm::UserSession as u8,
        session_max_tier: SVC_TIER_MAX,
        session_id: 1,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        focus_generation: 1,
        ..AuthenticatedPeer::default()
    }
}

fn status_1080p() -> KernelFastStatusSnapshot {
    KernelFastStatusSnapshot {
        ticks_executed: 1000,
        active_procs: 4,
        online_cpus: 2,
        policy_epoch: 1,
        fb_width: 1920,
        fb_height: 1080,
        freshness: DataFreshness::Live as u8,
        ..KernelFastStatusSnapshot::EMPTY
    }
}

fn call_op(
    state: &mut SysdRuntimeState,
    seq: u32,
    op: u32,
    args: &[u8],
) -> (ConsoleIpcReply, ConsoleTypedTableReply) {
    let fp = state
        .registry
        .lookup_by_id(DOMAIN_COMPOSITOR, op)
        .map_or(0, |c| c.schema_fingerprint());
    let mut req = ConsoleIpcRequest {
        req_seq: seq,
        domain_id: DOMAIN_COMPOSITOR,
        operation_id: op,
        schema_fingerprint: fp,
        wire_len: args.len() as u16,
        ..ConsoleIpcRequest::empty()
    };
    req.wire_args[..args.len()].copy_from_slice(args);
    let mut rep = ConsoleIpcReply::empty();
    let mut tbl = ConsoleTypedTableReply::empty();
    let ok = state.dispatch_request(
        &req,
        peer(),
        status_1080p(),
        u64::from(seq) * 10,
        &[],
        &mut tbl,
        &mut rep,
    );
    assert!(ok);
    (rep, tbl)
}

fn find_kv_str<'a>(tbl: &'a ConsoleTypedTableReply, key: &str) -> Option<&'a str> {
    for row in tbl.table.rows.iter().take(usize::from(tbl.table.row_count)) {
        if let IdlCell::Text(buf, len) = &row[0]
            && core::str::from_utf8(&buf[..usize::from(*len)]).ok() == Some(key)
            && let IdlCell::Text(vbuf, vlen) = &row[1]
        {
            return core::str::from_utf8(&vbuf[..usize::from(*vlen)]).ok();
        }
    }
    None
}

fn find_kv_u64(tbl: &ConsoleTypedTableReply, key: &str) -> Option<u64> {
    for row in tbl.table.rows.iter().take(usize::from(tbl.table.row_count)) {
        if let IdlCell::Text(buf, len) = &row[0]
            && core::str::from_utf8(&buf[..usize::from(*len)]).ok() == Some(key)
            && let IdlCell::U64(v) = row[1]
        {
            return Some(v);
        }
    }
    None
}

#[test]
fn cursor_idl_status_size_config_and_dag_conflicts_end_to_end() {
    let mut state = SysdRuntimeState::new();
    assert!(state.init_from_manifest(&SysdBootManifest::EMPTY).is_ok());

    // 1. Default status: -30% (`70%`, `22x28` @ 1080p), `idle_hide_ms = 4000`, `native-default`.
    let (rep, tbl) = call_op(&mut state, 1, OP_COMPOSITOR_CURSOR_STATUS, &[]);
    assert_eq!(rep.status, 0);
    assert!(
        !tbl.table.truncated,
        "cursor.status must fit within 24 rows"
    );
    assert_eq!(find_kv_str(&tbl, "effective_px"), Some("22x28"));
    assert_eq!(find_kv_str(&tbl, "provenance"), Some("native-default"));
    assert_eq!(find_kv_u64(&tbl, "size_pct"), Some(70));
    assert_eq!(find_kv_u64(&tbl, "idle_hide_ms"), Some(4_000));

    // 2. Custom size interface `cursor.size --pct 125`.
    let mut buf = [0u8; 64];
    let mut w = IdlWireWriter::new(&mut buf);
    assert!(w.write_scalar(1, IdlPrimitiveType::U16, 125).is_ok());
    let n = w.bytes_written();
    let (rep2, _) = call_op(&mut state, 2, OP_COMPOSITOR_CURSOR_SIZE, &buf[..n]);
    assert_eq!(rep2.status, 0);
    assert_eq!(state.cursor_cfg.size_pct, 125);
    assert!(state.pending_cursor_sync);

    // 3. Reset size back to native 70%.
    let mut w = IdlWireWriter::new(&mut buf);
    assert!(w.write_scalar(2, IdlPrimitiveType::Bool, 1).is_ok());
    let n = w.bytes_written();
    let (rep3, _) = call_op(&mut state, 3, OP_COMPOSITOR_CURSOR_SIZE, &buf[..n]);
    assert_eq!(rep3.status, 0);
    assert_eq!(state.cursor_cfg.size_pct, 70);

    // 4. Inject two unordered ThemePack layers colliding on `size_pct` via `cursor.config --layer-spec`.
    let mut buf2 = [0u8; 192];
    let mut w = IdlWireWriter::new(&mut buf2);
    assert!(
        w.write_bytes_field(
            4,
            IdlPrimitiveType::BoundedUtf8,
            b"layer_id=21;tier=theme;size_pct=110;fill=#00AABB"
        )
        .is_ok()
    );
    let n = w.bytes_written();
    assert_eq!(
        call_op(&mut state, 4, OP_COMPOSITOR_CURSOR_CONFIG, &buf2[..n])
            .0
            .status,
        0
    );

    let mut w = IdlWireWriter::new(&mut buf2);
    assert!(
        w.write_bytes_field(
            4,
            IdlPrimitiveType::BoundedUtf8,
            b"layer_id=22;tier=theme;size_pct=95;components=body,outline"
        )
        .is_ok()
    );
    let n = w.bytes_written();
    assert_eq!(
        call_op(&mut state, 5, OP_COMPOSITOR_CURSOR_CONFIG, &buf2[..n])
            .0
            .status,
        0
    );
    // Colliding size_pct fails closed to 70%, non-colliding fill merges, conflict recorded!
    assert_eq!(state.cursor_cfg.size_pct, 70);
    assert_eq!(state.cursor_cfg.fill_bgrx, 0x00BB_AA00);
    assert_eq!(state.cursor_cfg.conflict_count, 1);

    // 5. Inspect `cursor.conflicts` structured table.
    let (rep_c, tbl_c) = call_op(&mut state, 6, OP_COMPOSITOR_CURSOR_CONFLICTS, &[]);
    assert_eq!(rep_c.status, 0);
    assert_eq!(tbl_c.table.row_count, 1);
    if let IdlCell::Text(kb, kl) = &tbl_c.table.rows[0][0] {
        assert_eq!(
            core::str::from_utf8(&kb[..usize::from(*kl)]).ok(),
            Some("sibling-collision")
        );
    }

    // 6. Declare explicit DAG `depends_on=21` on layer 22 -> resolves cleanly to 0 conflicts!
    let mut w = IdlWireWriter::new(&mut buf2);
    assert!(
        w.write_bytes_field(
            4,
            IdlPrimitiveType::BoundedUtf8,
            b"layer_id=22;tier=theme;depends_on=21;size_pct=95;components=body,outline"
        )
        .is_ok()
    );
    let n = w.bytes_written();
    assert_eq!(
        call_op(&mut state, 7, OP_COMPOSITOR_CURSOR_CONFIG, &buf2[..n])
            .0
            .status,
        0
    );
    assert_eq!(state.cursor_cfg.conflict_count, 0);
    assert_eq!(state.cursor_cfg.size_pct, 95);

    // 7. Reset back to native default.
    let mut w = IdlWireWriter::new(&mut buf);
    assert!(w.write_scalar(5, IdlPrimitiveType::Bool, 1).is_ok());
    let n = w.bytes_written();
    assert_eq!(
        call_op(&mut state, 8, OP_COMPOSITOR_CURSOR_CONFIG, &buf[..n])
            .0
            .status,
        0
    );
    assert_eq!(state.cursor_cfg.size_pct, 70);
    assert_eq!(state.cursor_cfg.active_layers, 1);
}
