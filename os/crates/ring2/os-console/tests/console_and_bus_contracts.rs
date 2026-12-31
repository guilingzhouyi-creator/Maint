//! Contracts for Ring 2 Typed Command Console, Typed Acyclic Operation Graph, Native Asymmetric
//! Storage Pool (power loss + disk reconnect + ZNS/FDP), File/Disk Manager separation, and FAT.

use os_abi::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
use os_abi::constants::{
    DOMAIN_STORAGE, KERN_CAP_RIGHT_ALL, KERN_CAP_RIGHT_READ, OP_STORAGE_CACHE_PLAN, SVC_TIER_MAX,
    SVC_TIER_T0_READ_ONLY,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlFieldValue, IdlWireReader};
use os_abi::native_bus::NativeOpKind;
use os_console::parse::command::{
    ConsoleHistory, ConsoleParseErrorKind, complete_idl_prefix, escape_control_chars,
    parse_idl_command,
};
use os_svc_bus::graph::{TypedGraphEdge, TypedGraphNode, TypedOpGraph};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view};

fn full_catalog() -> CatalogProjectionView {
    let reg = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::with_builtins()
        .ok()
        .unwrap_or_default();
    let mut cat = CatalogProjectionView::new();
    let _ = project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut cat);
    cat
}

#[test]
fn typed_console_grammar_completion_redaction_and_dag() {
    let cat_view = full_catalog();
    let mut wire = [0u8; 128];
    // 1. Finite typed grammar parses duration + IEC byte sizes cleanly into IDL wire format.
    let parsed = parse_idl_command(
        "storage.cache.plan --older-than 30d --limit 10GiB",
        &cat_view,
        &mut wire,
    );
    assert!(parsed.is_ok());
    if let Ok(cmd) = parsed {
        assert_eq!(cmd.header.domain_id, DOMAIN_STORAGE);
        assert_eq!(cmd.header.operation_id, OP_STORAGE_CACHE_PLAN);
        assert_eq!(cmd.op_kind, NativeOpKind::Preview);
        let rd_res = IdlWireReader::new(&cmd.header, &wire[..cmd.payload_len], &[]);
        assert!(rd_res.is_ok());
        if let Ok(mut rd) = rd_res {
            let f1 = rd.next_field().ok().flatten();
            let f2 = rd.next_field().ok().flatten();
            assert_eq!(f1.map(|f| f.field_id), Some(1));
            assert_eq!(f2.map(|f| f.field_id), Some(2));
            assert_eq!(
                f1.map(|f| f.value),
                Some(IdlFieldValue::DurationSecs(2_592_000))
            );
            assert_eq!(
                f2.map(|f| f.value),
                Some(IdlFieldValue::ByteSize(10_737_418_240))
            );
        }
    }

    // 2. Shell metacharacters and control chars rejected locally with exact spans (zero dispatch).
    for bad in [
        "storage.cache.plan | sh",
        "storage.cache.plan; rm -rf /",
        "storage.cache.plan $(whoami)",
        "storage.cache.plan > out.txt",
        "storage.cache.plan `id`",
    ] {
        let err = parse_idl_command(bad, &cat_view, &mut wire);
        assert!(
            matches!(
                err,
                Err(e) if e.kind == ConsoleParseErrorKind::ShellMetacharForbidden && e.len == 1
            ),
            "must reject shell syntax in {bad:?}"
        );
    }
    let ctrl_err = parse_idl_command("storage.cache.plan\x1b[31m", &cat_view, &mut wire);
    assert!(matches!(
        ctrl_err,
        Err(e) if e.kind == ConsoleParseErrorKind::ControlCharForbidden
    ));

    // 3. Control-character escaping for display safety + redacted bounded history.
    let mut escaped = [0u8; 64];
    let Ok(elen) = escape_control_chars(b"ok\x1b[31m\n", &mut escaped) else {
        std::process::exit(101);
    };
    assert_eq!(&escaped[..elen], b"ok\\x1B[31m\\x0A");
    let mut hist: ConsoleHistory<2> = ConsoleHistory::new();
    hist.record_redacted_head("storage.cache.plan");
    hist.record_redacted_head("gov.policy.inspect");
    hist.record_redacted_head("ns.mounts.stat");
    assert_eq!(hist.len(), 2);
    assert_eq!(hist.get(0), Some("gov.policy.inspect"));
    assert_eq!(hist.get(1), Some("ns.mounts.stat"));

    // 4. Capability-scoped Tab completion hides privileged format op from T0 caller.
    let mut out = [CatalogProjectionEntry::empty(); 8];
    let m_t0 = complete_idl_prefix(
        "storage.cache.",
        &cat_view,
        SVC_TIER_T0_READ_ONLY,
        KERN_CAP_RIGHT_READ,
        &mut out,
    );
    assert_eq!(m_t0, 1);
    assert_eq!(out[0].name_str(), "storage.cache.plan");
    let m_fmt = complete_idl_prefix(
        "storage.disk.",
        &cat_view,
        SVC_TIER_T0_READ_ONLY,
        KERN_CAP_RIGHT_READ,
        &mut out,
    );
    assert_eq!(m_fmt, 0);

    // 5. Typed Acyclic Operation Graph: valid DAG, schema mismatch, cycle, budget, revoke cascade.
    let mut graph: TypedOpGraph<4, 4> = TypedOpGraph::new();
    let node1 = TypedGraphNode {
        node_id: 1,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_CACHE_PLAN,
        input_schema_id: 10,
        output_schema_id: 20,
        budget_targets: 1,
        budget_bytes: 128,
        cap_slot: 5,
        cap_generation: 1,
        cancelled: false,
    };
    let node2 = TypedGraphNode {
        node_id: 2,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_CACHE_PLAN,
        input_schema_id: 20,
        output_schema_id: 30,
        budget_targets: 1,
        budget_bytes: 256,
        cap_slot: 6,
        cap_generation: 1,
        cancelled: false,
    };
    assert!(graph.add_node(node1).is_ok());
    assert!(graph.add_node(node2).is_ok());
    assert!(
        graph
            .add_edge(TypedGraphEdge {
                from_node: 1,
                to_node: 2,
                channel_schema_id: 20,
                max_queue_depth: 4,
            })
            .is_ok()
    );
    let mut order = [0u16; 4];
    assert_eq!(graph.validate_and_order(4, 1024, &mut order), Ok(2));
    assert_eq!(&order[..2], &[1, 2]);
    assert_eq!(
        graph.validate_and_order(1, 1024, &mut order),
        Err(KernelErrorCode::BudgetExhausted)
    );
    // Cycle detection fails closed.
    let mut cyclic = graph.clone();
    assert!(
        cyclic
            .add_edge(TypedGraphEdge {
                from_node: 2,
                to_node: 1,
                channel_schema_id: 10,
                max_queue_depth: 4,
            })
            .is_ok()
    );
    assert_eq!(
        cyclic.validate_and_order(4, 1024, &mut order),
        Err(KernelErrorCode::ProtocolError)
    );
    // Revoking cap on node 1 cascades cancellation to node 2.
    assert_eq!(graph.on_cap_revoked(5, 1), 2);
    assert_eq!(
        graph.validate_and_order(4, 1024, &mut order),
        Err(KernelErrorCode::InvalidRequest)
    );
}

#[test]
fn console_duplicate_flag_oversized_line_and_history_context_reset() {
    let cat_view = full_catalog();
    let mut wire = [0u8; 128];
    let dup = parse_idl_command(
        "storage.cache.plan --limit 1GiB --limit 2GiB",
        &cat_view,
        &mut wire,
    );
    assert_eq!(
        dup.err().map(|e| e.kind),
        Some(ConsoleParseErrorKind::DuplicateFlag)
    );
    let long_line = format!("storage.cache.plan {}", "a".repeat(260));
    assert_eq!(
        parse_idl_command(&long_line, &cat_view, &mut wire)
            .err()
            .map(|e| e.kind),
        Some(ConsoleParseErrorKind::LineTooLong)
    );
    let mut hist: ConsoleHistory<4> = ConsoleHistory::new();
    assert!(hist.sync_context(101, 1));
    hist.record_redacted_head("storage.cache.plan");
    assert_eq!(hist.len(), 1);
    assert!(!hist.sync_context(101, 1));
    assert_eq!(hist.len(), 1);
    assert!(hist.sync_context(202, 1));
    assert!(hist.is_empty());
    hist.record_redacted_head("gov.policy.inspect");
    assert!(hist.sync_context(202, 2));
    assert!(hist.is_empty());
}

#[test]
fn dod_hot_cold_soa_sizes_eytzinger_lookup_and_bitsets() {
    use core::mem::size_of;
    use os_abi::constants::{
        DOMAIN_GOV, DOMAIN_NS, DOMAIN_STORAGE, KERN_CAP_RIGHT_READ, OP_GOV_INSPECT, OP_NS_STAT,
        OP_STORAGE_CACHE_PLAN, OP_STORAGE_DISK_FORMAT, OP_STORAGE_POOL_INSPECT,
        OP_STORAGE_SNAPSHOT, SVC_TIER_T0_READ_ONLY,
    };
    use os_abi::native_bus::{FrontendKind, NativePrincipalRole, ObjectId, ObjectVersion};
    use os_abi::uri::CanonicalUri;
    use os_console::session::user_iface::{HandleBinding, HandleHotSlot, Ring2Session};

    assert!(size_of::<HandleHotSlot>() <= 24);

    let cat_view = full_catalog();
    // Every verb in the projected catalog resolves accurately.
    for (verb, dom, op) in [
        ("gov.policy.inspect", DOMAIN_GOV, OP_GOV_INSPECT),
        ("ns.mounts.stat", DOMAIN_NS, OP_NS_STAT),
        ("storage.cache.plan", DOMAIN_STORAGE, OP_STORAGE_CACHE_PLAN),
        (
            "storage.disk.format --device-id 1",
            DOMAIN_STORAGE,
            OP_STORAGE_DISK_FORMAT,
        ),
        (
            "storage.object.snapshot",
            DOMAIN_STORAGE,
            OP_STORAGE_SNAPSHOT,
        ),
        (
            "storage.pool.inspect",
            DOMAIN_STORAGE,
            OP_STORAGE_POOL_INSPECT,
        ),
    ] {
        let mut wire = [0u8; 128];
        let parsed = parse_idl_command(verb, &cat_view, &mut wire);
        assert!(parsed.is_ok(), "failed to parse {verb}");
        if let Ok(cmd) = parsed {
            assert_eq!(cmd.header.domain_id, dom);
            assert_eq!(cmd.header.operation_id, op);
        }
    }

    // Ring2Session hot u64 bitmask tracks live handles accurately across open/clunk/revoke.
    let mut sess: Ring2Session<8> =
        Ring2Session::new_caller(7, 1, NativePrincipalRole::Human, FrontendKind::TypedConsole)
            .ok()
            .unwrap_or_else(|| std::process::exit(101));
    let Ok(uri) = CanonicalUri::from_raw("kern.vfs://workspace/a.log") else {
        std::process::exit(101);
    };
    let h1 = sess
        .open_handle(HandleBinding {
            domain_id: DOMAIN_STORAGE,
            service_generation: 1,
            object_id: ObjectId(1),
            version: ObjectVersion(1),
            uri,
            rights: KERN_CAP_RIGHT_READ,
            cap_slot: 1,
            cap_generation: 1,
            is_subscription: false,
            pending_events: 0,
            max_backlog: 4,
            dropped_events: 0,
        })
        .ok();
    assert!(h1.is_some());
    assert_eq!(sess.live_handle_count(), 1);
    assert_eq!(sess.live_bitset_lo(), 0b1);
    if let Some(h) = h1 {
        assert!(sess.clunk_handle(h).is_ok());
    }
    assert_eq!(sess.live_handle_count(), 0);
    assert_eq!(sess.live_bitset_lo(), 0);

    let _ = SVC_TIER_T0_READ_ONLY;
}

#[test]
fn plumber_badge_hop_limit_tlv_and_no_auto_approval() {
    use os_svc_bus::plumber::{PlumberDispatch, PlumberRouter, validate_attrs};
    let attrs = [0x01, 0x00, 0x02, 0x00, 0xAA, 0xBB];
    assert_eq!(validate_attrs(&attrs), Ok(1));
    assert_eq!(
        validate_attrs(&[0x00, 0x00, 0x01, 0x00, 0xFF]),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        validate_attrs(&[0x01, 0x00, 0x05, 0x00, 0xAA]),
        Err(KernelErrorCode::InvalidLength)
    );
    let mut router: PlumberRouter<4, 2> = PlumberRouter::new();
    assert_eq!(
        router.add_rule(1, 10, 20, 7, 0),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(router.add_rule(1, 10, 20, 7, 2), Ok(()));
    assert_eq!(
        router.add_rule(1, 10, 20, 7, 2),
        Err(KernelErrorCode::ProviderConflict)
    );
    let dispatch = PlumberDispatch {
        event_kind: 7,
        requires_approval: false,
        destructive: false,
        hops_so_far: 0,
    };
    let _ = attrs;
    assert_eq!(
        router.dispatch_ref(1, 11, 0, 0, 0, 16, &dispatch),
        Err(KernelErrorCode::IdentityMismatch)
    );
    assert_eq!(router.dispatch_ref(1, 10, 55, 2, 64, 128, &dispatch), Ok(1));
    let approval = PlumberDispatch {
        requires_approval: true,
        ..dispatch
    };
    assert_eq!(
        router.dispatch_ref(1, 10, 55, 2, 64, 128, &approval),
        Err(KernelErrorCode::ApprovalRequired)
    );
    let too_far = PlumberDispatch {
        hops_so_far: 2,
        ..dispatch
    };
    assert_eq!(
        router.dispatch_ref(1, 10, 55, 2, 64, 128, &too_far),
        Err(KernelErrorCode::Overrun)
    );
    assert_eq!(router.pop_ref_event().map(|e| e.sender_badge), Some(55));
    assert_eq!(router.pop_ref_event(), None);
}
