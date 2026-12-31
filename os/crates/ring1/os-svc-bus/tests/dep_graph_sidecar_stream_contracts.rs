//! Stage 2 Ring 1 service bus contracts: DependencyGraph, ContractSidecarTable,
//! OperationReceiptLedger, OutputStreamRing, and freshness-guarded Plan 9 pipelines.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::constants::{
    DOMAIN_NS, DOMAIN_STORAGE, KERN_CAP_RIGHT_ALL, OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_MOUNT,
    OP_STORAGE_UNMOUNT, SVC_TIER_T2_ELEVATED,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
use os_abi::operation_abi::{
    CatalogEntryState, DataFreshness, DependencyNodeState, PlanLifecyclePhase, ProcessRealm,
    ResourceKind,
};
use os_abi::stream_abi::{
    STREAM_FLAG_BACKPRESSURE_DROPPED, STREAM_FLAG_FIRST, STREAM_FLAG_RERENDER_EPOCH,
    StreamBackpressureMode,
};
use os_svc_bus::{
    CORE_DOMAIN_CONTRACT_COUNT, ContractSidecarTable, DepNode, DependencyGraph,
    IdempotencyScopeKey, IdlSchemaRegistry, LedgerRegisterOutcome, OperationReceiptLedger,
    OutputStreamRing, PipeStageSpec, Plan9TypedPipeline, PresentationMeta, SemanticDepProfile,
    StreamEmitSpec, WorkspaceDepSpec, WorkspaceManifest, project_registry_to_view,
};

#[test]
fn builtins_include_mount_unmount_and_workspace_activate_with_projection() {
    assert_eq!(CORE_DOMAIN_CONTRACT_COUNT, 76);
    let reg_res = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::with_builtins();
    assert!(reg_res.is_ok());
    let Ok(reg) = reg_res else {
        return;
    };
    assert_eq!(
        reg.lookup_by_name("storage.mount").map(|c| c.operation_id),
        Some(OP_STORAGE_MOUNT)
    );
    assert_eq!(
        reg.lookup_by_name("storage.unmount")
            .map(|c| c.operation_id),
        Some(OP_STORAGE_UNMOUNT)
    );
    assert_eq!(
        reg.lookup_by_name("workspace.activate")
            .map(|c| c.operation_id),
        Some(OP_NS_WORKSPACE_ACTIVATE)
    );
    let mut view = CatalogProjectionView::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::new();
    let attached = 1u32 << DOMAIN_STORAGE;
    let projected = project_registry_to_view(
        &reg,
        SVC_TIER_T2_ELEVATED,
        KERN_CAP_RIGHT_ALL,
        attached,
        &mut view,
    );
    assert_eq!(projected, CORE_DOMAIN_CONTRACT_COUNT);
    assert_eq!(
        view.lookup_by_name("storage.mount").map(|e| e.entry_state),
        Some(CatalogEntryState::ExecutableNow)
    );
    assert_eq!(
        view.lookup_by_name("workspace.activate")
            .map(|e| e.entry_state),
        Some(CatalogEntryState::Discoverable)
    );
}

#[test]
fn dependency_graph_enforces_acyclicity_depth_visibility_and_workspace_profiles() {
    // 1. Data-driven WorkspaceManifest build-only vs vm-debug
    const BUILD_DEPS: &[WorkspaceDepSpec] = &[
        WorkspaceDepSpec {
            kind: ResourceKind::Service,
            resource_id: 10,
            generation: 1,
            requirement_tag: 1,
            required_interface_ver: 1,
            optional: false,
            label: "toolchain:rust",
        },
        WorkspaceDepSpec {
            kind: ResourceKind::Volume,
            resource_id: 20,
            generation: 1,
            requirement_tag: 1,
            required_interface_ver: 1,
            optional: false,
            label: "volume:src",
        },
    ];
    const VM_DEPS: &[WorkspaceDepSpec] = &[
        WorkspaceDepSpec {
            kind: ResourceKind::Service,
            resource_id: 10,
            generation: 1,
            requirement_tag: 1,
            required_interface_ver: 1,
            optional: false,
            label: "toolchain:rust",
        },
        WorkspaceDepSpec {
            kind: ResourceKind::Service,
            resource_id: 30,
            generation: 1,
            requirement_tag: 2,
            required_interface_ver: 1,
            optional: false,
            label: "tool:vmm",
        },
        WorkspaceDepSpec {
            kind: ResourceKind::Service,
            resource_id: 31,
            generation: 1,
            requirement_tag: 3,
            required_interface_ver: 1,
            optional: false,
            label: "cap:hw-virt",
        },
    ];
    let build_m = WorkspaceManifest {
        name: "workspace:build-only",
        root_resource_id: 1,
        deps: BUILD_DEPS,
    };
    let g_build_res = build_m.build_graph(|_| DependencyNodeState::Ready);
    assert!(g_build_res.is_ok());
    let Ok(g_build) = g_build_res else {
        return;
    };
    let rep_build_res = g_build.resolve();
    assert!(rep_build_res.is_ok());
    let Ok(rep_build) = rep_build_res else {
        return;
    };
    assert!(rep_build.runnable);
    assert_eq!(rep_build.blocker_count, 0);

    let vm_m = WorkspaceManifest {
        name: "workspace:vm-debug",
        root_resource_id: 2,
        deps: VM_DEPS,
    };
    let g_vm_res = vm_m.build_graph(|d| match d.resource_id {
        30 => DependencyNodeState::Missing,
        31 => DependencyNodeState::ApprovalRequired,
        _ => DependencyNodeState::Ready,
    });
    assert!(g_vm_res.is_ok());
    let Ok(g_vm) = g_vm_res else {
        return;
    };
    let rep_vm_res = g_vm.resolve();
    assert!(rep_vm_res.is_ok());
    let Ok(rep_vm) = rep_vm_res else {
        return;
    };
    assert!(!rep_vm.runnable);
    assert_eq!(rep_vm.blocker_count, 2);

    // 2. Cycle fails closed.
    let mut cyc = DependencyGraph::<8, 8>::new();
    let a_res = cyc.add_or_dedup_node(DepNode::new(
        ResourceKind::Service,
        1,
        1,
        1,
        DependencyNodeState::Ready,
        false,
        "a",
    ));
    assert!(a_res.is_ok());
    let Ok(a) = a_res else {
        return;
    };
    let b_res = cyc.add_or_dedup_node(DepNode::new(
        ResourceKind::Service,
        2,
        1,
        1,
        DependencyNodeState::Ready,
        false,
        "b",
    ));
    assert!(b_res.is_ok());
    let Ok(b) = b_res else {
        return;
    };
    assert_eq!(cyc.add_edge(a, b, 1, true), Ok(()));
    assert_eq!(cyc.add_edge(b, a, 1, true), Ok(()));
    assert_eq!(cyc.resolve(), Err(KernelErrorCode::InvalidRequest));

    // 3. Depth > 8 fails closed.
    let mut deep = DependencyGraph::<12, 12>::new();
    let mut prev = None;
    for i in 1..=9u64 {
        let idx_res = deep.add_or_dedup_node(DepNode::new(
            ResourceKind::Service,
            i,
            1,
            1,
            DependencyNodeState::Ready,
            false,
            "chain",
        ));
        assert!(idx_res.is_ok());
        let Ok(idx) = idx_res else {
            return;
        };
        if let Some(p) = prev {
            assert_eq!(deep.add_edge(p, idx, 1, true), Ok(()));
        }
        prev = Some(idx);
    }
    assert_eq!(deep.resolve(), Err(KernelErrorCode::Overrun));

    // 4. Hidden blocker redacts details.
    let mut vis = DependencyGraph::<4, 4>::new();
    let mut hidden = DepNode::new(
        ResourceKind::Service,
        99,
        1,
        1,
        DependencyNodeState::Missing,
        false,
        "secret-daemon",
    );
    hidden.caller_visible = false;
    assert!(vis.add_or_dedup_node(hidden).is_ok());
    let rep_res = vis.resolve();
    assert!(rep_res.is_ok());
    let Ok(rep) = rep_res else {
        return;
    };
    assert_eq!(rep.blocker_count, 1);
    assert_eq!(rep.blockers[0].label_str(), "<hidden-dependency>");
}

#[test]
fn sidecar_and_receipt_ledger_enforce_semantics_and_scoped_idempotency() {
    let mut sidecars = ContractSidecarTable::<8>::new();
    let sem = SemanticDepProfile::build(&[ResourceKind::Volume, ResourceKind::Namespace], 1, 0x3);
    let pres = PresentationMeta::new("Mount Volume", "storage.mount --volume-id 1 --target /work");
    let schema = [0xABu8; 32];
    assert!(
        sidecars
            .upsert(
                DOMAIN_STORAGE,
                OP_STORAGE_MOUNT,
                1,
                schema,
                Some(pres),
                Some(sem)
            )
            .is_ok()
    );
    assert!(
        sidecars
            .verify_execution_semantics(
                DOMAIN_STORAGE,
                OP_STORAGE_MOUNT,
                1,
                &schema,
                &sem.semantic_digest
            )
            .is_ok()
    );
    let wrong_digest = [0xFFu8; 32];
    assert_eq!(
        sidecars.verify_execution_semantics(
            DOMAIN_STORAGE,
            OP_STORAGE_MOUNT,
            1,
            &schema,
            &wrong_digest
        ),
        Err(KernelErrorCode::StalePolicyEpoch)
    );

    // Receipt ledger scoped idempotency + principal isolation.
    let mut ledger = OperationReceiptLedger::<8>::new();
    let key = IdempotencyScopeKey {
        principal_id: 7,
        domain_id: DOMAIN_NS,
        operation_id: OP_NS_WORKSPACE_ACTIVATE,
        idempotency_key: 1001,
    };
    let digest = [0x55u8; 32];
    let reg_outcome =
        ledger.register_or_dedup(key, 1, digest, PlanLifecyclePhase::Preview, 100, 50);
    assert!(matches!(reg_outcome, Ok(LedgerRegisterOutcome::Created(_))));
    let Ok(LedgerRegisterOutcome::Created(rec)) = reg_outcome else {
        return;
    };
    // Exact replay shares same receipt.
    assert_eq!(
        ledger.register_or_dedup(key, 2, digest, PlanLifecyclePhase::Preview, 110, 50),
        Ok(LedgerRegisterOutcome::ReplayedExisting(rec))
    );
    // Same key with different plan digest fails closed.
    assert_eq!(
        ledger.register_or_dedup(key, 3, [0x77u8; 32], PlanLifecyclePhase::Preview, 115, 50),
        Err(KernelErrorCode::InvalidRequest)
    );
    // Another principal cannot read receipt by ID alone.
    assert_eq!(
        ledger.query_for_principal(8, rec.receipt_id),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert!(ledger.query_for_principal(7, rec.receipt_id).is_ok());
    assert!(
        ledger
            .transition(
                rec.receipt_id,
                PlanLifecyclePhase::AwaitApproval,
                0,
                10,
                0,
                120
            )
            .is_ok()
    );
    assert_eq!(ledger.expire_pending_for_principal(7, 125), 1);
}

#[test]
fn output_stream_ring_backpressure_watchdog_resync_and_pipeline_freshness() {
    let mut ring = OutputStreamRing::<4>::new(StreamBackpressureMode::BlockBounded);
    let spec = StreamEmitSpec {
        stream_id: 1,
        job_id: 1,
        req_seq: 5,
        origin_domain_id: DOMAIN_STORAGE,
        origin_realm: ProcessRealm::SystemDaemon,
        freshness: DataFreshness::Live,
        row_offset: 0,
        row_count: 1,
        flags: STREAM_FLAG_FIRST,
        now_tick: 10,
        payload: b"row",
    };
    for _ in 0..4 {
        assert!(ring.push_chunk(&spec).is_ok());
    }
    assert_eq!(
        ring.push_chunk(&spec),
        Err(KernelErrorCode::BackpressureFull)
    );

    // Switch to DropOldestWithGapMarker: never blocks, emits gap flag.
    ring.set_backpressure_mode(StreamBackpressureMode::DropOldestWithGapMarker);
    assert!(ring.push_chunk(&spec).is_ok());
    assert_eq!(ring.dropped_chunks_total(), 1);

    // Watchdog force_rerender_resync purges backlog and advances render_epoch.
    let epoch = ring.force_rerender_resync(true, DOMAIN_STORAGE, 99);
    assert_eq!(epoch, 2);
    let resync_opt = ring.pop_chunk();
    assert!(resync_opt.is_some());
    let Some(resync) = resync_opt else {
        return;
    };
    assert_ne!(resync.header.flags & STREAM_FLAG_RERENDER_EPOCH, 0);
    assert_eq!(resync.header.render_epoch, 2);

    // Push under DropOldest flags backpressure dropped on overflow.
    for _ in 0..5 {
        assert!(ring.push_chunk(&spec).is_ok());
    }
    let mut saw_gap = false;
    while let Some(c) = ring.pop_chunk() {
        if (c.header.flags & STREAM_FLAG_BACKPRESSURE_DROPPED) != 0 {
            saw_gap = true;
        }
    }
    assert!(saw_gap);

    // Plan 9 pipeline rejects DataFreshness::Unavailable before computing.
    let mut tbl = IdlResultTable::new("T");
    let _ = tbl.add_column(IdlColumnDesc::new("K", 8));
    let _ = tbl.push_row(&[IdlCell::U64(1)]);
    let mut pipe = Plan9TypedPipeline::new();
    assert_eq!(pipe.push_stage(PipeStageSpec::sort_by("K", false)), Ok(()));
    assert!(matches!(
        pipe.execute_table_with_freshness::<4, 4>(&tbl, DataFreshness::Unavailable, None, 1, 1),
        Err(KernelErrorCode::StalePolicyEpoch)
    ));
    assert!(
        pipe.execute_table_with_freshness::<4, 4>(&tbl, DataFreshness::Live, None, 1, 1)
            .is_ok()
    );
}

#[test]
fn plan9_in_place_pipeline_matches_copying_executor_on_partial_scrambled_subsets() {
    use os_abi::pipeline_abi::PipeCmpOp;
    let mut src = IdlResultTable::new("JOBS");
    assert!(src.add_column(IdlColumnDesc::new("ID", 8)).is_ok());
    assert!(src.add_column(IdlColumnDesc::new("SCORE", 8)).is_ok());
    assert!(src.add_column(IdlColumnDesc::new("TAG", 12)).is_ok());
    for (id, score, tag) in [
        (10u64, 50u64, "keep"),
        (11, 10, "drop"),
        (12, 90, "keep"),
        (13, 20, "keep"),
        (14, 70, "drop"),
        (15, 30, "keep"),
        (16, 80, "keep"),
    ] {
        assert!(
            src.push_row(&[IdlCell::U64(id), IdlCell::U64(score), IdlCell::text(tag)])
                .is_ok()
        );
    }

    // 1. where + sort(desc) + select(reordered cols) + limit (tests partial subset + scrambled permutation).
    let mut pipe = Plan9TypedPipeline::new();
    assert_eq!(
        pipe.push_stage(PipeStageSpec::filter_where(
            "TAG",
            PipeCmpOp::Eq,
            "keep",
            None
        )),
        Ok(())
    );
    assert_eq!(
        pipe.push_stage(PipeStageSpec::sort_by("SCORE", true)),
        Ok(())
    );
    assert_eq!(
        pipe.push_stage(PipeStageSpec::project_select(&["TAG", "ID"])),
        Ok(())
    );
    assert_eq!(
        pipe.push_stage(PipeStageSpec::LimitHead { max_rows: 4 }),
        Ok(())
    );

    let Ok(expected) =
        pipe.execute_table_with_freshness::<4, 4>(&src, DataFreshness::Live, None, 1, 1)
    else {
        assert_eq!(1, 0, "expected copying pipeline to succeed");
        return;
    };
    let mut actual = src.clone();
    assert_eq!(
        pipe.execute_table_in_place_with_freshness::<4, 4>(
            &mut actual,
            DataFreshness::Live,
            None,
            1,
            1
        ),
        Ok(())
    );
    assert_eq!(actual.col_count, expected.col_count);
    assert_eq!(actual.row_count, expected.row_count);
    assert_eq!(actual.columns(), expected.columns());
    for r in 0..usize::from(expected.row_count) {
        assert_eq!(actual.row_slice(r), expected.row_slice(r));
    }

    // 2. count aggregation matches bit-for-bit.
    let mut pipe_cnt = Plan9TypedPipeline::new();
    assert_eq!(
        pipe_cnt.push_stage(PipeStageSpec::filter_where(
            "SCORE",
            PipeCmpOp::Ge,
            "",
            Some(50)
        )),
        Ok(())
    );
    assert_eq!(pipe_cnt.push_stage(PipeStageSpec::CountAgg), Ok(()));
    let Ok(exp_cnt) =
        pipe_cnt.execute_table_with_freshness::<4, 4>(&src, DataFreshness::Live, None, 1, 1)
    else {
        assert_eq!(1, 0, "expected count pipeline to succeed");
        return;
    };
    let mut act_cnt = src;
    assert_eq!(
        pipe_cnt.execute_table_in_place_with_freshness::<4, 4>(
            &mut act_cnt,
            DataFreshness::Live,
            None,
            1,
            1
        ),
        Ok(())
    );
    assert_eq!(act_cnt.row_count, 1);
    assert_eq!(act_cnt.col_count, 1);
    assert_eq!(act_cnt.row_slice(0), exp_cnt.row_slice(0));
}

#[test]
fn const_core_contract_sha256s_and_sidecar_profile_match_runtime_validation() {
    use os_abi::operation_abi::ResourceKind;
    use os_svc_bus::{CORE_CONTRACT_SHA256S, IdlSchemaRegistry, SemanticDepProfile};

    const CONST_PROFILE: SemanticDepProfile =
        SemanticDepProfile::build(&[ResourceKind::Volume, ResourceKind::Namespace], 2, 0xFF);
    const { assert!(CONST_PROFILE.requires_mandatory_semantics) };
    assert_ne!(CONST_PROFILE.semantic_digest, [0u8; 32]);

    let reg = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::with_builtins();
    assert!(reg.is_ok());
    if let Ok(r) = reg {
        assert_eq!(r.count(), CORE_CONTRACT_SHA256S.len());
        let mut checked = 0usize;
        r.for_each_contract(|c| {
            assert_eq!(c.schema_sha256, c.compute_schema_sha256());
            assert!(c.validate().is_ok());
            checked += 1;
            true
        });
        assert_eq!(checked, CORE_CONTRACT_SHA256S.len());
    }
}
