//! Shard 6 bounded Kani symbolic proofs (`20` proofs -> `110` workspace total):
//! - Color isolation contract, client color clamping, anti-camouflage contrast, L0 half-dim veil
//! - Default streaming `OutputStreamRing`, Ring 1 `RenderLivenessWatchdog` L1/L2/L3 escalation,
//!   Ring 2 `StreamOutputConsumer` stale filter & frame budget
//! - 18-state `PLAN_LIFECYCLE_FSM`, `DependencyGraph`, `OperationReceiptLedger`, `MemoryVolumeTable`
//! - Ring 0 `KernelJobQuotaTree`, `VmaRangeIndex` equivalence, `IpcLeaseTable`, `SyscallRealmPolicy`,
//!   `PinnedChannelTable`, `TerminalLifecycleAnchorTable`
//! - Ring 1 `Ring1ApprovalChannel` one-shot/non-halt isolation, DFv2 `CompositeBindTable` + conflict
//!   rejection, and `SystemProcManager` Ring 1 realm guard.

use os_abi::bus_payload::ElicitationRespondPayload;
use os_abi::color_abi::{
    CONSOLE_THEME_PRESET_MAX_ID, ClientColorResolver, ConsoleThemePreset, MIN_FG_BG_CONTRAST,
    TRUSTED_COLOR_COUNT, TRUSTED_COLOR_MIN_DELTA, dim_pixel_half, rgb_manhattan_distance,
};
use os_abi::constants::{
    BUS_KIND_ACPI_PLATFORM, BUS_KIND_PCIE_ECAM, DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_NS,
    DOMAIN_STORAGE, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE, OP_CONSOLE_POWER_HALT,
    OP_NS_WORKSPACE_ACTIVATE, SVC_APPROVAL_DECISION_APPROVE, SVC_MATCH_BUS, SVC_MATCH_CLASS,
    SVC_MATCH_DEVICE, SVC_MATCH_VENDOR,
};
use os_abi::device_abi::{DeviceDesc, DriverClassId, DriverMatchRule};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::CONSOLE_SHM_CONTROL_DOMAINS;
use os_abi::lease::{CallScopedLease, LEASE_FLAG_READ, LEASE_FLAG_WRITE};
use os_abi::locale_abi::{
    ABI_LOCALE_PACK_MAGIC, BinaryLocalePackView, LOCALE_PACK_VERSION, LocaleMessageId,
    encode_locale_pack_v1,
};
use os_abi::operation_abi::{
    AuthenticatedPeer, DataFreshness, DependencyNodeState, MountAccessMode, MountLifetime,
    PLAN_LIFECYCLE_FSM, PlanLifecyclePhase, PrivilegeRing, ProcessRealm, ResourceKind,
    TerminalLifecycleAnchor,
};
use os_abi::procmgr_abi::{ManagedUnitKind, ProcSpawnRequest};
use os_abi::stream_abi::{
    RenderFrameBudget, RenderWatchdogAction, RenderWatchdogState, STREAM_FLAG_FIRST,
    STREAM_FLAG_RERENDER_EPOCH, StreamBackpressureMode, StreamChunkHeader, StreamRenderHeartbeat,
};
use os_abi::syscall_abi::ClosedSyscallOp;
use os_console::{StreamConsumeOutcome, StreamOutputConsumer};
use os_svc_bus::{
    DepNode, DependencyGraph, EffectKeyTriple, EffectReceiptFsm, EffectReceiptState,
    EffectReconcileOutcome, IdempotencyScopeKey, LedgerRegisterOutcome, OperationReceiptLedger,
    OutputStreamRing, StreamEmitSpec,
};
use os_svc_compositor::TrustedColorPipeline;
use os_svc_devmgr::{
    CompositeBindTable, CompositeDeviceSpec, CompositeParentReq, DriverMatchTable,
    ResolvedComposite,
};
use os_svc_governance::{
    RenderLivenessWatchdog, RenderWatchdogConfig, Ring1ApprovalChannel, StageApprovalSpec,
};
use os_svc_procmgr::{CircuitBreakerPolicy, ManagedUnitSpec, SystemProcManager};
use os_svc_storage::MemoryVolumeTable;
use os_tcb::ipc::{
    ChannelPinSpec, IpcLeaseTable, LeaseAccessReq, PinnedChannelTable, SyscallRealmPolicy,
    TerminalLifecycleAnchorTable,
};
use os_tcb::mm::VmaRangeIndex;
use os_tcb::sched::KernelJobQuotaTree;

/// Deterministic O(1) incremental CRC32C stub for `Crc32cHasher::write_bytes` Kani harnesses.
fn stub_fast_crc32c_update(seed: u32, bytes: &[u8]) -> u32 {
    let mut h = seed ^ (bytes.len() as u32);
    if let Some(&b0) = bytes.first() {
        h = h.rotate_left(3) ^ u32::from(b0);
    }
    if let Some(&last) = bytes.last() {
        h = h.rotate_left(5) ^ (u32::from(last) << 8);
    }
    h
}

/// Deterministic O(1) CRC32C stub for structural Kani harnesses.
fn stub_fast_crc32c(bytes: &[u8]) -> u32 {
    let mut h = bytes.len() as u32;
    if let Some(&b0) = bytes.first() {
        h ^= u32::from(b0);
    }
    if let Some(&b4) = bytes.get(4) {
        h ^= u32::from(b4) << 8;
    }
    if let Some(&last) = bytes.last() {
        h = h.rotate_left(5) ^ (u32::from(last) << 16);
    }
    h
}

/// Deterministic O(1) incremental SHA-256 update stub for structural Kani harnesses.
fn stub_sha256_update(_this: &mut os_abi::crypto::Sha256, _data: &[u8]) {}

/// Deterministic O(1) incremental SHA-256 finalize stub for structural Kani harnesses.
fn stub_sha256_finalize(_this: os_abi::crypto::Sha256) -> [u8; 32] {
    [
        0x13, 0x27, 0x3B, 0x4F, 0x51, 0x65, 0x79, 0x8D, 0x91, 0xA5, 0xB9, 0xCD, 0xD1, 0xE5, 0xF9,
        0x0D, 0x17, 0x2B, 0x3F, 0x53, 0x67, 0x7B, 0x8F, 0x93, 0xA7, 0xBB, 0xCF, 0xE3, 0xF7, 0x0B,
        0x1F, 0x33,
    ]
}

fn stub_approval_action_sha256(domain_id: u16, operation_id: u32) -> [u8; 32] {
    let mut out = [0x29u8; 32];
    out[0..2].copy_from_slice(&domain_id.to_le_bytes());
    out[2..6].copy_from_slice(&operation_id.to_le_bytes());
    out
}

const HEALTHY_NONCE: [u8; 16] = [
    0x13, 0x27, 0x3B, 0x4F, 0x51, 0x65, 0x79, 0x8D, 0x91, 0xA5, 0xB9, 0xCD, 0xD1, 0xE5, 0xF9, 0x0D,
];

const HEALTHY_DIGEST_A: [u8; 32] = [
    0x13, 0x27, 0x3B, 0x4F, 0x51, 0x65, 0x79, 0x8D, 0x91, 0xA5, 0xB9, 0xCD, 0xD1, 0xE5, 0xF9, 0x0D,
    0x17, 0x2B, 0x3F, 0x53, 0x67, 0x7B, 0x8F, 0x93, 0xA7, 0xBB, 0xCF, 0xE3, 0xF7, 0x0B, 0x1F, 0x33,
];

const HEALTHY_DIGEST_B: [u8; 32] = [
    0x21, 0x35, 0x49, 0x5D, 0x61, 0x75, 0x89, 0x9D, 0xA1, 0xB5, 0xC9, 0xDD, 0xE1, 0xF5, 0x09, 0x1D,
    0x25, 0x39, 0x4D, 0x61, 0x75, 0x89, 0x9D, 0xB1, 0xC5, 0xD9, 0xED, 0x01, 0x15, 0x29, 0x3D, 0x51,
];

const HEALTHY_DIGEST_C: [u8; 32] = [
    0x31, 0x45, 0x59, 0x6D, 0x71, 0x85, 0x99, 0xAD, 0xB1, 0xC5, 0xD9, 0xED, 0xF1, 0x05, 0x19, 0x2D,
    0x35, 0x49, 0x5D, 0x71, 0x85, 0x99, 0xAD, 0xC1, 0xD5, 0xE9, 0xFD, 0x11, 0x25, 0x39, 0x4D, 0x61,
];

// 1. All built-in theme presets satisfy ColorIsolationContract disjointness and contrast bounds.
#[kani::proof]
#[kani::unwind(24)]
pub fn proof_color_isolation_contract_all_presets_disjoint() {
    let preset_raw: u16 = kani::any();
    kani::assume(preset_raw <= u16::from(CONSOLE_THEME_PRESET_MAX_ID));
    let Some(preset) = ConsoleThemePreset::from_u16(preset_raw) else {
        return;
    };
    assert!(os_gfx_raster::verify_preset_isolation(preset));
}

// 2. ClientColorResolver clamps invalid/trusted slots (21..=255), blocks fg==bg camouflage,
//    and never emits any RGB within TRUSTED_COLOR_MIN_DELTA of Ring 1 trusted slots.
#[kani::proof]
#[kani::unwind(10)]
pub fn proof_client_color_resolver_clamps_trusted_slots_and_blocks_camo() {
    let preset_raw: u16 = kani::any();
    let fg_slot: u8 = kani::any();
    let bg_slot: u8 = kani::any();
    kani::assume(preset_raw <= u16::from(CONSOLE_THEME_PRESET_MAX_ID));
    let Some(preset) = ConsoleThemePreset::from_u16(preset_raw) else {
        return;
    };
    let client = os_gfx_raster::client_palette_by_preset(preset);
    let trusted = os_gfx_raster::trusted_palette_by_preset(preset);
    let (rfg, rbg) = ClientColorResolver::resolve_pair(client, fg_slot, bg_slot);
    assert!(rfg != rbg);
    assert!(rgb_manhattan_distance(rfg, rbg) >= MIN_FG_BG_CONTRAST);
    let mut t = 0usize;
    while t < TRUSTED_COLOR_COUNT {
        assert!(rgb_manhattan_distance(rfg, trusted.colors[t]) >= TRUSTED_COLOR_MIN_DELTA);
        assert!(rgb_manhattan_distance(rbg, trusted.colors[t]) >= TRUSTED_COLOR_MIN_DELTA);
        t += 1;
    }
}

// 3. TrustedColorPipeline L0 half-dim veil preserves Layer 2 card pixels and halves all outside.
#[kani::proof]
#[kani::unwind(8)]
pub fn proof_l0_half_dim_veil_preserves_excluded_card_and_halves_outside() {
    const INIT_PIPE: TrustedColorPipeline =
        TrustedColorPipeline::from_preset(ConsoleThemePreset::SlateDark);
    let mut pipe = INIT_PIPE;
    let orig: u32 = kani::any();
    let mut fb = [orig; 16]; // 4x4 framebuffer
    let card = DirtyRect {
        x: 1,
        y: 1,
        width: 2,
        height: 2,
    };
    let dimmed = pipe.apply_l0_half_dim_veil(&mut fb, 4, 4, 4, card);
    assert_eq!(dimmed, 12);
    let expected_dim = dim_pixel_half(orig);
    let mut y = 0usize;
    while y < 4 {
        let mut x = 0usize;
        while x < 4 {
            let px = fb[y * 4 + x];
            if x >= 1 && x < 3 && y >= 1 && y < 3 {
                assert_eq!(px, orig);
            } else {
                assert_eq!(px, expected_dim);
            }
            x += 1;
        }
        y += 1;
    }
}

// 4. OutputStreamRing enforces BlockBounded vs DropOldestWithGapMarker and rerender resync epoch.
#[kani::proof]
#[kani::unwind(10)]
// ALLOW_REASON: O(1) deterministic CRC32C stub keeps CBMC focused on ring backpressure/epoch invariants; real Castagnoli CRC32C is verified by unit + golden vectors.
#[kani::stub(os_abi::codec::crc32c_abi, stub_fast_crc32c)]
pub fn proof_stream_ring_block_bounded_vs_drop_oldest_gap() {
    let mut ring = OutputStreamRing::<4>::new(StreamBackpressureMode::BlockBounded);
    let b: u8 = kani::any();
    let payload = [b, b ^ 0x5A, b.wrapping_add(1), 0x20];
    let spec = StreamEmitSpec {
        stream_id: 1,
        job_id: 1,
        req_seq: 3,
        origin_domain_id: DOMAIN_STORAGE,
        origin_realm: ProcessRealm::SystemDaemon,
        freshness: DataFreshness::Live,
        row_offset: 0,
        row_count: 1,
        flags: STREAM_FLAG_FIRST,
        now_tick: 10,
        payload: &payload,
    };
    let mut i = 0usize;
    while i < 4 {
        assert!(ring.push_chunk(&spec).is_ok());
        i += 1;
    }
    assert_eq!(
        ring.push_chunk(&spec),
        Err(KernelErrorCode::BackpressureFull)
    );
    assert_eq!(ring.dropped_chunks_total(), 0);

    ring.set_backpressure_mode(StreamBackpressureMode::DropOldestWithGapMarker);
    assert!(ring.push_chunk(&spec).is_ok());
    assert_eq!(ring.dropped_chunks_total(), 1);

    let ep = ring.force_rerender_resync(true, DOMAIN_STORAGE, 99);
    assert_eq!(ep, 2);
    let slot_opt = ring.pop_chunk();
    assert!(slot_opt.is_some());
    if let Some(slot) = slot_opt {
        assert_ne!(slot.header.flags & STREAM_FLAG_RERENDER_EPOCH, 0);
        assert_eq!(slot.header.render_epoch, 2);
    }
}

// 5. RenderLivenessWatchdog deterministically escalates Healthy -> L1 -> L2 -> L3 and recovers.
#[kani::proof]
#[kani::unwind(4)]
pub fn proof_render_watchdog_l1_l2_l3_escalation_and_recovery() {
    let base: u64 = kani::any();
    kani::assume(base < 10_000);
    let cfg = RenderWatchdogConfig::DEFAULT_INTERACTIVE;
    let mut wd = RenderLivenessWatchdog::new(cfg);
    let hb = StreamRenderHeartbeat::new();
    hb.pulse_loop(base, 2);
    hb.record_commit(base, 1, 1, 1);

    let d0 = wd.poll_heartbeat(&hb, base + 10);
    assert_eq!(d0.state, RenderWatchdogState::Healthy);
    assert_eq!(d0.action, RenderWatchdogAction::None);

    let d1 = wd.poll_heartbeat(&hb, base + cfg.l1_stall_ticks + 10);
    assert_eq!(d1.state, RenderWatchdogState::L1Throttled);
    assert_eq!(d1.action, RenderWatchdogAction::ThrottleAndResync);

    let d2 = wd.poll_heartbeat(&hb, base + cfg.l2_stall_ticks + 10);
    assert_eq!(d2.state, RenderWatchdogState::L2RerenderForced);
    assert_eq!(d2.action, RenderWatchdogAction::ForceFullRerender);
    assert_eq!(d2.target_render_epoch, 2);

    let d3 = wd.poll_heartbeat(&hb, base + cfg.l3_stall_ticks + 10);
    assert_eq!(d3.state, RenderWatchdogState::L3RestartRequired);
    assert_eq!(d3.action, RenderWatchdogAction::RestartTerminalAndRerender);
    assert_eq!(d3.target_render_epoch, 3);

    wd.acknowledge_terminal_restart(&hb, base + cfg.l3_stall_ticks + 11);
    let d4 = wd.poll_heartbeat(&hb, base + cfg.l3_stall_ticks + 15);
    assert_eq!(d4.state, RenderWatchdogState::Healthy);
    assert_eq!(d4.action, RenderWatchdogAction::None);
}

// 6. StreamOutputConsumer drops stale req_seq, enforces per-tick frame budget, and obeys watchdog.
#[kani::proof]
#[kani::unwind(10)]
// ALLOW_REASON: O(1) deterministic CRC32C stub isolates stream-consumer stale/budget/watchdog invariants; real Castagnoli CRC32C is verified by unit + golden vectors.
#[kani::stub(os_abi::codec::crc32c_abi, stub_fast_crc32c)]
pub fn proof_stream_consumer_ignores_stale_req_seq_and_honors_budget() {
    let stale_req: u32 = kani::any();
    kani::assume(stale_req != 0 && stale_req != 7);
    let budget = RenderFrameBudget {
        max_chunks_per_tick: 1,
        max_rows_per_tick: 4,
        max_ticks_per_frame: 16,
        input_first_preempt: true,
    };
    let mut consumer = StreamOutputConsumer::new(budget);
    consumer.bind_request(7);

    let make_hdr = |req_seq: u32, chunk_seq: u32| {
        StreamChunkHeader {
            stream_id: 1,
            job_id: 1,
            req_seq,
            chunk_seq,
            origin_domain_id: DOMAIN_GOV,
            origin_realm: ProcessRealm::GovernanceControl as u8,
            freshness: DataFreshness::Live as u8,
            backpressure_mode: StreamBackpressureMode::BlockBounded as u8,
            payload_len: 4,
            row_count: 1,
            render_epoch: 1,
            produced_tick: 10,
            ..StreamChunkHeader::default()
        }
        .seal()
    };

    let stale = make_hdr(stale_req, 1);
    assert_eq!(
        consumer.accept_chunk(&stale, 1, None),
        Ok(StreamConsumeOutcome::IgnoredStaleRequest)
    );
    let live1 = make_hdr(7, 1);
    assert_eq!(
        consumer.accept_chunk(&live1, 1, None),
        Ok(StreamConsumeOutcome::Accepted {
            chunk_seq: 1,
            dropped_gap: 0,
            rerender_triggered: false,
        })
    );
    let live2 = make_hdr(7, 2);
    assert_eq!(
        consumer.accept_chunk(&live2, 1, None),
        Ok(StreamConsumeOutcome::BudgetYielded)
    );

    let hb = StreamRenderHeartbeat::new();
    hb.request_rerender_epoch(3);
    assert_eq!(
        consumer.accept_chunk(&live2, 1, Some(&hb)),
        Ok(StreamConsumeOutcome::WatchdogRerenderRequested(3))
    );
    assert_eq!(consumer.local_render_epoch(), 3);
}

// 7. 18-state PLAN_LIFECYCLE_FSM guarantees absorbing terminals and blocks Draft -> Running jumps.
#[kani::proof]
#[kani::unwind(4)]
pub fn proof_plan_lifecycle_fsm_absorbing_terminals() {
    let from: u8 = kani::any();
    let to: u8 = kani::any();
    kani::assume(from < 18 && to < 18);
    if PLAN_LIFECYCLE_FSM.is_terminal(from) {
        assert!(!PLAN_LIFECYCLE_FSM.can_transition(from, to));
    }
    assert!(!PLAN_LIFECYCLE_FSM.can_transition(
        PlanLifecyclePhase::Draft as u8,
        PlanLifecyclePhase::Running as u8
    ));
    assert!(!PLAN_LIFECYCLE_FSM.can_transition(
        PlanLifecyclePhase::Draft as u8,
        PlanLifecyclePhase::Succeeded as u8
    ));
}

// 8a. DependencyGraph rejects cycles and depth > 8 chains cleanly.
#[kani::proof]
#[kani::unwind(12)]
pub fn proof_dep_graph_cycle_and_depth_rejection() {
    let mut cyc = DependencyGraph::<4, 4>::new();
    let Ok(a) = cyc.add_or_dedup_node(DepNode::new(
        ResourceKind::Service,
        1,
        1,
        1,
        DependencyNodeState::Ready,
        false,
        "a",
    )) else {
        return;
    };
    let Ok(b) = cyc.add_or_dedup_node(DepNode::new(
        ResourceKind::Service,
        2,
        1,
        1,
        DependencyNodeState::Ready,
        false,
        "b",
    )) else {
        return;
    };
    assert_eq!(cyc.add_edge(a, b, 1, true), Ok(()));
    assert_eq!(cyc.add_edge(b, a, 1, true), Ok(()));
    assert_eq!(cyc.resolve(), Err(KernelErrorCode::InvalidRequest));

    let mut deep = DependencyGraph::<10, 10>::new();
    let mut prev: Option<u8> = None;
    let mut i = 1u64;
    while i <= 9 {
        let Ok(idx) = deep.add_or_dedup_node(DepNode::new(
            ResourceKind::Service,
            i,
            1,
            1,
            DependencyNodeState::Ready,
            false,
            "n",
        )) else {
            return;
        };
        if let Some(p) = prev {
            assert_eq!(deep.add_edge(p, idx, 1, true), Ok(()));
        }
        prev = Some(idx);
        i += 1;
    }
    assert_eq!(deep.resolve(), Err(KernelErrorCode::Overrun));
}

// 8b. DependencyGraph redacts caller-invisible blocker labels to "<hidden-dependency>".
#[kani::proof]
#[kani::unwind(22)]
pub fn proof_dep_graph_hidden_blocker_redaction() {
    let mut vis = DependencyGraph::<2, 2>::new();
    let mut hidden = DepNode::new(
        ResourceKind::Service,
        99,
        1,
        1,
        DependencyNodeState::Missing,
        false,
        "sec",
    );
    hidden.caller_visible = false;
    assert!(vis.add_or_dedup_node(hidden).is_ok());
    let rep_res = vis.resolve();
    assert!(rep_res.is_ok());
    if let Ok(rep) = rep_res {
        assert_eq!(rep.blocker_count, 1);
        let len = usize::from(rep.blockers[0].label_len);
        assert_eq!(&rep.blockers[0].label[..len], b"<hidden-dependency>");
    }
}

// 9. OperationReceiptLedger rejects conflicting idempotency digests and isolates principals.
#[kani::proof]
#[kani::unwind(36)]
pub fn proof_receipt_ledger_conflict_and_principal_isolation() {
    let p1: u32 = kani::any();
    let p2: u32 = kani::any();
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    kani::assume(p1 != 0 && p2 != 0 && p1 != p2 && b0 != b1);

    let mut ledger = OperationReceiptLedger::<4>::new();
    let key = IdempotencyScopeKey {
        principal_id: p1,
        domain_id: DOMAIN_NS,
        operation_id: OP_NS_WORKSPACE_ACTIVATE,
        idempotency_key: 77,
    };
    let d1 = [b0; 32];
    let d2 = [b1; 32];
    let res = ledger.register_or_dedup(key, 1, d1, PlanLifecyclePhase::Preview, 100, 50);
    assert!(matches!(res, Ok(LedgerRegisterOutcome::Created(_))));
    let Ok(LedgerRegisterOutcome::Created(rec)) = res else {
        return;
    };
    assert_eq!(
        ledger.register_or_dedup(key, 2, d1, PlanLifecyclePhase::Preview, 110, 50),
        Ok(LedgerRegisterOutcome::ReplayedExisting(rec))
    );
    assert_eq!(
        ledger.register_or_dedup(key, 3, d2, PlanLifecyclePhase::Preview, 115, 50),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert_eq!(
        ledger.query_for_principal(p2, rec.receipt_id),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert!(ledger.query_for_principal(p1, rec.receipt_id).is_ok());
}

// 9b. TargetReceiptMask & OperationReceiptLedger per-target monotonicity: VisibleCommitted can
//     NEVER be overwritten by late cancel/failure/reconciliation, and retryable_mask excludes it.
#[kani::proof]
#[kani::unwind(12)]
pub fn proof_receipt_ledger_per_target_monotonicity() {
    use os_svc_bus::{TargetOutcome, TargetReceiptMask, TargetTransition};

    let n: u8 = kani::any();
    let idx: u8 = kani::any();
    let late_raw: u8 = kani::any();
    kani::assume((1..=8).contains(&n) && idx < n && late_raw < 5);

    let Ok(mut mask) = TargetReceiptMask::with_targets(n) else {
        return;
    };
    assert_eq!(mask.apply(idx, TargetTransition::Reserved), Ok(()));
    assert_eq!(mask.apply(idx, TargetTransition::VisibleCommitted), Ok(()));
    assert!(mask.is_visible_committed(idx));
    assert!(mask.forbids_blind_whole_group_retry());
    assert_eq!(mask.retryable_mask() & (1u16 << idx), 0);

    let late_tr = match late_raw {
        0 => TargetTransition::Reserved,
        1 => TargetTransition::VisibleCommitted,
        2 => TargetTransition::UnknownIndeterminate,
        3 => TargetTransition::Failed,
        _ => TargetTransition::Cancelled,
    };
    assert_eq!(
        mask.apply(idx, late_tr),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert_eq!(
        mask.reconcile_unknown(idx, TargetOutcome::Cancelled),
        Err(KernelErrorCode::InvalidRequest)
    );
    // Target `idx` remains irreversibly committed after any late mutation attempt.
    assert!(mask.is_visible_committed(idx));
    assert_eq!(mask.retryable_mask() & (1u16 << idx), 0);
}

// 10. MemoryVolumeTable rejects RO journal-replay, RW on RO media, replug generation drift,
//     and tears down session-scoped mounts on terminal session exit.
#[kani::proof]
#[kani::unwind(8)]
// ALLOW_REASON: Deterministic O(1) SHA-256 update stub isolates mount generation/session-teardown state-machine invariants; real FIPS 180-4 SHA-256 is verified by golden vectors.
#[kani::stub(os_abi::crypto::Sha256::update, stub_sha256_update)]
// ALLOW_REASON: Deterministic O(1) SHA-256 finalize stub pairs with stub_sha256_update for mount plan digest isolation.
#[kani::stub(os_abi::crypto::Sha256::finalize, stub_sha256_finalize)]
pub fn proof_volume_mount_generation_drift_and_session_teardown() {
    let session_a: u32 = kani::any();
    let session_b: u32 = kani::any();
    kani::assume(session_a != 0 && session_b != 0 && session_a != session_b);

    let mut tbl = MemoryVolumeTable::<3, 2>::new();
    assert!(tbl.register_volume(10, 1, "va", false, false).is_ok());
    assert!(tbl.register_volume(11, 1, "vj", false, true).is_ok());
    assert!(tbl.register_volume(12, 1, "vr", true, false).is_ok());

    assert_eq!(
        tbl.preview_mount(
            "vj",
            1,
            MountAccessMode::ReadOnly,
            MountLifetime::Session,
            session_a,
            DOMAIN_STORAGE,
        ),
        Err(KernelErrorCode::InvalidMountFlags)
    );
    assert_eq!(
        tbl.preview_mount(
            "vr",
            2,
            MountAccessMode::ReadWrite,
            MountLifetime::Session,
            session_a,
            DOMAIN_STORAGE,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );

    let plan_res = tbl.preview_mount(
        "va",
        3,
        MountAccessMode::ReadOnly,
        MountLifetime::Session,
        session_a,
        DOMAIN_STORAGE,
    );
    assert!(plan_res.is_ok());
    let Ok(stale_plan) = plan_res else {
        return;
    };
    assert_eq!(tbl.replug_volume(10), Ok(2));
    assert_eq!(
        tbl.commit_mount(&stale_plan, true),
        Err(KernelErrorCode::StalePolicyEpoch)
    );

    let fresh_res = tbl.preview_mount(
        "va",
        3,
        MountAccessMode::ReadOnly,
        MountLifetime::Session,
        session_a,
        DOMAIN_STORAGE,
    );
    assert!(fresh_res.is_ok());
    let Ok(fresh_plan) = fresh_res else {
        return;
    };
    assert!(tbl.commit_mount(&fresh_plan, true).is_ok());
    assert_eq!(tbl.active_mount_count(), 1);
    assert_eq!(tbl.teardown_session_mounts(session_b), 0);
    assert_eq!(tbl.teardown_session_mounts(session_a), 1);
    assert_eq!(tbl.active_mount_count(), 0);
}

// 10b. MemoryVolumeTable enforces per-write RW mount guard, plan digest stability, and format drain.
#[kani::proof]
#[kani::unwind(8)]
// ALLOW_REASON: Deterministic O(1) SHA-256 update stub isolates RW mount write-guard invariants; real FIPS 180-4 SHA-256 is verified by golden vectors.
#[kani::stub(os_abi::crypto::Sha256::update, stub_sha256_update)]
// ALLOW_REASON: Deterministic O(1) SHA-256 finalize stub pairs with stub_sha256_update for mount plan digest isolation.
#[kani::stub(os_abi::crypto::Sha256::finalize, stub_sha256_finalize)]
pub fn proof_mount_plan_digest_and_rw_write_guard() {
    let session_a: u32 = kani::any();
    let session_b: u32 = kani::any();
    kani::assume(session_a != 0 && session_b != 0 && session_a != session_b);

    let mut tbl = MemoryVolumeTable::<2, 2>::new();
    assert!(tbl.register_volume(10, 1, "va", false, false).is_ok());
    // Unmounted volume MUST fail closed on RW write guard.
    assert_eq!(
        tbl.verify_rw_mount_active(10, session_a),
        Err(KernelErrorCode::PermissionDenied)
    );

    // RO mount MUST fail closed on RW write guard.
    let Ok(ro_plan) = tbl.preview_mount(
        "va",
        1,
        MountAccessMode::ReadOnly,
        MountLifetime::Session,
        session_a,
        DOMAIN_STORAGE,
    ) else {
        assert!(false);
        return;
    };
    assert!(tbl.commit_mount(&ro_plan, false).is_ok());
    assert_eq!(
        tbl.verify_rw_mount_active(10, session_a),
        Err(KernelErrorCode::PermissionDenied)
    );

    // RW mount requires explicit approval and grants write guard strictly to owning session.
    let Ok(rw_plan) = tbl.preview_mount(
        "va",
        2,
        MountAccessMode::ReadWrite,
        MountLifetime::Session,
        session_a,
        DOMAIN_STORAGE,
    ) else {
        assert!(false);
        return;
    };
    assert_eq!(
        tbl.commit_mount(&rw_plan, false),
        Err(KernelErrorCode::ApprovalRequired)
    );
    let Ok(mref) = tbl.commit_mount(&rw_plan, true) else {
        assert!(false);
        return;
    };
    assert_eq!(
        tbl.verify_rw_mount_active(10, session_a),
        Ok(mref.resource_id)
    );
    assert_eq!(
        tbl.verify_rw_mount_active(10, session_b),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Explicit format bumps generation and drains all active mounts -> write guard fails closed.
    assert_eq!(tbl.bump_volume_after_format(10), Ok(2));
    assert_eq!(tbl.active_mount_count(), 0);
    assert_eq!(
        tbl.verify_rw_mount_active(10, session_a),
        Err(KernelErrorCode::PermissionDenied)
    );
}

// 10c. EffectReceiptFsm proves cancel NEVER overrides Applied or Unknown, Applied is strictly
//      absorbing, and create_key/instance_id/effect_key separation prevents receipt aliasing.
#[kani::proof]
#[kani::unwind(8)]
pub fn proof_cancel_never_overrides_applied_or_unknown_receipt() {
    let create_key: u64 = kani::any();
    let instance_id: u64 = kani::any();
    let effect_key: u64 = kani::any();
    let plan_digest: u64 = kani::any();
    let other_instance: u64 = kani::any();
    let branch: u8 = kani::any();
    kani::assume(
        create_key != 0
            && instance_id != 0
            && effect_key != 0
            && plan_digest != 0
            && other_instance != 0
            && other_instance != instance_id,
    );

    let keys = EffectKeyTriple {
        create_key,
        instance_id,
        effect_key,
    };
    let mut fsm = EffectReceiptFsm::ZERO;
    assert_eq!(fsm.register(keys, plan_digest), Ok(false));
    assert_eq!(fsm.register(keys, plan_digest), Ok(true));

    let diff_inst = EffectKeyTriple {
        instance_id: other_instance,
        ..keys
    };
    assert_eq!(
        fsm.register(diff_inst, plan_digest),
        Err(KernelErrorCode::InvalidRequest)
    );

    if branch == 0 {
        assert_eq!(fsm.request_cancel(), Ok(()));
        assert_eq!(fsm.state, EffectReceiptState::Cancelled);
        assert!(fsm.begin_commit().is_err());
        assert!(!fsm.may_blind_retry());
        return;
    }

    assert_eq!(fsm.begin_commit(), Ok(()));
    assert!(!fsm.may_blind_retry());
    assert_eq!(fsm.request_cancel(), Err(KernelErrorCode::InvalidRequest));
    assert_eq!(fsm.state, EffectReceiptState::Committing);

    if branch == 1 {
        assert_eq!(fsm.complete_applied(), Ok(()));
        assert_eq!(fsm.request_cancel(), Err(KernelErrorCode::InvalidRequest));
        assert_eq!(fsm.complete_failed(), Err(KernelErrorCode::InvalidRequest));
        assert_eq!(fsm.mark_unknown(), Err(KernelErrorCode::InvalidRequest));
        assert_eq!(fsm.state, EffectReceiptState::Applied);
        assert!(!fsm.may_blind_retry());
    } else if branch == 2 {
        assert_eq!(fsm.mark_unknown(), Ok(()));
        assert_eq!(fsm.request_cancel(), Err(KernelErrorCode::InvalidRequest));
        assert_eq!(fsm.state, EffectReceiptState::Unknown);
        assert!(!fsm.may_blind_retry());
        assert_eq!(
            fsm.reconcile_unknown(EffectReconcileOutcome::Applied),
            Ok(())
        );
        assert_eq!(fsm.state, EffectReceiptState::Applied);
        assert_eq!(fsm.request_cancel(), Err(KernelErrorCode::InvalidRequest));
    } else {
        assert_eq!(fsm.complete_failed(), Ok(()));
        assert!(fsm.may_blind_retry());
        assert_eq!(fsm.request_cancel(), Err(KernelErrorCode::InvalidRequest));
        assert_eq!(fsm.state, EffectReceiptState::Failed);
    }
}

// 10d. NVMe doorbell stride, SQE encoder, and IsolatedBlockDomain geometry update preserve
//      alignment, exact little-endian fields, and strict IOVA/LBA authorization bounds.
#[kani::proof]
#[kani::unwind(6)]
pub fn proof_nvme_doorbell_sqe_and_domain_geometry() {
    use os_abi::arch_port::IommuDomainId;
    use os_abi::device_abi::DriverClassId;
    use os_drv_block::nvme_spec::{
        NVME_MIN_DMA_BYTES, NVME_REG_DBL_BASE, encode_nvme_sqe, nvme_doorbell_off,
    };
    use os_drv_block::{DriverBlockIoReq, IsolatedBlockDomain};

    let qid: u16 = kani::any();
    let dstrd: u8 = kani::any();
    let opcode: u8 = kani::any();
    let cid: u16 = kani::any();
    let nsid: u32 = kani::any();
    let prp1: u64 = kani::any();
    let cdw10: u32 = kani::any();
    let cdw11: u32 = kani::any();
    let cdw12: u32 = kani::any();
    kani::assume(qid <= 16 && dstrd <= 4);

    let sq_db = nvme_doorbell_off(qid, false, dstrd);
    let cq_db = nvme_doorbell_off(qid, true, dstrd);
    assert!(sq_db >= NVME_REG_DBL_BASE);
    assert_eq!(cq_db, sq_db + (4usize << dstrd));

    let sqe = encode_nvme_sqe(opcode, cid, nsid, prp1, cdw10, cdw11, cdw12);
    assert_eq!(sqe[0], opcode);
    assert_eq!(u16::from_le_bytes([sqe[2], sqe[3]]), cid);
    assert_eq!(u32::from_le_bytes([sqe[4], sqe[5], sqe[6], sqe[7]]), nsid);
    assert_eq!(
        u64::from_le_bytes([
            sqe[24], sqe[25], sqe[26], sqe[27], sqe[28], sqe[29], sqe[30], sqe[31],
        ]),
        prp1
    );

    let sectors: u64 = kani::any();
    let lba: u64 = kani::any();
    kani::assume(sectors >= 2 && sectors <= 64);
    let Ok(mut dom) =
        IsolatedBlockDomain::<4>::new(DriverClassId::BLOCK, 1, IommuDomainId(1), 512, 1)
    else {
        assert!(false);
        return;
    };
    assert_eq!(
        dom.grant_dma_window(0x1000_0000, NVME_MIN_DMA_BYTES as u64, true),
        Ok(())
    );
    assert_eq!(dom.update_geometry(512, sectors), Ok(()));
    let req = DriverBlockIoReq {
        lba,
        block_count: 1,
        dma_iova: 0x1000_4000,
        len_bytes: 512,
        is_write: true,
        fua_flush: false,
    };
    if lba < sectors {
        assert!(dom.submit_block_io(&req).is_ok());
    } else {
        assert!(dom.submit_block_io(&req).is_err());
    }
}

// 10e. Asymmetric R1/R2 capacity accounting (`2*r2 + r1 == total_online`) and degraded-disk
//      `gen_epoch` stale detection + exact delta-resync monotonicity across arbitrary sizes.
#[kani::proof]
#[kani::unwind(4)]
pub fn proof_asymmetric_r1_r2_capacity_and_delta_resync() {
    use os_svc_storage::pool::{BlockMediaProfileId, NativeStoragePool};

    let c1: u8 = kani::any();
    let c2: u8 = kani::any();
    let c3: u8 = kani::any();
    let stale_gen: u8 = kani::any();
    let dirty_slot: u8 = kani::any();
    kani::assume(c1 >= 1 && c2 >= 1 && c3 >= 1 && stale_gen <= 1);
    let (b1, b2, b3) = (u64::from(c1), u64::from(c2), u64::from(c3));

    let mut pool: NativeStoragePool<3, 1, 1> = NativeStoragePool::with_pool_uuid(0x4D34_4200);
    assert_eq!(
        pool.attach_device(1, 10, BlockMediaProfileId::CONVENTIONAL, b1),
        Ok(())
    );
    assert_eq!(
        pool.attach_device(2, 20, BlockMediaProfileId::FDP_HINTED, b2),
        Ok(())
    );
    assert_eq!(
        pool.attach_device(3, 30, BlockMediaProfileId::CONVENTIONAL, b3),
        Ok(())
    );

    let cap = pool.capacity_summary();
    let total = b1 + b2 + b3;
    let max_d = b1.max(b2).max(b3);
    assert_eq!(cap.total_online_blocks, total);
    assert_eq!(cap.online_fault_domains, 3);
    assert_eq!(cap.r2_dual_capacity_blocks, (total / 2).min(total - max_d));
    assert_eq!(
        cap.r2_dual_capacity_blocks * 2 + cap.r1_single_capacity_blocks,
        total
    );

    assert_eq!(pool.offline_device(2), Ok(()));
    assert_eq!(pool.mark_offline_dirty_extent(2, dirty_slot), Ok(()));
    let Ok(rep) = pool.reconnect_device(2, u64::from(stale_gen)) else {
        assert!(false);
        return;
    };
    assert!(rep.stale_detected);
    assert_eq!(rep.resynced_extents, 1);
    assert_eq!(rep.new_gen_epoch, rep.previous_gen_epoch + 1);
}

// 10f. VirtIO-GPU 2D hardware cursor plane (64x64 RGBA8888 UPDATE_CURSOR / MOVE_CURSOR),
//      adaptive 60/120/144 Hz FramePacer, and 1000 Hz HID quiesce invariants.
#[kani::proof]
#[kani::unwind(6)]
pub fn proof_virtio_gpu_hw_cursor_adaptive_pacer_and_hid_quiesce() {
    use os_abi::gpudrv_shm::{VIRTIO_GPU_CMD_MOVE_CURSOR, VIRTIO_GPU_CMD_UPDATE_CURSOR};
    use os_drv_accel::VirtioGpu2dEncoder;
    use os_drv_input::{HighHzPointerPoller, XhciHidMouseDecoder};
    use os_svc_compositor::FramePacer;

    let x: u16 = kani::any();
    let y: u16 = kani::any();
    let hx: u16 = kani::any();
    let hy: u16 = kani::any();
    let hz: u16 = kani::any();
    kani::assume(hx < 64 && hy < 64);

    let mut gpu = VirtioGpu2dEncoder::new();
    // MOVE_CURSOR before UPDATE_CURSOR MUST fail closed.
    assert!(gpu.build_move_cursor(x, y).is_err());
    // Unaligned backing_phys MUST fail closed.
    assert!(gpu.build_update_cursor(1, x, y, hx, hy, 0x1001).is_err());
    let Ok(upd) = gpu.build_update_cursor(7, x, y, hx, hy, 0x2000_0000) else {
        assert!(false);
        return;
    };
    assert_eq!(upd.opcode, VIRTIO_GPU_CMD_UPDATE_CURSOR);
    assert_eq!(upd.rect_w, hx);
    assert_eq!(upd.rect_h, hy);
    let Ok(mv) = gpu.build_move_cursor(x.wrapping_add(1), y.wrapping_add(1)) else {
        assert!(false);
        return;
    };
    assert_eq!(mv.opcode, VIRTIO_GPU_CMD_MOVE_CURSOR);
    assert_eq!(mv.resource_id, 7);

    let mut pacer = FramePacer::new(16_667);
    if (30..=240).contains(&hz) {
        let Ok(period) = pacer.set_refresh_hz(hz) else {
            assert!(false);
            return;
        };
        assert!(period > 0 && period <= 33_333);
    } else {
        assert!(pacer.set_refresh_hz(hz).is_err());
    }

    // Quiesced HighHzPointerPoller MUST emit 0 events (fail-closed revocation).
    let mut poller = HighHzPointerPoller::new_1000hz();
    let mut mouse = XhciHidMouseDecoder::default();
    poller.quiesce();
    let mut out = [os_abi::pointer_abi::PointerEvent::default(); 2];
    let n = poller.ingest_xhci_burst(&mut mouse, &[[1, 5, 5, 0]], 1, &mut out);
    assert_eq!(n, 0);
}

// 11. KernelJobQuotaTree blocks child quota escalation, Ring 2 -> Ring 1 spawn, and depth > 4.
#[kani::proof]
#[kani::unwind(10)]
pub fn proof_job_quota_tree_anti_escalation_and_depth_cap() {
    let root_procs: u16 = kani::any();
    let over_procs: u16 = kani::any();
    kani::assume(root_procs >= 2 && root_procs <= 16 && over_procs > root_procs);

    let mut tree = KernelJobQuotaTree::<8>::new();
    let Ok(root) = tree.create_root_job(ProcessRealm::SystemDaemon, root_procs, 1024) else {
        return;
    };
    assert_eq!(
        tree.create_child_job(root, ProcessRealm::UserSession, over_procs, 512),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );
    let Ok(d1) = tree.create_child_job(root, ProcessRealm::UserSession, 2, 512) else {
        return;
    };
    assert_eq!(
        tree.create_child_job(d1, ProcessRealm::SystemDaemon, 1, 128),
        Err(KernelErrorCode::PermissionDenied)
    );
    let Ok(d2) = tree.create_child_job(d1, ProcessRealm::UserApplication, 2, 256) else {
        return;
    };
    let Ok(d3) = tree.create_child_job(d2, ProcessRealm::UserApplication, 2, 128) else {
        return;
    };
    let Ok(d4) = tree.create_child_job(d3, ProcessRealm::UserApplication, 2, 64) else {
        return;
    };
    assert_eq!(
        tree.create_child_job(d4, ProcessRealm::UserApplication, 1, 32),
        Err(KernelErrorCode::Overrun)
    );
}

// 12. KernelJobQuotaTree atomic ancestor charging leaves root untouched on over-quota and
//     iterative bitmap BFS kills the whole subtree cleanly.
#[kani::proof]
#[kani::unwind(10)]
pub fn proof_job_quota_tree_atomic_charge_and_bfs_subtree_kill() {
    let p1: u64 = kani::any();
    let p2: u64 = kani::any();
    kani::assume(p1 <= 50 && p2 > 50 - p1 && p2 <= 100);

    let mut tree = KernelJobQuotaTree::<8>::new();
    let Ok(root) = tree.create_root_job(ProcessRealm::SystemDaemon, 8, 100) else {
        return;
    };
    let Ok(mid) = tree.create_child_job(root, ProcessRealm::UserSession, 4, 60) else {
        return;
    };
    let Ok(leaf) = tree.create_child_job(mid, ProcessRealm::UserApplication, 2, 50) else {
        return;
    };
    assert_eq!(tree.charge_resources(leaf, 1, p1), Ok(()));
    assert_eq!(tree.inspect(root).map(|n| n.committed_pages), Some(p1));
    assert_eq!(
        tree.charge_resources(leaf, 0, p2),
        Err(KernelErrorCode::BudgetExhausted)
    );
    assert_eq!(tree.inspect(root).map(|n| n.committed_pages), Some(p1));

    let rep_res = tree.kill_job_subtree(mid);
    assert!(rep_res.is_ok());
    if let Ok(rep) = rep_res {
        assert_eq!(rep.killed_jobs, 2);
    }
    assert_eq!(
        tree.charge_resources(leaf, 1, 1),
        Err(KernelErrorCode::CapRetired)
    );
}

// 13. VmaRangeIndex<4> sorted O(log N) lookup & overlap check are 100% equivalent to linear scan.
#[kani::proof]
#[kani::unwind(8)]
pub fn proof_vma_range_index_matches_linear_reference() {
    let b0: u64 = kani::any();
    let b1: u64 = kani::any();
    let b2: u64 = kani::any();
    let q: u64 = kani::any();
    // 3 strictly disjoint page-aligned intervals inserted out of order.
    kani::assume(b0 >= 0x1000 && b0 < 0x10_0000);
    kani::assume(b1 >= b0 + 0x2000 && b1 < 0x20_0000);
    kani::assume(b2 >= b1 + 0x2000 && b2 < 0x30_0000);

    let ranges = [
        (b2, b2 + 0x1000, 3u16),
        (b0, b0 + 0x1000, 1u16),
        (b1, b1 + 0x1000, 2u16),
    ];
    let mut idx = VmaRangeIndex::<4>::new();
    let mut i = 0usize;
    while i < 3 {
        assert_eq!(idx.insert(1, ranges[i].0, ranges[i].1, ranges[i].2), Ok(()));
        i += 1;
    }
    // Overlapping insertion must be rejected.
    assert_eq!(
        idx.insert(1, b1 + 0x800, b1 + 0x1800, 9),
        Err(KernelErrorCode::ProviderConflict)
    );

    let mut linear: Option<u16> = None;
    let mut j = 0usize;
    while j < 3 {
        if q >= ranges[j].0 && q < ranges[j].1 {
            linear = Some(ranges[j].2);
        }
        j += 1;
    }
    assert_eq!(idx.find_containing(1, q), linear);
}

// 14. IpcLeaseTable prevents writable aliasing, rejects wrong borrower/OOB, and bulk-revokes cleanly.
#[kani::proof]
#[kani::unwind(8)]
pub fn proof_ipc_lease_table_no_writable_aliasing_and_bulk_revoke() {
    let mut leases = IpcLeaseTable::<4>::new();
    let rd = CallScopedLease {
        caller_domain_id: u32::from(DOMAIN_CONSOLE),
        caller_generation: 5,
        revocation_epoch: 1,
        base_vaddr: 0x8000_0000,
        len: 4096,
        flags: LEASE_FLAG_READ,
        reserved: 0,
        cap_slot: 1,
        cap_generation: 1,
    };
    let Ok(l1) = leases.grant_lease(2, DOMAIN_STORAGE, rd) else {
        return;
    };
    assert!(leases.grant_lease(2, DOMAIN_STORAGE, rd).is_ok());

    let mut wr = rd;
    wr.flags = LEASE_FLAG_READ | LEASE_FLAG_WRITE;
    assert_eq!(
        leases.grant_lease(2, DOMAIN_STORAGE, wr),
        Err(KernelErrorCode::ProviderConflict)
    );

    assert_eq!(
        leases.access_window(&LeaseAccessReq {
            lease_id: l1,
            borrower_domain_id: DOMAIN_GOV,
            caller_gen: 5,
            revocation_epoch: 1,
            offset: 0,
            sub_len: 64,
            write: false,
        }),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert!(
        leases
            .access_window(&LeaseAccessReq {
                lease_id: l1,
                borrower_domain_id: DOMAIN_STORAGE,
                caller_gen: 5,
                revocation_epoch: 1,
                offset: 4000,
                sub_len: 200,
                write: false,
            })
            .is_err()
    );
    assert_eq!(leases.revoke_by_caller(2, 5), 2);
    assert_eq!(leases.active_count(), 0);
}

// 15. SyscallRealmPolicy blocks ALL Ring 2 privilege-escalation syscalls, focus switch, and halt.
#[kani::proof]
#[kani::unwind(4)]
pub fn proof_syscall_realm_policy_blocks_ring2_escalation_and_halt() {
    let realm_raw: u8 = kani::any();
    kani::assume(realm_raw < 6);
    let Some(realm) = ProcessRealm::from_u8(realm_raw) else {
        return;
    };
    if realm.ring() == PrivilegeRing::UserSpace {
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(
                realm,
                ClosedSyscallOp::DriverGrantBind,
                None,
                false
            ),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(
                realm,
                ClosedSyscallOp::DriverDmaControl,
                None,
                false
            ),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(
                realm,
                ClosedSyscallOp::DeviceInventoryQuery,
                None,
                false,
            ),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(
                realm,
                ClosedSyscallOp::ServiceBindChannel,
                None,
                false,
            ),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(realm, ClosedSyscallOp::IrqAckWait, None, false),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(realm, ClosedSyscallOp::InputQueueOp, None, true),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            SyscallRealmPolicy::authorize_power_halt(realm),
            Err(KernelErrorCode::PermissionDenied)
        );
    } else if matches!(realm, ProcessRealm::GovernanceControl) {
        assert_eq!(SyscallRealmPolicy::authorize_power_halt(realm), Ok(()));
    } else if matches!(realm, ProcessRealm::SystemDaemon) {
        assert_eq!(
            SyscallRealmPolicy::authorize_power_halt(realm),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(
                realm,
                ClosedSyscallOp::ProcLifecycleOp,
                None,
                false
            ),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(
                realm,
                ClosedSyscallOp::ServiceBindChannel,
                None,
                false
            ),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(realm, ClosedSyscallOp::InputQueueOp, None, true),
            Err(KernelErrorCode::PermissionDenied)
        );
    }
}

// 16. PinnedChannelTable blocks Ring 2 brokers and rejects any PID/generation ABA mismatch.
#[kani::proof]
#[kani::unwind(8)]
pub fn proof_pinned_channel_table_blocks_ring2_broker_and_aba_mismatch() {
    let bad_gen: u32 = kani::any();
    kani::assume(bad_gen != 7);

    let mut chans = PinnedChannelTable::<4>::new();
    let spec = ChannelPinSpec {
        client_pid: 2,
        client_proc_gen: 7,
        client_domain_id: DOMAIN_CONSOLE,
        client_realm: ProcessRealm::UserSession,
        service_domain_id: DOMAIN_GOV,
        session_id: 11,
        session_rights_mask: 0x3,
        session_max_tier: 1,
        principal_kind: 1,
        focus_generation: 2,
    };
    assert_eq!(
        chans.pin_channel(ProcessRealm::UserSession, spec),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        chans.pin_channel(ProcessRealm::UserApplication, spec),
        Err(KernelErrorCode::PermissionDenied)
    );
    let Ok(cid) = chans.pin_channel(ProcessRealm::GovernanceControl, spec) else {
        return;
    };
    assert!(
        chans
            .authenticate_call(cid, 2, 7, ProcessRealm::UserSession)
            .is_ok()
    );
    assert_eq!(
        chans.authenticate_call(cid, 2, bad_gen, ProcessRealm::UserSession),
        Err(KernelErrorCode::IdentityMismatch)
    );
}

// 17. TerminalLifecycleAnchorTable enforces Ring 1 registration and atomic cascade teardown.
#[kani::proof]
#[kani::unwind(8)]
pub fn proof_terminal_lifecycle_anchor_teardown_cleans_channels_and_leases() {
    let mut chans = PinnedChannelTable::<4>::new();
    let mut leases = IpcLeaseTable::<4>::new();
    let mut anchors = TerminalLifecycleAnchorTable::<4>::new();

    let pin_spec = ChannelPinSpec {
        client_pid: 2,
        client_proc_gen: 7,
        client_domain_id: DOMAIN_CONSOLE,
        client_realm: ProcessRealm::UserSession,
        service_domain_id: DOMAIN_STORAGE,
        session_id: 55,
        session_rights_mask: 0x3,
        session_max_tier: 1,
        principal_kind: 1,
        focus_generation: 1,
    };
    let Ok(cid1) = chans.pin_channel(ProcessRealm::GovernanceControl, pin_spec) else {
        return;
    };
    assert!(
        chans
            .pin_channel(ProcessRealm::GovernanceControl, pin_spec)
            .is_ok()
    );

    let rd = CallScopedLease {
        caller_domain_id: u32::from(DOMAIN_CONSOLE),
        caller_generation: 7,
        revocation_epoch: 1,
        base_vaddr: 0x8000_0000,
        len: 4096,
        flags: LEASE_FLAG_READ,
        reserved: 0,
        cap_slot: 1,
        cap_generation: 1,
    };
    assert!(leases.grant_lease(2, DOMAIN_STORAGE, rd).is_ok());
    assert!(leases.grant_lease(2, DOMAIN_STORAGE, rd).is_ok());

    let anchor = TerminalLifecycleAnchor {
        pid: 2,
        domain_id: DOMAIN_CONSOLE,
        job_slot: 1,
        active: 0,
        realm: ProcessRealm::UserSession as u8,
        proc_gen: 7,
        session_id: 55,
        surface_cap_slot: 10,
        input_cap_slot: 11,
        bus_channel_id: cid1,
        stream_id: 1,
    };
    assert_eq!(
        anchors.register_anchor(ProcessRealm::UserSession, anchor),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert!(
        anchors
            .register_anchor(ProcessRealm::GovernanceControl, anchor)
            .is_ok()
    );

    assert!(
        anchors
            .teardown_terminal_anchor(2, 8, &mut chans, &mut leases)
            .is_err()
    );
    assert_eq!(chans.active_count(), 2);
    assert_eq!(leases.active_count(), 2);

    let td_res = anchors.teardown_terminal_anchor(2, 7, &mut chans, &mut leases);
    assert!(td_res.is_ok());
    if let Ok(td) = td_res {
        assert_eq!(td.channels_revoked, 2);
        assert_eq!(td.leases_revoked, 2);
    }
    assert_eq!(chans.active_count(), 0);
    assert_eq!(leases.active_count(), 0);
}

// 18. Ring1ApprovalChannel enforces entropy health, one-shot consumption, and exact power.halt binding.
#[kani::proof]
#[kani::unwind(36)]
// ALLOW_REASON: Injective action-digest stub isolates one-shot approval consumption and non-halt isolation invariants; real SHA-256 binding is verified by unit + Miri tests.
#[kani::stub(
    os_abi::native_bus::approval_action_sha256,
    stub_approval_action_sha256
)]
pub fn proof_ring1_approval_channel_one_shot_and_non_halt_isolation() {
    let mut ch = Ring1ApprovalChannel::<4>::new();
    let peer = AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: DOMAIN_CONSOLE,
        caller_realm: ProcessRealm::UserSession as u8,
        principal_kind: 1,
        session_max_tier: 2,
        reserved0: 0,
        caller_proc_gen: 1,
        session_id: 7,
        session_rights_mask: 0xFF,
        channel_id: 1,
        focus_generation: 3,
    };
    // Weak nonce MUST be rejected.
    let bad_spec = StageApprovalSpec {
        peer,
        domain_id: DOMAIN_STORAGE,
        operation_id: 0x0302,
        policy_epoch: 1,
        bound_uri_sha256: HEALTHY_DIGEST_A,
        bound_args_sha256: HEALTHY_DIGEST_B,
        bound_profile_sha256: HEALTHY_DIGEST_C,
        hw_nonce: [0x5Au8; 16],
        now_tick: 100,
        ttl_ticks: 500,
    };
    assert_eq!(
        ch.stage_t2_plan(bad_spec),
        Err(KernelErrorCode::EntropyUnavailable)
    );

    let ok_spec = StageApprovalSpec {
        hw_nonce: HEALTHY_NONCE,
        ..bad_spec
    };
    let Ok(intent) = ch.stage_t2_plan(ok_spec) else {
        return;
    };
    let resp = ElicitationRespondPayload {
        approval_id: intent.approval_id,
        policy_epoch: 1,
        session_badge: 7,
        decision: SVC_APPROVAL_DECISION_APPROVE,
        reserved0: [0; 7],
        bound_action_sha256: stub_approval_action_sha256(DOMAIN_STORAGE, 0x0302),
        bound_uri_sha256: HEALTHY_DIGEST_A,
        bound_args_sha256: HEALTHY_DIGEST_B,
        bound_profile_sha256: HEALTHY_DIGEST_C,
        nonce: HEALTHY_NONCE,
        crc32c: 0,
        reserved1: 0,
    };
    let Ok(permit) = ch.verify_and_consume(&resp, DOMAIN_STORAGE, 0x0302, 1, 150) else {
        return;
    };
    // Replay of consumed approval fails closed.
    assert_eq!(
        ch.verify_and_consume(&resp, DOMAIN_STORAGE, 0x0302, 1, 151),
        Err(KernelErrorCode::ApprovalConsumed)
    );
    // Non-halt T2 permit can NEVER authorize power.halt!
    assert_eq!(
        Ring1ApprovalChannel::<4>::verify_permit_binding(
            &permit,
            ProcessRealm::GovernanceControl,
            DOMAIN_CONSOLE,
            OP_CONSOLE_POWER_HALT,
        ),
        Err(KernelErrorCode::IdentityMismatch)
    );

    // Even a real power.halt permit fails closed if called from Ring 2 realm.
    let halt_spec = StageApprovalSpec {
        domain_id: DOMAIN_CONSOLE,
        operation_id: OP_CONSOLE_POWER_HALT,
        ..ok_spec
    };
    let Ok(h_intent) = ch.stage_t2_plan(halt_spec) else {
        return;
    };
    let h_resp = ElicitationRespondPayload {
        approval_id: h_intent.approval_id,
        bound_action_sha256: stub_approval_action_sha256(DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT),
        ..resp
    };
    let Ok(h_permit) =
        ch.verify_and_consume(&h_resp, DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT, 1, 160)
    else {
        return;
    };
    assert_eq!(
        Ring1ApprovalChannel::<4>::verify_permit_binding(
            &h_permit,
            ProcessRealm::UserSession,
            DOMAIN_CONSOLE,
            OP_CONSOLE_POWER_HALT,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        Ring1ApprovalChannel::<4>::verify_permit_binding(
            &h_permit,
            ProcessRealm::GovernanceControl,
            DOMAIN_CONSOLE,
            OP_CONSOLE_POWER_HALT,
        ),
        Ok(())
    );
}

// 19. DriverMatchTable rejects equal-priority cross-class rule conflict and CompositeBindTable
//     requires ALL declared parent devices before publishing a composite match.
#[kani::proof]
#[kani::unwind(10)]
// ALLOW_REASON: O(1) deterministic CRC32C stub isolates rule-conflict and composite-parent matching invariants; real Castagnoli CRC32C is verified by golden vectors.
#[kani::stub(os_abi::codec::crc32c_abi, stub_fast_crc32c)]
#[kani::stub(
    os_abi::codec::Crc32cHasher::write_u32_words,
    crate::stub_hasher_write_u32_words
)]
pub fn proof_composite_device_and_rule_conflict_rejection() {
    let mut rules = DriverMatchTable::<4>::new();
    let r_gpu = DriverMatchRule {
        rule_id: 1,
        bus_kind: BUS_KIND_PCIE_ECAM,
        class_id: DriverClassId::ACCEL.0,
        priority: 10,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
        vendor_id: 0x10DE,
        device_id: 0x2684,
        driver_image_hash_prefix: 0x1001,
        ..DriverMatchRule::empty()
    }
    .seal();
    let r_conflict = DriverMatchRule {
        rule_id: 2,
        bus_kind: BUS_KIND_PCIE_ECAM,
        class_id: DriverClassId::DISPLAY.0,
        priority: 10,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
        vendor_id: 0x10DE,
        device_id: 0x2684,
        driver_image_hash_prefix: 0x1002,
        ..DriverMatchRule::empty()
    }
    .seal();
    let r_pwr = DriverMatchRule {
        rule_id: 3,
        bus_kind: BUS_KIND_ACPI_PLATFORM,
        class_id: DriverClassId::FIRMWARE_PLATFORM.0,
        priority: 5,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
        class_code: 0x06,
        driver_image_hash_prefix: 0x1003,
        ..DriverMatchRule::empty()
    }
    .seal();
    assert!(rules.register_rule(r_gpu).is_ok());
    assert_eq!(
        rules.register_rule(r_conflict),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert!(rules.register_rule(r_pwr).is_ok());

    let mut comp = CompositeBindTable::<2>::new();
    let mut spec = CompositeDeviceSpec::empty();
    spec.composite_id = 42;
    spec.target_class_id = DriverClassId::ACCEL;
    spec.parent_count = 2;
    spec.parents[0] = CompositeParentReq {
        required_rule_id: 1,
        required_class_id: DriverClassId::ACCEL,
        required_bus_kind: BUS_KIND_PCIE_ECAM,
    };
    spec.parents[1] = CompositeParentReq {
        required_rule_id: 3,
        required_class_id: DriverClassId::FIRMWARE_PLATFORM,
        required_bus_kind: BUS_KIND_ACPI_PLATFORM,
    };
    assert!(comp.register_spec(spec).is_ok());

    let dev_gpu = DeviceDesc {
        device_uid: 100,
        bus_kind: BUS_KIND_PCIE_ECAM,
        vendor_id: 0x10DE,
        device_id: 0x2684,
        ..DeviceDesc::empty()
    }
    .seal();
    let dev_pwr = DeviceDesc {
        device_uid: 200,
        bus_kind: BUS_KIND_ACPI_PLATFORM,
        class_code: 0x06,
        ..DeviceDesc::empty()
    }
    .seal();
    let mut resolved = [ResolvedComposite {
        composite_id: 0,
        target_class_id: DriverClassId(0),
        parent_count: 0,
        parent_device_uids: [0; 4],
    }; 2];
    assert_eq!(comp.evaluate_ready(&[dev_gpu], &rules, &mut resolved), 0);
    assert_eq!(
        comp.evaluate_ready(&[dev_gpu, dev_pwr], &rules, &mut resolved),
        1
    );
    assert_eq!(resolved[0].composite_id, 42);
    assert_eq!(resolved[0].parent_device_uids[0], 100);
    assert_eq!(resolved[0].parent_device_uids[1], 200);
}

// 20. SystemProcManager::register_unit_in_realm accepts ONLY Ring 1 managed realms.
#[kani::proof]
#[kani::unwind(10)]
// ALLOW_REASON: O(1) deterministic CRC32C stub isolates ProcessRealm isolation invariant; real Castagnoli CRC32C is verified by unit + golden vectors.
#[kani::stub(os_abi::codec::crc32c_abi, stub_fast_crc32c)]
pub fn proof_system_procmgr_rejects_non_ring1_realms() {
    let realm_raw: u8 = kani::any();
    kani::assume(realm_raw < 6);
    let Some(realm) = ProcessRealm::from_u8(realm_raw) else {
        return;
    };
    let mut pm = SystemProcManager::<4>::new();
    let spawn_req = ProcSpawnRequest {
        unit_kind: ManagedUnitKind::SERVICE.0,
        unit_id: 10,
        domain_id: 20,
        service_id: 30,
        cspace_root_cap: 1,
        vspace_id: 20,
        page_table_root_phys: 0x20_0000,
        affinity_mask: 1,
        asid: 2,
        home_cpu: 0,
        prio: 5,
        placement_class: 1,
        policy_epoch: 1,
        ..ProcSpawnRequest::empty()
    }
    .seal();
    let spec = ManagedUnitSpec {
        unit_id: 10,
        unit_kind: ManagedUnitKind::SERVICE,
        domain_id: 20,
        service_id: 30,
        dep_mask: 0,
        heartbeat_timeout_ticks: 100,
        spec_fingerprint: 0xABCD,
        spawn_req,
        circuit_policy: CircuitBreakerPolicy::default(),
        default_channel: None,
    };
    let res = pm.register_unit_in_realm(realm, &spec);
    if realm.is_ring1_managed() {
        assert!(res.is_ok());
    } else {
        assert_eq!(res, Err(KernelErrorCode::PermissionDenied));
    }
}

// 21. Asymmetric 4 KiB SHM PTE domain matrix strictly denies Ring 2 Domain B access & Domain D writes.
#[kani::proof]
#[kani::unwind(20)]
pub fn proof_asymmetric_shm_domains_forbid_ring2_domain_b_and_domain_d_writes() {
    let page: u8 = kani::any();
    kani::assume(page < 16);
    let mut found = false;
    for d in CONSOLE_SHM_CONTROL_DOMAINS {
        if page >= d.page_offset && page < d.page_offset + d.page_count {
            found = true;
            // Domain B (Page 1): strictly UNMAPPED (`0`) for Ring 2, RW for Ring 1.
            if page == 1 {
                assert_eq!(d.ring2_perms, 0);
                assert_eq!(d.ring1_perms, KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
            }
            // Domain A (Page 0) & Domain C1 (Page 2): strictly RO for both Ring 1 and Ring 2.
            if page == 0 || page == 2 {
                assert_eq!(d.ring1_perms, KERN_PAGE_PERM_READ);
                assert_eq!(d.ring2_perms, KERN_PAGE_PERM_READ);
            }
            // Domain C3 (Page 4): Ring 1 RO, Ring 2 RW.
            if page == 4 {
                assert_eq!(d.ring1_perms, KERN_PAGE_PERM_READ);
                assert_eq!(d.ring2_perms, KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
            }
            // Domain D (Pages 5..15): Ring 1 RW, Ring 2 strictly RO (zero WRITE bit!).
            if page >= 5 {
                assert_eq!(d.ring1_perms, KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
                assert_eq!(d.ring2_perms, KERN_PAGE_PERM_READ);
                assert_eq!(d.ring2_perms & KERN_PAGE_PERM_WRITE, 0);
            }
        }
    }
    assert!(found);
}

// 22. BinaryLocalePackView strictly rejects ANSI ESC (0x1B), Unicode Bidi RLO (U+202E), and OOB lengths.
#[kani::proof]
#[kani::unwind(12)]
// ALLOW_REASON: O(1) deterministic CRC32C stub isolates locale bounds/control/Bidi validation; real CRC32C is verified by unit + golden vectors.
#[kani::stub(os_abi::codec::crc32c_update, stub_fast_crc32c_update)]
pub fn proof_binary_locale_pack_rejects_esc_bidi_and_oob() {
    let mut raw = [0u8; 64];
    let bad_byte: u8 = kani::any();
    kani::assume(bad_byte < 0x20 || bad_byte == 0x7F);
    let payload_esc = [b'A', bad_byte, b'B'];
    // Encode directly into raw header + 1 entry + 3-byte payload containing control/ESC.
    raw[0..4].copy_from_slice(&ABI_LOCALE_PACK_MAGIC.to_le_bytes());
    raw[4..6].copy_from_slice(&LOCALE_PACK_VERSION.to_le_bytes());
    raw[6..8].copy_from_slice(&1u16.to_le_bytes());
    raw[8..13].copy_from_slice(b"en-US");
    let total = 32usize + 12 + 3;
    raw[16..20].copy_from_slice(&(total as u32).to_le_bytes());
    raw[32..36].copy_from_slice(&1u32.to_le_bytes());
    raw[36..40].copy_from_slice(&44u32.to_le_bytes());
    raw[40..42].copy_from_slice(&3u16.to_le_bytes());
    raw[44..47].copy_from_slice(&payload_esc);
    let mut h = os_abi::codec::Crc32cHasher::new();
    h.write_bytes(&raw[..28]);
    h.write_bytes(&raw[32..total]);
    raw[28..32].copy_from_slice(&h.finish().to_le_bytes());
    assert!(BinaryLocalePackView::parse(&raw[..total]).is_err());

    // Valid ASCII entry roundtrips cleanly, while Bidi RLO injection is rejected by encoder.
    let mut ok_buf = [0u8; 64];
    let ok_len = encode_locale_pack_v1("en-US", &[(LocaleMessageId(1), "OK")], &mut ok_buf);
    assert!(ok_len.is_ok());
    if let Ok(n) = ok_len {
        let parsed = BinaryLocalePackView::parse(&ok_buf[..n]);
        assert!(parsed.is_ok());
    }
    let mut bidi_buf = [0u8; 64];
    assert!(
        encode_locale_pack_v1(
            "en-US",
            &[(LocaleMessageId(1), "x\u{202E}y")],
            &mut bidi_buf
        )
        .is_err()
    );
}

// 25. Stage P4: PackedCell clamps untrusted color slots and band-staged scrollbar clipping never panics/OOBs.
#[kani::proof]
#[kani::unwind(6)]
pub fn proof_band_packed_cell_and_scrollbar_bounds() {
    use os_abi::color_abi::{CLIENT_COLOR_COUNT, PAL_BG, PAL_FG};
    use os_abi::display_abi::{PackedCell, ScrollbarMetrics};
    use os_gfx_raster::rasterize_scrollbar_band;

    let glyph: u16 = kani::any();
    let fg: u8 = kani::any();
    let bg: u8 = kani::any();
    let attr: u8 = kani::any();
    let cell = PackedCell::new(glyph, fg, bg, attr);
    assert_eq!(cell.glyph(), glyph);
    assert!((cell.fg() as usize) < CLIENT_COLOR_COUNT);
    assert!((cell.bg() as usize) < CLIENT_COLOR_COUNT);
    if (fg as usize) >= CLIENT_COLOR_COUNT {
        assert_eq!(cell.fg(), PAL_FG);
    }
    if (bg as usize) >= CLIENT_COLOR_COUNT {
        assert_eq!(cell.bg(), PAL_BG);
    }

    let band_y0: u16 = kani::any();
    let track_y: u16 = kani::any();
    let thumb_y: u16 = kani::any();
    kani::assume(band_y0 <= 12 && track_y <= 12 && thumb_y <= 16);
    let sb = ScrollbarMetrics {
        track_x: 10,
        track_y,
        track_w: 4,
        track_h: 4,
        thumb_y,
        thumb_h: 2,
        active_scroll: kani::any(),
        visible: true,
    };
    let mut pixels = [0u32; 16 * 8];
    let rect = rasterize_scrollbar_band(
        sb,
        band_y0,
        8,
        16,
        16,
        16,
        0,
        os_gfx_raster::slate_dark_palette(),
        &mut pixels,
    );
    if let Some(r) = rect {
        assert!(r.y >= band_y0);
        assert!(u32::from(r.y) + u32::from(r.height) <= u32::from(band_y0) + 8);
    }
}

// 26. Stage P5: EEVDF bounded vlag & HierarchicalTimerWheel::next_expiry_tick exactness.
#[kani::proof]
#[kani::unwind(8)]
pub fn proof_eevdf_vlag_and_timer_next_expiry_bounds() {
    use os_tcb::sched::{EevdfRunQueue, HierarchicalTimerWheel, NICE_ZERO_IDX};

    let mut rq: EevdfRunQueue<4> = EevdfRunQueue::new();
    let exec_t: u64 = kani::any();
    kani::assume(exec_t >= 1 && exec_t <= 16);
    assert!(rq.enqueue(0, NICE_ZERO_IDX, 4, None).is_ok());
    assert!(rq.enqueue(1, NICE_ZERO_IDX, 4, None).is_ok());
    let picked = rq.pick_next();
    assert!(picked.is_some());
    assert!(
        rq.charge_execution(picked.unwrap_or((0, 0)).0, exec_t)
            .is_ok()
    );
    let blk = rq.block_current_preserve_lag();
    assert!(blk.is_some());
    if let Some((tcb, lag)) = blk {
        let max_lag = (4 * 1024) as i64;
        assert!(lag >= -max_lag && lag <= max_lag);
        assert!(rq.wake_enqueue_with_lag(tcb, NICE_ZERO_IDX, 4).is_ok());
    }

    let d1: u64 = kani::any();
    let d2: u64 = kani::any();
    kani::assume(d1 >= 10 && d1 <= 500 && d2 >= 10 && d2 <= 500);
    let mut wheel: HierarchicalTimerWheel<4> = HierarchicalTimerWheel::new(10);
    assert!(wheel.arm(1, d1, 1).is_ok());
    assert!(wheel.arm(1, d2, 2).is_ok());
    let expected = if d1 <= d2 { d1 } else { d2 };
    assert_eq!(wheel.next_expiry_tick(), Some(expected));
}

// 27. Stage V1/V3: Exact dirty-rect coalescer leaks 0 unrasterized pixels & PointerEvent bounds.
#[kani::proof]
#[kani::unwind(6)]
pub fn proof_exact_coalesce_zero_pixel_leak_and_pointer_event_bounds() {
    use os_abi::display_abi::DirtyRect;
    use os_abi::pointer_abi::{
        PTR_BTN_ALL, PTR_FLAG_ALL, PointerEvent, PointerEventKind, PointerSeatRole,
    };
    use os_gfx_raster::coalesce_dirty_rects_exact;

    let x0: u16 = kani::any();
    let y0: u16 = kani::any();
    let w0: u16 = kani::any();
    let h0: u16 = kani::any();
    let x1: u16 = kani::any();
    let y1: u16 = kani::any();
    let w1: u16 = kani::any();
    let h1: u16 = kani::any();
    kani::assume(x0 <= 128 && y0 <= 128 && w0 > 0 && w0 <= 64 && h0 > 0 && h0 <= 16);
    kani::assume(x1 <= 128 && y1 <= 128 && w1 > 0 && w1 <= 64 && h1 > 0 && h1 <= 16);
    let src = [
        DirtyRect {
            x: x0,
            y: y0,
            width: w0,
            height: h0,
        },
        DirtyRect {
            x: x1,
            y: y1,
            width: w1,
            height: h1,
        },
    ];
    let mut out = [DirtyRect::default(); 2];
    let (n, consumed) = coalesce_dirty_rects_exact(&src, &mut out);
    assert_eq!(consumed, 2);
    assert!(n >= 1 && n <= 2);
    // Exact-coverage invariant: total blitted pixel area NEVER exceeds sum of source areas!
    let src_area = u32::from(w0) * u32::from(h0) + u32::from(w1) * u32::from(h1);
    let mut out_area = 0u32;
    for r in out.iter().take(n) {
        out_area += u32::from(r.width) * u32::from(r.height);
    }
    assert_eq!(out_area, src_area);

    // PointerEvent validation fails closed on bad flags/buttons/uid=0.
    let flags: u8 = kani::any();
    let buttons: u8 = kani::any();
    let uid: u32 = kani::any();
    let pev = PointerEvent::new(
        PointerEventKind::Wheel,
        flags,
        uid,
        buttons,
        0,
        0,
        0,
        1,
        0,
        PointerSeatRole::Primary,
        1,
    );
    let ok = (flags & !PTR_FLAG_ALL) == 0 && (buttons & !PTR_BTN_ALL) == 0 && uid != 0;
    assert_eq!(pev.validate().is_ok(), ok);
}

// 28. Stage V4: Ring 0 DriverAuthorityTable enforces broker realm & all-bus device_uid exclusivity.
#[kani::proof]
#[kani::unwind(12)]
// ALLOW_REASON: O(1) deterministic CRC32C stubs isolate Ring 0 anti-bypass realm & uid uniqueness invariant.
#[kani::stub(os_abi::codec::crc32c_abi, stub_fast_crc32c)]
#[kani::stub(os_abi::codec::crc32c_const, stub_fast_crc32c)]
// ALLOW_REASON: O(1) deterministic CRC32C update stubs keep symbolic DriverGrantBundle seal bounded.
#[kani::stub(os_abi::codec::crc32c_update, stub_fast_crc32c_update)]
#[kani::stub(os_abi::codec::crc32c_update_const, stub_fast_crc32c_update)]
pub fn proof_driver_authority_non_pcie_uid_exclusivity_and_realm_gate() {
    use os_abi::cap_obj::rights_mask_allowed_for_kind;
    use os_abi::constants::{
        BUS_KIND_USB_XHCI_HID, KERN_CAP_FLAG_LIVE, KERN_OBJ_NOTIFICATION, KERN_OBJ_SHM_RING,
    };
    use os_abi::driver_grant::DriverGrantBundle;
    use os_tcb::cspace::{CapEntry, CapSpace};
    use os_tcb::objects::DriverAuthorityTable;

    let realm_raw: u8 = kani::any();
    kani::assume(realm_raw < 6);
    let Some(realm) = ProcessRealm::from_u8(realm_raw) else {
        return;
    };
    let make_cap = |cap_id: u32, kind: u16, owner: u32| CapEntry {
        cap_id,
        generation: 1,
        kind,
        owner_domain_id: owner,
        rights: rights_mask_allowed_for_kind(kind).unwrap_or(0),
        object_ref: u64::from(cap_id),
        badge: u64::from(cap_id),
        flags: KERN_CAP_FLAG_LIVE,
        parent_cap_id: 0,
        parent_generation: 0,
        revocation_epoch: 0,
        uri_sha256_prefix: 0,
    };
    let mut cs: CapSpace<4, 2> = CapSpace::new();
    let s1 = cs
        .install_root(make_cap(1, KERN_OBJ_SHM_RING, 10))
        .map_or(0, |c| c.cap_id);
    let n1 = cs
        .install_root(make_cap(2, KERN_OBJ_NOTIFICATION, 10))
        .map_or(0, |c| c.cap_id);
    let s2 = cs
        .install_root(make_cap(3, KERN_OBJ_SHM_RING, 20))
        .map_or(0, |c| c.cap_id);
    let n2 = cs
        .install_root(make_cap(4, KERN_OBJ_NOTIFICATION, 20))
        .map_or(0, |c| c.cap_id);
    let b1 = DriverGrantBundle {
        magic: 0,
        abi_version: 0,
        pcie_bdf: 0,
        driver_domain_id: 10,
        driver_generation: 1,
        acs_group_id: 0,
        irq_line: 0,
        bus_kind: BUS_KIND_USB_XHCI_HID,
        irq_signal_bit: 0,
        grant_flags: 0,
        mmio_bar_phys: 0,
        mmio_bar_len: 0,
        iommu_domain_id: 0,
        dma_budget_bytes: 0,
        bar_cap_slot: 0,
        bar_cap_gen: 0,
        irq_cap_slot: 0,
        irq_cap_gen: 0,
        iommu_cap_slot: 0,
        iommu_cap_gen: 0,
        shm_cap_slot: s1,
        notif_cap_slot: n1,
        reserved1: 0,
        bundle_crc32c: 0,
    }
    .new_sealed();
    let b2 = DriverGrantBundle {
        driver_domain_id: 20,
        shm_cap_slot: s2,
        notif_cap_slot: n2,
        ..b1
    }
    .new_sealed();

    let mut tbl: DriverAuthorityTable<2> = DriverAuthorityTable::new();
    let r1 = tbl.register_driver_admitted(realm, 0x301, 0xABCD, 1, &b1, 0, &cs, &[]);
    if matches!(
        realm,
        ProcessRealm::KernelCore | ProcessRealm::GovernanceControl
    ) {
        assert!(r1.is_ok());
        // Second driver attempting to claim identical non-PCIe `device_uid` MUST fail closed!
        let r2 = tbl.register_driver_admitted(realm, 0x301, 0x1234, 1, &b2, 1, &cs, &[]);
        assert_eq!(r2, Err(KernelErrorCode::ProviderConflict));
    } else {
        assert_eq!(r1, Err(KernelErrorCode::PermissionDenied));
    }
}

// 29. Stage W1/W3: Seamless viewport dock bounds & Ring 0 SurfaceLease L2 occluder clipping
// guarantee zero out-of-bounds Y coordinates and zero pixel overlap with Layer 2 approval cards.
#[kani::proof]
#[kani::unwind(6)]
pub fn proof_seamless_statusbar_and_surface_lease_zero_oob() {
    use os_abi::compositor_abi::{SurfaceLease, clip_rect_against_lease};
    use os_abi::display_abi::DirtyRect;
    use os_gfx_raster::viewport_row_y_bounds;

    let fb_w: u16 = kani::any();
    let fb_h: u16 = kani::any();
    kani::assume((640..=1920).contains(&fb_w));
    kani::assume((480..=1080).contains(&fb_h));
    let visible_rows: usize = kani::any();
    kani::assume((4..=66).contains(&visible_rows));
    let vis_row: usize = kani::any();
    kani::assume(vis_row < visible_rows);

    let (y0, y1, ty0) = viewport_row_y_bounds(
        vis_row,
        visible_rows,
        true,
        10,
        fb_h,
        os_abi::display_scale::ConsoleCellMetrics::SCALE_1X,
    );
    assert!(y0 <= y1 && y1 <= fb_h);
    if vis_row + 1 == visible_rows {
        assert_eq!(y1, fb_h);
        assert!(ty0 >= y0 && ty0 <= y1);
    }

    let ox: u16 = kani::any();
    let oy: u16 = kani::any();
    let ow: u16 = kani::any();
    let oh: u16 = kani::any();
    kani::assume(ox < fb_w && oy < fb_h && ow >= 1 && oh >= 1);
    kani::assume(u32::from(ox) + u32::from(ow) <= u32::from(fb_w));
    kani::assume(u32::from(oy) + u32::from(oh) <= u32::from(fb_h));
    let occ = DirtyRect {
        x: ox,
        y: oy,
        width: ow,
        height: oh,
    };
    let lease = SurfaceLease {
        surface_id: 1,
        owner_gen: 1,
        owner_pid: 2,
        z_tier: 0,
        occluder_count: 1,
        active: 1,
        sub_order: 0,
        reserved0: 0,
        clip_rect: DirtyRect {
            x: 0,
            y: 0,
            width: fb_w,
            height: fb_h,
        },
        occluders: [
            occ,
            DirtyRect::default(),
            DirtyRect::default(),
            DirtyRect::default(),
            DirtyRect::default(),
        ],
    };
    let mut out = [DirtyRect::default(); 4];
    let n = clip_rect_against_lease(
        &lease,
        fb_w,
        fb_h,
        DirtyRect {
            x: 0,
            y: 0,
            width: fb_w,
            height: fb_h,
        },
        &mut out,
    );
    let mut i = 0usize;
    while i < n {
        assert!(out[i].intersect(occ).is_empty());
        assert!(out[i].right() <= u32::from(fb_w));
        assert!(out[i].bottom() <= u32::from(fb_h));
        i += 1;
    }
}
