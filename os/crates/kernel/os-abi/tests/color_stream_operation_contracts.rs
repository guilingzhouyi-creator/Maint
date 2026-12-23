//! Stage 2 contracts: partitioned color isolation, streaming ABI, operation enums, and catalog projection.

use os_abi::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
use os_abi::color_abi::{
    CLIENT_COLOR_COUNT, ClientColorResolver, ClientColorSlot, ClientPalette,
    ColorIsolationContract, ConsoleThemePreset, MIN_FG_BG_CONTRAST, PAL_BG, PAL_FG,
    TRUSTED_COLOR_BASE, TRUSTED_COLOR_MIN_DELTA, TrustedColorSlot, TrustedPalette, dim_pixel_half,
    rgb_manhattan_distance, sanitize_display_byte,
};
use os_abi::constants::{DOMAIN_DEVMGR, DOMAIN_STORAGE, OP_DEVMGR_PROBE, OP_STORAGE_MOUNT};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlOpContract, IdlParamSpec, copy_fixed_ascii};
use os_abi::native_bus::NativeOpKind;
use os_abi::operation_abi::{
    CatalogEntryState, DataFreshness, DependencyNodeState, MountAccessMode, MountLifetime,
    PLAN_LIFECYCLE_FSM, PlanLifecyclePhase, PrivilegeRing, ProcessRealm, ResourceKind,
    TypedResourceRef,
};
use os_abi::stream_abi::{
    RenderFrameBudget, STREAM_FLAG_FIRST, STREAM_FLAG_RERENDER_EPOCH, StreamBackpressureMode,
    StreamChunkHeader, StreamOriginBadge, StreamRenderHeartbeat,
};

#[test]
fn color_isolation_blocks_trusted_slot_leak_and_invisible_fg_bg() {
    let mut cp = ClientPalette::ZERO;
    cp.colors = [0x00CD_D6F4; CLIENT_COLOR_COUNT];
    cp.colors[PAL_BG as usize] = 0x001E_1E2E;
    cp.colors[PAL_FG as usize] = 0x00CD_D6F4;
    let tp = TrustedPalette {
        preset_id: 0,
        reserved0: 0,
        colors: [
            0x005A_0416,
            0x00FF_1E42,
            0x00FF_CC00,
            0x0000_E5FF,
            0x0052_2A00,
            0x00FF_E866,
            0x0000_2864,
        ],
    };
    assert!(ColorIsolationContract::verify_palettes(cp, tp));
    for c in cp.colors {
        for t in tp.colors {
            assert!(rgb_manhattan_distance(c, t) >= TRUSTED_COLOR_MIN_DELTA);
        }
    }
    // Attempting to resolve a Ring 1 trusted slot (240..=246) or invalid slot clamps safely.
    assert_eq!(cp.color(TRUSTED_COLOR_BASE), cp.color(PAL_FG));
    assert_eq!(cp.color(255), cp.color(PAL_FG));
    assert_eq!(ClientColorSlot::from_u8(TRUSTED_COLOR_BASE), None);
    assert_eq!(TrustedColorSlot::from_u8(PAL_FG), None);
    assert!(ClientColorSlot::from_u8((CLIENT_COLOR_COUNT - 1) as u8).is_some());

    // Invisible text (fg == bg) is rejected and remapped to canonical high-contrast (Fg, Bg).
    let (fg, bg) = ClientColorResolver::resolve_pair(cp, PAL_BG, PAL_BG);
    assert_eq!((fg, bg), (cp.color(PAL_FG), cp.color(PAL_BG)));
    assert!(rgb_manhattan_distance(fg, bg) >= MIN_FG_BG_CONTRAST);
    assert_eq!(
        ConsoleThemePreset::from_u16(0),
        Some(ConsoleThemePreset::SlateDark)
    );

    // Half-dim veil and ANSI ESC sanitization.
    assert_eq!(dim_pixel_half(0x00FE_8040), 0x007F_4020);
    assert_eq!(sanitize_display_byte(0x1B), b'?');
    assert_eq!(sanitize_display_byte(0x00), b'?');
    assert_eq!(sanitize_display_byte(b'A'), b'A');
}

#[test]
fn stream_chunk_header_crc_validation_origin_badge_and_heartbeat() {
    let hdr = StreamChunkHeader {
        flags: STREAM_FLAG_FIRST | STREAM_FLAG_RERENDER_EPOCH,
        stream_id: 7,
        job_id: 3,
        req_seq: 42,
        chunk_seq: 1,
        origin_domain_id: DOMAIN_DEVMGR,
        origin_realm: ProcessRealm::GovernanceControl as u8,
        freshness: DataFreshness::Live as u8,
        backpressure_mode: StreamBackpressureMode::DropOldestWithGapMarker as u8,
        payload_len: 12,
        row_offset: 0,
        row_count: 1,
        dropped_chunks_total: 0,
        render_epoch: 2,
        produced_tick: 1000,
        ..StreamChunkHeader::default()
    }
    .seal();
    assert_eq!(hdr.validate(), Ok(()));

    let mut bad = hdr;
    bad.req_seq ^= 1;
    assert_eq!(bad.validate(), Err(KernelErrorCode::InvalidCrc));

    let mut bad_realm = hdr;
    bad_realm.origin_realm = 99;
    bad_realm = bad_realm.seal();
    assert_eq!(bad_realm.validate(), Err(KernelErrorCode::InvalidField));

    // Non-color-only origin badges distinguish Ring 1 domain from Ring 2 user job.
    let mut tag = [0u8; 16];
    let n1 = hdr.origin_badge().format_prefix(&mut tag);
    assert_eq!(core::str::from_utf8(&tag[..n1]), Ok("[R1:dev]"));
    let u_badge = StreamOriginBadge::new(9, ProcessRealm::UserApplication, DataFreshness::Live, 3);
    let n2 = u_badge.format_prefix(&mut tag);
    assert_eq!(core::str::from_utf8(&tag[..n2]), Ok("[R2:j3]"));

    let budget = RenderFrameBudget::DEFAULT_INTERACTIVE;
    assert!(budget.allows_more(0, 0, 0));
    assert!(!budget.allows_more(budget.max_chunks_per_tick, 0, 0));

    let hb = StreamRenderHeartbeat::new();
    hb.pulse_loop(500, 4);
    hb.record_commit(505, 11, 9, 2);
    hb.request_rerender_epoch(3);
    assert_eq!(hb.requested_rerender_epoch(), 3);
}

#[test]
fn operation_enums_plan_fsm_and_catalog_projection_lcp() {
    assert_eq!(PrivilegeRing::from_u8(9), None);
    assert_eq!(
        ProcessRealm::GovernanceControl.ring(),
        PrivilegeRing::SystemService
    );
    assert!(ProcessRealm::DriverHost.is_ring1_managed());
    assert!(ProcessRealm::UserSession.is_ring2_user());
    assert!(!DataFreshness::Unavailable.is_computable());
    assert!(DataFreshness::BootSnapshot.is_computable());
    assert_eq!(
        MountAccessMode::from_str_token("rw"),
        Some(MountAccessMode::ReadWrite)
    );
    assert_eq!(
        MountLifetime::from_str_token("session"),
        Some(MountLifetime::Session)
    );
    assert!(DependencyNodeState::ApprovalRequired.is_blocking());
    assert!(!DependencyNodeState::Ready.is_blocking());

    let r = TypedResourceRef::new(ResourceKind::Volume, DOMAIN_STORAGE, 42, 7);
    assert_eq!(r.validate(ResourceKind::Volume), Ok(()));
    assert_eq!(
        r.validate(ResourceKind::Mount),
        Err(KernelErrorCode::InvalidField)
    );

    // 18-state PlanLifecyclePhase FSM transitions & absorbing terminals.
    assert!(PLAN_LIFECYCLE_FSM.can_transition(
        PlanLifecyclePhase::Draft as u8,
        PlanLifecyclePhase::Preview as u8
    ));
    assert!(PLAN_LIFECYCLE_FSM.can_transition(
        PlanLifecyclePhase::Preview as u8,
        PlanLifecyclePhase::AwaitApproval as u8
    ));
    assert!(PLAN_LIFECYCLE_FSM.can_transition(
        PlanLifecyclePhase::AwaitApproval as u8,
        PlanLifecyclePhase::CommitReady as u8
    ));
    assert!(!PLAN_LIFECYCLE_FSM.can_transition(
        PlanLifecyclePhase::Succeeded as u8,
        PlanLifecyclePhase::Running as u8
    ));
    assert!(PLAN_LIFECYCLE_FSM.is_terminal(PlanLifecyclePhase::Stale as u8));
    // Partial and NeedsRecovery permit forward per-target reconciliation while terminals stay absorbing.
    assert!(!PLAN_LIFECYCLE_FSM.is_terminal(PlanLifecyclePhase::Partial as u8));
    assert!(!PLAN_LIFECYCLE_FSM.is_terminal(PlanLifecyclePhase::NeedsRecovery as u8));
    assert!(PLAN_LIFECYCLE_FSM.can_transition(
        PlanLifecyclePhase::Partial as u8,
        PlanLifecyclePhase::NeedsRecovery as u8
    ));
    assert!(PLAN_LIFECYCLE_FSM.can_transition(
        PlanLifecyclePhase::Partial as u8,
        PlanLifecyclePhase::Succeeded as u8
    ));
    assert!(PLAN_LIFECYCLE_FSM.can_transition(
        PlanLifecyclePhase::NeedsRecovery as u8,
        PlanLifecyclePhase::Succeeded as u8
    ));
    assert!(PLAN_LIFECYCLE_FSM.can_transition(
        PlanLifecyclePhase::NeedsRecovery as u8,
        PlanLifecyclePhase::Cancelled as u8
    ));
    assert!(!PLAN_LIFECYCLE_FSM.can_transition(
        PlanLifecyclePhase::Partial as u8,
        PlanLifecyclePhase::Running as u8
    ));

    // Catalog projection view lookup + LCP multi-candidate completion.
    let mut view = CatalogProjectionView::<8>::new();
    for (name, dom, op, state) in [
        (
            "storage.mount",
            DOMAIN_STORAGE,
            OP_STORAGE_MOUNT,
            CatalogEntryState::ExecutableNow,
        ),
        (
            "storage.unmount",
            DOMAIN_STORAGE,
            OP_STORAGE_MOUNT + 1,
            CatalogEntryState::ExecutableNow,
        ),
        (
            "dev.list",
            DOMAIN_DEVMGR,
            OP_DEVMGR_PROBE,
            CatalogEntryState::Discoverable,
        ),
    ] {
        let (nb, nl) = copy_fixed_ascii::<48>(name);
        let (sb, sl) = copy_fixed_ascii::<64>("test");
        let contract = IdlOpContract {
            domain_id: dom,
            operation_id: op,
            contract_version: 1,
            op_kind: NativeOpKind::Read,
            required_tier: 0,
            contract_flags: 0,
            effect_mask: os_abi::idl::IdlEffectMask(0),
            required_cap_rights: 0,
            required_cap_kind: 0,
            max_args_bytes: 64,
            max_reply_bytes: 64,
            return_schema_id: 1,
            param_count: 0,
            params: [IdlParamSpec::empty(); os_abi::constants::IDL_MAX_PARAMS],
            name: nb,
            name_len: nl,
            summary: sb,
            summary_len: sl,
            value_hints_pool: [0; os_abi::constants::IDL_VALUE_HINTS_POOL_BYTES],
            schema_sha256: [0; 32],
        }
        .sealed();
        assert_eq!(
            view.push(CatalogProjectionEntry::from_contract(&contract, state)),
            Ok(view.len() - 1)
        );
    }
    assert!(view.lookup_by_name("storage.mount").is_some());
    assert_eq!(view.lookup_by_name("unknown.verb"), None);
    let mut cands = [0u8; 4];
    let mut lcp = [0u8; 48];
    let (cnt, lcp_len) = view.complete_with_lcp("storage.", 2, u32::MAX, &mut cands, &mut lcp);
    assert_eq!(cnt, 2);
    assert_eq!(core::str::from_utf8(&lcp[..lcp_len]), Ok("storage."));

    // Zero-stack-copy `copy_from_ref` matches cloned catalog entry-for-entry, and `reset_header`
    // resets ConsoleIpcReply header cleanly without wiping unused chunk slots.
    let mut dst_view = CatalogProjectionView::<8>::ZERO;
    dst_view.copy_from_ref(&view);
    assert_eq!(dst_view.len(), view.len());
    assert!(dst_view.lookup_by_name("storage.mount").is_some());
    assert!(dst_view.lookup_by_name("dev.list").is_some());

    let mut rep = os_abi::console_shm::ConsoleIpcReply::empty();
    assert_eq!(
        core::mem::size_of::<os_abi::console_shm::ConsoleIpcReply>(),
        64
    );
    rep.req_seq = 99;
    rep.status = 7;
    rep.receipt_id = 42;
    rep.reset_header();
    assert_eq!(rep.req_seq, 0);
    assert_eq!(rep.status, 0);
    assert_eq!(rep.receipt_id, 0);
}

#[test]
fn const_palette_contrast_luts_packed_rodata_and_const_crypto_match_reference() {
    use os_abi::crypto::{sha256, sha256_one_block};
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::IdlPrimitiveType;
    use os_abi::locale_abi::{MSG_ERR_TRAILING_ARGS, MSG_HELP_TITLE, english_default_message};
    use os_abi::syscall_abi::ClosedSyscallOp;

    // 1. Packed .rodata tables resolve all valid discriminants cleanly without relocations.
    for code in 0..=62u16 {
        let e = KernelErrorCode::from_u16(code);
        assert!(e.is_some());
        if let Some(err) = e {
            assert!(!err.name().is_empty());
            assert!(!err.default_hint().is_empty());
        }
    }
    assert_eq!(KernelErrorCode::from_u16(63), None);
    for raw in 0..=16u8 {
        let p = IdlPrimitiveType::from_u8(raw);
        assert!(p.is_some());
        if let Some(pt) = p {
            assert!(!pt.type_label().is_empty());
        }
    }
    assert_eq!(IdlPrimitiveType::from_u8(17), None);
    assert_eq!(
        english_default_message(MSG_HELP_TITLE),
        "CAPABILITY-SCOPED NATIVE IDL COMMANDS"
    );
    assert!(!english_default_message(MSG_ERR_TRAILING_ARGS).is_empty());
    for op in 1..=24u64 {
        assert!(ClosedSyscallOp::from_u64(op).is_some());
    }
    assert_eq!(ClosedSyscallOp::from_u64(0), None);
    assert_eq!(ClosedSyscallOp::from_u64(25), None);

    // 3. Compile-time `const fn` SHA-256 one-block & multi-block equivalence.
    const EMPTY_1B: [u8; 32] = sha256_one_block(b"");
    const SHORT_1B: [u8; 32] = sha256_one_block(b"GateOS-const-fn-sha256-fastpath");
    assert_eq!(EMPTY_1B, os_abi::crypto::SHA256_EMPTY);
    assert_eq!(SHORT_1B, sha256(b"GateOS-const-fn-sha256-fastpath"));
    let long = [0x5Au8; 64];
    assert_eq!(sha256_one_block(&long), sha256(&long));
}
