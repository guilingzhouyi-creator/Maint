//! Integration contracts for standardized Ring 1 appearance ABI (`SET1`, `SurfaceAppearancePort`,
//! `OP_GOV_SETTINGS_APPEARANCE`, `OP_GOV_SETTINGS_UX`), T2 `PolicyLocked` enforcement, and
//! cache-line-aligned `SysdHotLoopState`.

use os_abi::appearance_abi::{
    BackdropMaterial, ConfigProvenance, CursorShapeKind, MotionProfile, SurfaceAppearanceSpec,
};
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::constants::{DOMAIN_GOV, OP_GOV_SETTINGS_APPEARANCE, OP_GOV_SETTINGS_UX};
use os_abi::display_abi::DirtyRect;
use os_abi::ports::{CompositorPartitionPort, SurfaceAppearancePort};
use os_sysd_bin::{SysdHotLoopState, SysdRuntimeState};

#[test]
fn sysd_routes_appearance_ux_and_enforces_t2_policy_locked_snapshot() {
    assert_eq!(core::mem::size_of::<SysdHotLoopState>(), 64);
    assert_eq!(core::mem::align_of::<SysdHotLoopState>(), 64);

    let mut state = SysdRuntimeState::ZERO;
    state.init_zeroed_runtime();
    assert!(state.init_default().is_ok());

    assert!(
        state
            .handler_routes
            .resolve(DOMAIN_GOV, OP_GOV_SETTINGS_APPEARANCE)
            .is_some(),
        "OP_GOV_SETTINGS_APPEARANCE must be routed in sysd handler registry"
    );
    assert!(
        state
            .handler_routes
            .resolve(DOMAIN_GOV, OP_GOV_SETTINGS_UX)
            .is_some(),
        "OP_GOV_SETTINGS_UX must be routed in sysd handler registry"
    );

    // Untouched compiled default must never report fake Persisted provenance.
    assert_eq!(
        state.config.provenance(false),
        ConfigProvenance::CompiledDefault
    );

    // Apply ObsidianGlass + Acrylic spec via SET1 and verify anti-fake-transparency guard.
    let spec = SurfaceAppearanceSpec {
        backdrop_material: BackdropMaterial::Acrylic as u8,
        opacity_permille: 850,
        cursor_shape: CursorShapeKind::Bar as u8,
        motion_profile: MotionProfile::Snappy as u8,
        ..SurfaceAppearanceSpec::DEFAULT_NEUTRAL
    };
    state.config.settings.set_appearance_spec(spec);
    state.config.settings.theme_preset_id = ConsoleThemePreset::ObsidianGlass as u8;
    state.config.settings = state.config.settings.seal();

    // Unpersisted in-memory mutation must stay EphemeralPreview until BLKDRV ACK or hydration.
    assert_eq!(
        state.config.provenance(false),
        ConfigProvenance::EphemeralPreview
    );
    let snap = state
        .partitions
        .effective_appearance(&state.config.settings);
    assert_eq!(snap.provenance, ConfigProvenance::EphemeralPreview);
    // Anti-fake-transparency: without a real backdrop sample, must degrade to Solid.
    assert_eq!(
        snap.effective_material(false, false),
        BackdropMaterial::Solid
    );
    // With intra-window backdrop + default band caps, Acrylic is active; cross-window stays Solid.
    assert_eq!(
        snap.effective_material(true, false),
        BackdropMaterial::Acrylic
    );
    assert_eq!(snap.effective_material(true, true), BackdropMaterial::Solid);

    // Entering Layer 2 T2 modal must force PolicyLocked and Solid degradation even with backdrop.
    let modal_rect = DirtyRect {
        x: 100,
        y: 100,
        width: 400,
        height: 240,
    };
    let _ = state
        .partitions
        .set_trusted_modal_exclusive(true, modal_rect);
    let snap_locked = state
        .partitions
        .effective_appearance(&state.config.settings);
    assert_eq!(snap_locked.provenance, ConfigProvenance::PolicyLocked);
    assert_eq!(
        snap_locked.effective_material(true, false),
        BackdropMaterial::Solid
    );
    assert_eq!(
        state.config.provenance(true),
        ConfigProvenance::PolicyLocked
    );

    // Releasing modal restores normal Acrylic material (still EphemeralPreview until writeback ACK).
    let _ = state
        .partitions
        .set_trusted_modal_exclusive(false, DirtyRect::ZERO);
    let snap_restored = state
        .partitions
        .effective_appearance(&state.config.settings);
    assert_eq!(snap_restored.provenance, ConfigProvenance::EphemeralPreview);
    assert_eq!(
        snap_restored.effective_material(true, false),
        BackdropMaterial::Acrylic
    );

    // Failed writeback keeps EphemeralPreview; ACK promotes to Persisted; next mutation drops back.
    let next = state.config.settings;
    let committed_ep = state.config.commit_mutation(&next, true).settings_epoch;
    let _ = state.config.take_dirty_persist();
    state.config.mark_persist_failed();
    assert_eq!(
        state.config.provenance(false),
        ConfigProvenance::EphemeralPreview
    );
    state.config.mark_persisted(committed_ep);
    assert_eq!(state.config.provenance(false), ConfigProvenance::Persisted);
    state.config.commit_mutation(&next, true);
    assert_eq!(
        state.config.provenance(false),
        ConfigProvenance::EphemeralPreview
    );
    let hydrated = state.config.settings;
    state.config.hydrate_persisted(hydrated);
    assert_eq!(state.config.provenance(false), ConfigProvenance::Persisted);

    // Two-generation interleave: gen A (persist=true) followed by gen B (persist=false) while
    // gen A's ACK is delayed -> ACK records gen A as persisted without dragging gen B to disk.
    let ep_a = state.config.commit_mutation(&next, true).settings_epoch;
    let ep_b = state.config.commit_mutation(&next, false).settings_epoch;
    assert_eq!(ep_b, ep_a + 1);
    assert!(state.config.take_dirty_persist());
    state.config.mark_persisted(ep_a);
    assert_eq!(state.config.persisted_epoch, ep_a);
    assert_eq!(state.config.settings.settings_epoch, ep_b);
    assert_eq!(
        state.config.provenance(false),
        ConfigProvenance::EphemeralPreview
    );
    assert!(!state.config.dirty_persist);
}

#[test]
fn settings_appearance_ux_cursor_reversibility_line_height_validation_and_c2_cancel_flag() {
    use os_abi::console_shm::{
        CONSOLE_IPC_FLAG_CANCEL_JOB, ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply,
    };
    use os_abi::constants::{
        DOMAIN_PROCMGR, DOMAIN_STORAGE, KERN_CAP_RIGHT_ALL, OP_GOV_SETTINGS_GET,
        OP_PROCMGR_SESSION_STATUS, OP_STORAGE_GROWTH_QUERY, SVC_TIER_MAX,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::fast_status::KernelFastStatusSnapshot;
    use os_abi::idl::{IdlCell, IdlPrimitiveType, IdlWireWriter};
    use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};
    use os_svc_storage::GrowthPurposeKind;

    let mut state = SysdRuntimeState::ZERO;
    state.init_zeroed_runtime();
    assert!(state.init_default().is_ok());
    assert!(
        state
            .registry
            .lookup_by_name("settings.appearance")
            .is_some()
    );
    assert!(state.registry.lookup_by_name("settings.ux").is_some());

    let peer = AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: 2,
        caller_realm: ProcessRealm::UserSession as u8,
        principal_kind: 1,
        session_max_tier: SVC_TIER_MAX,
        reserved0: 0,
        caller_proc_gen: 1,
        session_id: 1,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        channel_id: 1,
        focus_generation: 1,
    };
    let st = KernelFastStatusSnapshot::EMPTY;
    let call =
        |state: &mut SysdRuntimeState, seq: u32, dom: u16, op: u32, flags: u16, wire: &[u8]| {
            let fp = state
                .registry
                .lookup_by_id(dom, op)
                .map_or(0, |c| c.schema_fingerprint());
            let mut req = ConsoleIpcRequest {
                req_seq: seq,
                domain_id: dom,
                operation_id: op,
                request_flags: flags,
                schema_fingerprint: fp,
                wire_len: wire.len() as u16,
                ..ConsoleIpcRequest::empty()
            };
            req.wire_args[..wire.len()].copy_from_slice(wire);
            let mut typed = ConsoleTypedTableReply::empty();
            let mut reply = ConsoleIpcReply::empty();
            let ok = state.dispatch_request(
                &req,
                peer,
                st,
                u64::from(seq) * 10,
                &[],
                &mut typed,
                &mut reply,
            );
            (ok, typed, reply)
        };
    fn kv<'a>(tbl: &'a ConsoleTypedTableReply, k: &str) -> Option<&'a IdlCell> {
        let n = usize::from(tbl.table.row_count);
        for row in tbl.table.rows.iter().take(n) {
            if row[0].as_text() == Some(k) {
                return Some(&row[1]);
            }
        }
        None
    }

    // 1. Set appearance with `block-smooth` -> verify `settings.get` echoes readable labels.
    let mut buf = [0u8; 96];
    let mut w = IdlWireWriter::new(&mut buf);
    assert!(w.write_scalar(1, IdlPrimitiveType::U16, 880).is_ok());
    assert!(
        w.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"tinted")
            .is_ok()
    );
    assert!(w.write_scalar(3, IdlPrimitiveType::U8, 2).is_ok());
    assert!(w.write_scalar(4, IdlPrimitiveType::U8, 8).is_ok());
    assert!(
        w.write_bytes_field(5, IdlPrimitiveType::BoundedUtf8, b"block-smooth")
            .is_ok()
    );
    let len = w.bytes_written();
    assert!(
        call(
            &mut state,
            1,
            DOMAIN_GOV,
            OP_GOV_SETTINGS_APPEARANCE,
            0,
            &buf[..len]
        )
        .0
    );

    let (ok, tbl, _) = call(&mut state, 2, DOMAIN_GOV, OP_GOV_SETTINGS_GET, 0, &[]);
    assert!(ok);
    assert_eq!(
        kv(&tbl, "material").and_then(IdlCell::as_text),
        Some("tinted")
    );
    assert_eq!(
        kv(&tbl, "cursor").and_then(IdlCell::as_text),
        Some("block-smooth")
    );
    assert_eq!(kv(&tbl, "cursor_smooth"), Some(&IdlCell::Bool(true)));
    assert_eq!(kv(&tbl, "opacity"), Some(&IdlCell::U64(880)));
    assert_eq!(kv(&tbl, "blur"), Some(&IdlCell::U64(2)));
    assert_eq!(kv(&tbl, "corner_radius"), Some(&IdlCell::U64(8)));

    // 2. Reversibility: switch `--cursor bar` -> `cursor_smooth` MUST turn back off!
    let mut buf2 = [0u8; 48];
    let mut w2 = IdlWireWriter::new(&mut buf2);
    assert!(
        w2.write_bytes_field(5, IdlPrimitiveType::BoundedUtf8, b"bar")
            .is_ok()
    );
    let len2 = w2.bytes_written();
    assert!(
        call(
            &mut state,
            3,
            DOMAIN_GOV,
            OP_GOV_SETTINGS_APPEARANCE,
            0,
            &buf2[..len2]
        )
        .0
    );
    let (ok, tbl2, _) = call(&mut state, 4, DOMAIN_GOV, OP_GOV_SETTINGS_GET, 0, &[]);
    assert!(ok);
    assert_eq!(kv(&tbl2, "cursor").and_then(IdlCell::as_text), Some("bar"));
    assert_eq!(kv(&tbl2, "cursor_smooth"), Some(&IdlCell::Bool(false)));

    // 3. Fail-closed `line-height`: 1130 (non-multiple of 25) MUST return InvalidField; 1150 succeeds.
    let mut buf3 = [0u8; 48];
    let mut w3 = IdlWireWriter::new(&mut buf3);
    assert!(w3.write_scalar(2, IdlPrimitiveType::U16, 1130).is_ok());
    let len3 = w3.bytes_written();
    let (ok_bad, _, rep_bad) = call(
        &mut state,
        5,
        DOMAIN_GOV,
        OP_GOV_SETTINGS_UX,
        0,
        &buf3[..len3],
    );
    assert!(!ok_bad && rep_bad.status == KernelErrorCode::InvalidField.as_u16());

    let mut buf4 = [0u8; 48];
    let mut w4 = IdlWireWriter::new(&mut buf4);
    assert!(w4.write_scalar(2, IdlPrimitiveType::U16, 1150).is_ok());
    assert!(
        w4.write_bytes_field(5, IdlPrimitiveType::BoundedUtf8, b"gentle")
            .is_ok()
    );
    let len4 = w4.bytes_written();
    assert!(
        call(
            &mut state,
            6,
            DOMAIN_GOV,
            OP_GOV_SETTINGS_UX,
            0,
            &buf4[..len4]
        )
        .0
    );
    let (ok, tbl4, _) = call(&mut state, 7, DOMAIN_GOV, OP_GOV_SETTINGS_GET, 0, &[]);
    assert!(ok);
    assert_eq!(kv(&tbl4, "line_height"), Some(&IdlCell::U64(1150)));
    assert_eq!(
        kv(&tbl4, "motion").and_then(IdlCell::as_text),
        Some("gentle")
    );

    // 4. C2 regression: CONSOLE_IPC_FLAG_CANCEL_JOB (1<<2) must be handled as cancel, NOT preview.
    let (_, _, rep_c) = call(
        &mut state,
        8,
        DOMAIN_GOV,
        OP_GOV_SETTINGS_GET,
        CONSOLE_IPC_FLAG_CANCEL_JOB,
        &[],
    );
    assert_ne!(rep_c.status, 0);

    // 5. Real activation lease & growth ledger telemetry.
    assert!(
        state
            .activation
            .activate_spawned_client(2, 9, 1, 1, KERN_CAP_RIGHT_ALL, 100)
    );
    let (ok, sess_tbl, _) = call(
        &mut state,
        9,
        DOMAIN_PROCMGR,
        OP_PROCMGR_SESSION_STATUS,
        0,
        &[],
    );
    assert!(ok);
    assert_eq!(kv(&sess_tbl, "act_insts"), Some(&IdlCell::U64(1)));
    assert_eq!(kv(&sess_tbl, "act_leases"), Some(&IdlCell::U64(1)));
    assert_eq!(
        state.activation.release_and_reap_by_owner_gen(9, 0, true),
        1
    );

    state.storage.growth_ledger.record_io(
        u32::from(DOMAIN_STORAGE),
        GrowthPurposeKind::SettingsPersist,
        64,
        0,
        0,
    );
    let (ok, g_tbl, _) = call(
        &mut state,
        10,
        DOMAIN_STORAGE,
        OP_STORAGE_GROWTH_QUERY,
        0,
        &[],
    );
    assert!(ok && g_tbl.table.row_count >= 2);
    assert_eq!(g_tbl.table.rows[0][1].as_text(), Some("settings-set1"));
}
