//! M3-C contract tests:
//! 1. 4-state `EffectReceiptFsm` (`Ready -> Committing -> {Applied, Failed, Unknown}` + `Cancelled`,
//!    `create_key`/`instance_id`/`effect_key` separation, cancel NEVER overrides `Applied`/`Unknown`).
//! 2. 4-combination `(OldProvider, NewProvider) x (OldConsumer, NewConsumer)` cross-client
//!    IDL schema & TLV wire compatibility matrix.

use os_abi::constants::{
    IDL_CONTRACT_IDEMPOTENT, IDL_EFFECT_READ_ONLY, IDL_MAX_PARAMS, KERN_CAP_RIGHT_READ,
    KERN_OBJ_DEVICE, SVC_TIER_T0_READ_ONLY,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{
    IdlEffectMask, IdlFieldValue, IdlOpContract, IdlParamSpec, IdlPrimitiveType, IdlWireReader,
    IdlWireWriter, copy_fixed_ascii,
};
use os_abi::native_bus::NativeOpKind;
use os_svc_bus::{
    EffectKeyTriple, EffectReceiptFsm, EffectReceiptState, EffectReconcileOutcome,
    IdlSchemaRegistry,
};

fn build_contract(
    domain_id: u16,
    op_id: u32,
    ver: u16,
    verb: &str,
    with_optional_v2_param: bool,
) -> IdlOpContract {
    let (name, name_len) = copy_fixed_ascii::<48>(verb);
    let (summary, summary_len) = copy_fixed_ascii::<64>("Cross-client compat contract");
    let mut params = [IdlParamSpec::empty(); IDL_MAX_PARAMS];
    let (p1_n, p1_l) = copy_fixed_ascii::<16>("target");
    params[0] = IdlParamSpec {
        field_id: 1,
        prim_type: IdlPrimitiveType::U64,
        param_flags: 1,
        cap_object_kind: 0,
        max_inline_len: 8,
        required_cap_rights: 0,
        min_val: 0,
        max_val: u64::MAX,
        default_val: 0,
        name: p1_n,
        name_len: p1_l,
        hints_off: 0,
        hints_len: 0,
    };
    let mut param_count = 1u8;
    if with_optional_v2_param {
        let (p2_n, p2_l) = copy_fixed_ascii::<16>("trace_tag");
        params[1] = IdlParamSpec {
            field_id: 2,
            prim_type: IdlPrimitiveType::BoundedUtf8,
            param_flags: 0,
            cap_object_kind: 0,
            max_inline_len: 32,
            required_cap_rights: 0,
            min_val: 0,
            max_val: 0,
            default_val: 0,
            name: p2_n,
            name_len: p2_l,
            hints_off: 0,
            hints_len: 0,
        };
        param_count = 2;
    }
    IdlOpContract {
        domain_id,
        operation_id: op_id,
        contract_version: ver,
        op_kind: NativeOpKind::Read,
        required_tier: SVC_TIER_T0_READ_ONLY,
        contract_flags: IDL_CONTRACT_IDEMPOTENT,
        effect_mask: IdlEffectMask(IDL_EFFECT_READ_ONLY),
        required_cap_rights: KERN_CAP_RIGHT_READ,
        required_cap_kind: KERN_OBJ_DEVICE,
        max_args_bytes: 128,
        max_reply_bytes: 256,
        return_schema_id: 1,
        param_count,
        params,
        name,
        name_len,
        summary,
        summary_len,
        value_hints_pool: [0; os_abi::constants::IDL_VALUE_HINTS_POOL_BYTES],
        schema_sha256: [0; 32],
    }
    .sealed()
}

fn decode_v1_target_only(wire: &[u8]) -> Result<u64, KernelErrorCode> {
    let mut r = IdlWireReader::from_verified_payload(wire);
    let mut found = None;
    while let Some(f) = r.next_field()? {
        if f.field_id == 1
            && let IdlFieldValue::U64(v) = f.value
        {
            found = Some(v);
        }
        // Old consumer safely ignores unknown additive optional fields (`fid > 1`).
    }
    found.ok_or(KernelErrorCode::InvalidField)
}

fn decode_v2_target_and_opt_tag(wire: &[u8]) -> Result<(u64, Option<String>), KernelErrorCode> {
    let mut r = IdlWireReader::from_verified_payload(wire);
    let mut target = None;
    let mut tag = None;
    while let Some(f) = r.next_field()? {
        match (f.field_id, f.value) {
            (1, IdlFieldValue::U64(v)) => target = Some(v),
            (2, IdlFieldValue::Utf8(s)) => tag = Some(s.to_owned()),
            _ => {}
        }
    }
    Ok((target.ok_or(KernelErrorCode::InvalidField)?, tag))
}

#[test]
fn effect_receipt_fsm_separates_three_keys_and_blocks_cancel_after_commit() {
    let k1 = EffectKeyTriple {
        create_key: 1001,
        instance_id: 7,
        effect_key: 55,
    };
    let mut fsm = EffectReceiptFsm::ZERO;
    assert_eq!(fsm.register(k1, 0xCAFE_BABE), Ok(false));
    assert_eq!(fsm.register(k1, 0xCAFE_BABE), Ok(true));

    // Reusing create_key with altered instance_id or effect_key fails closed.
    assert_eq!(
        fsm.register(
            EffectKeyTriple {
                instance_id: 8,
                ..k1
            },
            0xCAFE_BABE
        ),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert_eq!(
        fsm.register(
            EffectKeyTriple {
                effect_key: 56,
                ..k1
            },
            0xCAFE_BABE
        ),
        Err(KernelErrorCode::InvalidRequest)
    );

    // Committing -> Unknown -> cancel rejected -> explicit reconciliation -> Applied (absorbing).
    assert_eq!(fsm.begin_commit(), Ok(()));
    assert_eq!(fsm.request_cancel(), Err(KernelErrorCode::InvalidRequest));
    assert_eq!(fsm.mark_unknown(), Ok(()));
    assert!(!fsm.may_blind_retry());
    assert_eq!(fsm.request_cancel(), Err(KernelErrorCode::InvalidRequest));
    assert_eq!(fsm.state, EffectReceiptState::Unknown);
    assert_eq!(
        fsm.reconcile_unknown(EffectReconcileOutcome::Applied),
        Ok(())
    );
    assert_eq!(fsm.state, EffectReceiptState::Applied);
    assert_eq!(fsm.request_cancel(), Err(KernelErrorCode::InvalidRequest));
    assert_eq!(fsm.cancel_rejected_count, 3);

    // Pre-commit Ready -> Cancelled succeeds cleanly and blocks subsequent commit.
    let mut pre = EffectReceiptFsm::ZERO;
    assert_eq!(pre.register(k1, 0x1234), Ok(false));
    assert_eq!(pre.request_cancel(), Ok(()));
    assert_eq!(pre.state, EffectReceiptState::Cancelled);
    assert_eq!(pre.begin_commit(), Err(KernelErrorCode::InvalidRequest));
}

#[test]
fn four_combination_provider_consumer_compat_matrix_enforces_schema_and_tlv_contracts() {
    // Provider v1 (OldProvider): exposes `compat.stat` v1 with required `fid=1` only.
    let mut old_prov = IdlSchemaRegistry::<16>::new();
    let c_v1 = build_contract(77, 0x7701, 1, "compat.stat", false);
    assert!(old_prov.register(c_v1).is_ok());

    // Provider v2 (NewProvider): upgrades `compat.stat` to v2 (additive optional `fid=2`)
    // and registers a new verb `compat.probe`.
    let mut new_prov = IdlSchemaRegistry::<16>::new();
    let c_v2 = build_contract(77, 0x7701, 2, "compat.stat", true);
    let c_new_verb = build_contract(77, 0x7702, 1, "compat.probe", true);
    assert!(new_prov.register(c_v2).is_ok());
    assert!(new_prov.register(c_new_verb).is_ok());
    assert_ne!(c_v1.schema_fingerprint(), c_v2.schema_fingerprint());

    let mut wire_v1 = [0u8; 64];
    let n_v1 = {
        let mut w = IdlWireWriter::new(&mut wire_v1);
        assert!(w.write_scalar(1, IdlPrimitiveType::U64, 42).is_ok());
        w.bytes_written()
    };
    let mut wire_v2 = [0u8; 64];
    let n_v2 = {
        let mut w = IdlWireWriter::new(&mut wire_v2);
        assert!(w.write_scalar(1, IdlPrimitiveType::U64, 99).is_ok());
        assert!(
            w.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"m3c-ok")
                .is_ok()
        );
        w.bytes_written()
    };

    // 1. OldProvider x OldConsumer: v1 fingerprint & v1 TLV match cleanly.
    let old_opt = old_prov.lookup_by_name("compat.stat");
    assert!(old_opt.is_some(), "old provider must expose compat.stat");
    let Some(old_c) = old_opt else {
        return;
    };
    assert_eq!(old_c.schema_fingerprint(), c_v1.schema_fingerprint());
    assert_eq!(decode_v1_target_only(&wire_v1[..n_v1]), Ok(42));

    // 2. NewProvider x OldConsumer:
    //    - Old consumer using stale v1 fingerprint detects mismatch and must refresh schema.
    //    - Old consumer decoding v2 wire payload safely ignores additive optional `fid=2`.
    let new_opt = new_prov.lookup_by_name("compat.stat");
    assert!(new_opt.is_some(), "new provider must expose compat.stat");
    let Some(new_c) = new_opt else {
        return;
    };
    assert_ne!(new_c.schema_fingerprint(), c_v1.schema_fingerprint());
    assert_eq!(decode_v1_target_only(&wire_v2[..n_v2]), Ok(99));

    // 3. OldProvider x NewConsumer:
    //    - New consumer probing new verb `compat.probe` gets `None` (fails closed, no fabrication).
    //    - New consumer decoding v1 wire payload gets `None` for optional `fid=2`.
    assert!(old_prov.lookup_by_name("compat.probe").is_none());
    assert_eq!(
        decode_v2_target_and_opt_tag(&wire_v1[..n_v1]),
        Ok((42, None))
    );

    // 4. NewProvider x NewConsumer:
    //    - Both `compat.stat` v2 and `compat.probe` resolve with exact v2 fingerprint & optional tag.
    assert!(new_prov.lookup_by_name("compat.probe").is_some());
    assert_eq!(
        decode_v2_target_and_opt_tag(&wire_v2[..n_v2]),
        Ok((99, Some("m3c-ok".to_owned())))
    );
}
