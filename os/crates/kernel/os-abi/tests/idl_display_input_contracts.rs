#![allow(clippy::panic_in_result_fn)]
//! Contract tests for `os-abi::idl`, `display_abi`, `input_abi`, and `CAP_RIGHTS_LUT` v2 extensions.

use os_abi::cap_obj::rights_mask_allowed_for_kind;
use os_abi::constants::{
    DOMAIN_STORAGE, IDL_CONTRACT_IDEMPOTENT, IDL_CONTRACT_SUPPORTS_PREVIEW, IDL_EFFECT_READ_ONLY,
    IDL_MSG_FLAG_REQUEST, IDL_PARAM_REQUIRED, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_READ,
    KERN_FB_BASE_VA, KERN_FB_FLAG_PAT_WC_MAPPED, KERN_OBJ_DEVICE, KERN_OBJ_DISPLAY_SURFACE,
    KERN_OBJ_INPUT_QUEUE, KERN_OBJ_KIND_MAX, KEY_ENTER, OP_STORAGE_POOL_INSPECT,
    SVC_TIER_T0_READ_ONLY, UI_INPUT_FLAG_PS2_LEGACY, UI_PIXEL_FMT_BGRX8888,
};
use os_abi::display_abi::{BootFramebufferDesc, DirtyRect, DisplaySurfaceGrant};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{
    IdlCell, IdlColumnDesc, IdlEffectMask, IdlFieldValue, IdlMessageHeader, IdlOpContract,
    IdlParamSpec, IdlPrimitiveType, IdlResultTable, IdlWireReader, IdlWireWriter, copy_fixed_ascii,
};
use os_abi::input_abi::{InputQueueGrant, KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::native_bus::{NativeCapRef, NativeOpKind};

#[test]
fn idl_contract_seals_and_rejects_unknown_critical_effects() {
    let (name, name_len) = copy_fixed_ascii::<48>("storage.pool.inspect");
    let (summary, summary_len) = copy_fixed_ascii::<64>("Inspect versioned storage pool status");
    let (p_name, p_len) =
        copy_fixed_ascii::<{ os_abi::constants::IDL_PARAM_NAME_BYTES }>("pool_id");
    let mut params = [IdlParamSpec::empty(); os_abi::constants::IDL_MAX_PARAMS];
    params[0] = IdlParamSpec {
        field_id: 1,
        prim_type: IdlPrimitiveType::U64,
        param_flags: IDL_PARAM_REQUIRED,
        cap_object_kind: 0,
        max_inline_len: 8,
        required_cap_rights: 0,
        min_val: 1,
        max_val: 64,
        default_val: 1,
        name: p_name,
        name_len: p_len,
        hints_off: 0,
        hints_len: 0,
    };
    let contract = IdlOpContract {
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_POOL_INSPECT,
        contract_version: 1,
        op_kind: NativeOpKind::Read,
        required_tier: SVC_TIER_T0_READ_ONLY,
        contract_flags: IDL_CONTRACT_SUPPORTS_PREVIEW | IDL_CONTRACT_IDEMPOTENT,
        effect_mask: IdlEffectMask(IDL_EFFECT_READ_ONLY),
        required_cap_rights: KERN_CAP_RIGHT_READ,
        required_cap_kind: KERN_OBJ_DEVICE,
        max_args_bytes: 256,
        max_reply_bytes: 512,
        return_schema_id: 1,
        param_count: 1,
        params,
        name,
        name_len,
        summary,
        summary_len,
        value_hints_pool: [0; os_abi::constants::IDL_VALUE_HINTS_POOL_BYTES],
        schema_sha256: [0; 32],
    }
    .sealed();
    assert!(contract.validate().is_ok());
    assert_ne!(contract.schema_fingerprint(), 0);

    // Unknown critical effect bit MUST fail closed.
    let mut bad_effect = contract;
    bad_effect.effect_mask = IdlEffectMask(1 << 31);
    bad_effect = bad_effect.sealed();
    assert_eq!(bad_effect.validate(), Err(KernelErrorCode::UnknownFlag));

    // Tampered contract without re-sealing fails digest check.
    let mut tampered = contract;
    tampered.max_args_bytes = 512;
    assert_eq!(tampered.validate(), Err(KernelErrorCode::InvalidCrc));
}

#[test]
fn idl_wire_roundtrip_separates_cap_handles_and_rejects_forgery() -> Result<(), KernelErrorCode> {
    let mut buf = [0u8; 256];
    let mut w = IdlWireWriter::new(&mut buf);
    let cap = NativeCapRef {
        slot: 7,
        generation: 3,
        rights_mask: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_INVOKE,
        object_kind: KERN_OBJ_DISPLAY_SURFACE,
    };
    w.write_scalar(1, IdlPrimitiveType::DurationSecs, 3600)?;
    w.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"pool0")?;
    w.write_cap_handle(3, cap)?;
    let payload_len = w.bytes_written();
    assert_eq!(payload_len % 8, 0);
    let handles: [NativeCapRef; 1] = [w.handles()[0]];

    let hdr = IdlMessageHeader {
        magic: 0,
        abi_version: 0,
        flags: IDL_MSG_FLAG_REQUEST,
        domain_id: DOMAIN_STORAGE,
        payload_len: payload_len as u16,
        operation_id: OP_STORAGE_POOL_INSPECT,
        schema_fingerprint: 0xDEAD_BEEF_CAFE_0001,
        handle_count: 1,
        depth: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let mut r = IdlWireReader::new(&hdr, &buf[..payload_len], &handles)?;
    assert_eq!(
        r.next_field()?.map(|f| f.value),
        Some(IdlFieldValue::DurationSecs(3600))
    );
    assert_eq!(
        r.next_field()?.map(|f| f.value),
        Some(IdlFieldValue::Utf8("pool0"))
    );
    assert_eq!(
        r.next_field()?.map(|f| f.value),
        Some(IdlFieldValue::CapHandle(cap))
    );
    assert_eq!(r.next_field()?, None);

    // Forged handle vector omission must fail closed.
    assert_eq!(
        IdlWireReader::new(&hdr, &buf[..payload_len], &[]).err(),
        Some(KernelErrorCode::InvalidTransfer)
    );
    Ok(())
}

#[test]
fn display_input_abi_and_result_table_contracts_hold() {
    assert!(rights_mask_allowed_for_kind(KERN_OBJ_DISPLAY_SURFACE).is_some());
    assert!(rights_mask_allowed_for_kind(KERN_OBJ_INPUT_QUEUE).is_some());
    assert!(rights_mask_allowed_for_kind(KERN_OBJ_KIND_MAX + 1).is_none());

    let fb = BootFramebufferDesc {
        magic: 0,
        abi_version: 0,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        flags: KERN_FB_FLAG_PAT_WC_MAPPED,
        reserved0: 0,
        width: 1024,
        height: 768,
        stride_pixels: 1024,
        phys_base: 0xE000_0000,
        virt_base: KERN_FB_BASE_VA,
        size_bytes: 1024 * 768 * 4,
        reserved1: 0,
        reserved2: 0,
        crc32c: 0,
    }
    .seal();
    assert!(fb.validate().is_ok());

    let clipped = DirtyRect {
        x: 1000,
        y: 750,
        width: 100,
        height: 50,
    }
    .clip(1024, 768);
    assert_eq!(
        clipped,
        DirtyRect {
            x: 1000,
            y: 750,
            width: 24,
            height: 18
        }
    );

    let grant = DisplaySurfaceGrant {
        magic: 0,
        abi_version: 0,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        owner_domain_id: 11,
        surface_cap_slot: 4,
        surface_cap_gen: 1,
        revocation_epoch: 1,
        width: 1024,
        height: 768,
        stride_pixels: 1024,
        flags: KERN_FB_FLAG_PAT_WC_MAPPED,
        reserved0: 0,
        fb_virt_base: KERN_FB_BASE_VA,
        fb_size_bytes: 1024 * 768 * 4,
        reserved1: 0,
        crc32c: 0,
    }
    .seal();
    assert!(grant.validate().is_ok());

    let kev = KeyEvent::new(
        KeyCode(KEY_ENTER),
        KeyAction::Press,
        KeyModifiers(0),
        b'\n' as u32,
        42,
        1000,
    );
    assert!(kev.validate().is_ok());

    let ig = InputQueueGrant {
        magic: 0,
        abi_version: 0,
        flags: UI_INPUT_FLAG_PS2_LEGACY,
        owner_domain_id: 12,
        queue_cap_slot: 5,
        queue_cap_gen: 1,
        revocation_epoch: 1,
        device_uid: 99,
        irq_line: 1,
        ring_capacity: 64,
        focus_generation: 42,
        reserved0: [0; 2],
        reserved1: 0,
        crc32c: 0,
    }
    .seal();
    assert!(ig.validate().is_ok());

    let mut tbl = IdlResultTable::new("SYSTEM STATUS");
    assert!(tbl.add_column(IdlColumnDesc::new("KEY", 12)).is_ok());
    assert!(tbl.add_column(IdlColumnDesc::new("VALUE", 12)).is_ok());
    assert!(
        tbl.push_row(&[IdlCell::text("PROCS"), IdlCell::U64(3)])
            .is_ok()
    );
    assert_eq!(tbl.row_count, 1);
    assert_eq!(
        tbl.row_slice(0).and_then(|row| row[0].as_text()),
        Some("PROCS")
    );
}
