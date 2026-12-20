//! Offline dev-tier Native OS IDL multi-language generator & independent golden vector verifier
//! (C11 header, Python/TypeScript typed stubs, JSON Schema projection; NEVER deployed to Ring 0/1).

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use os_abi::constants::{
    ABI_IDL_MSG_MAGIC, ABI_VERSION, IDL_EFFECT_ALL, IDL_MSG_FLAG_REQUEST, KERN_CAP_RIGHT_READ,
    KERN_OBJ_DEVICE,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{
    IdlEffectMask, IdlFieldValue, IdlMessageHeaderV2, IdlOpContractV2, IdlPrimitiveType,
    IdlWireReader, IdlWireWriter,
};
use os_abi::native_bus::NativeCapRef;
use os_svc_bus::{IdlSchemaRegistry, register_core_domain_services};

fn collect_core_contracts() -> Result<Vec<IdlOpContractV2>, String> {
    let mut reg = IdlSchemaRegistry::<64>::new();
    register_core_domain_services(&mut reg)
        .map_err(|e| format!("failed to register core contracts: {e:?}"))?;
    let mut out = Vec::with_capacity(reg.count());
    reg.for_each_contract(|c| {
        out.push(*c);
        true
    });
    Ok(out)
}

/// Generate a C11 ABI header (`os_idl_abi.h`) with static size asserts and operation IDs.
pub fn emit_c_header(contracts: &[IdlOpContractV2]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "/* Auto-generated from os-svc-bus SSOT IDL contracts (ABI v{ABI_VERSION}) */"
    );
    let _ = writeln!(
        out,
        "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n"
    );
    let _ = writeln!(out, "#define OS_IDL_ABI_VERSION {ABI_VERSION}u");
    let _ = writeln!(out, "#define OS_IDL_MSG_MAGIC 0x{ABI_IDL_MSG_MAGIC:08X}u");
    let _ = writeln!(out, "#define OS_IDL_EFFECT_ALL 0x{IDL_EFFECT_ALL:08X}u\n");
    let _ = writeln!(
        out,
        "typedef struct __attribute__((aligned(8))) {{\n    uint32_t magic;\n    uint16_t abi_version;\n    uint16_t flags;\n    uint16_t domain_id;\n    uint16_t payload_len;\n    uint32_t operation_id;\n    uint64_t schema_fingerprint;\n    uint8_t handle_count;\n    uint8_t depth;\n    uint16_t reserved0;\n    uint32_t crc32c;\n}} OsIdlMessageHeaderV2;\n_Static_assert(sizeof(OsIdlMessageHeaderV2) == 32, \"IDL header must be 32B\");\n"
    );
    for c in contracts {
        let sym = c.name_str().replace('.', "_").to_ascii_uppercase();
        let _ = writeln!(
            out,
            "#define OS_IDL_OP_{sym} 0x{:04X}u /* dom={} fp=0x{:016X} eff=0x{:02X} */",
            c.operation_id,
            c.domain_id,
            c.schema_fingerprint(),
            c.effect_mask.bits()
        );
    }
    out
}

/// Generate a typed Python 3.12+ stub module directly from SSOT contracts.
pub fn emit_python_stub(contracts: &[IdlOpContractV2]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Auto-generated Native OS IDL Python SDK bindings (ABI v{ABI_VERSION})"
    );
    let _ = writeln!(out, "from dataclasses import dataclass\n");
    let _ = writeln!(out, "IDL_ABI_VERSION = {ABI_VERSION}");
    let _ = writeln!(out, "IDL_EFFECT_ALL = 0x{IDL_EFFECT_ALL:08X}\n");
    let _ = writeln!(out, "OPERATIONS = {{");
    for c in contracts {
        let _ = writeln!(
            out,
            "    {:?}: {{\"domain_id\": {}, \"op_id\": 0x{:04X}, \"tier\": {}, \"fingerprint\": 0x{:016X}, \"effects\": 0x{:02X}}},",
            c.name_str(),
            c.domain_id,
            c.operation_id,
            c.required_tier,
            c.schema_fingerprint(),
            c.effect_mask.bits()
        );
    }
    let _ = writeln!(out, "}}");
    out
}

/// Generate a TypeScript declaration & schema projection from SSOT contracts.
pub fn emit_typescript_stub(contracts: &[IdlOpContractV2]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Auto-generated Native OS IDL TypeScript bindings (ABI v{ABI_VERSION})"
    );
    let _ = writeln!(
        out,
        "export const OS_IDL_ABI_VERSION = {ABI_VERSION} as const;"
    );
    let _ = writeln!(out, "export const OS_IDL_OPERATIONS = {{");
    for c in contracts {
        let _ = writeln!(
            out,
            "  {:?}: {{ domainId: {}, operationId: 0x{:04X}, tier: {}, fingerprintHex: \"{:016x}\", effectMask: 0x{:02X} }},",
            c.name_str(),
            c.domain_id,
            c.operation_id,
            c.required_tier,
            c.schema_fingerprint(),
            c.effect_mask.bits()
        );
    }
    let _ = writeln!(out, "}} as const;");
    out
}

/// Independent golden positive/negative vector cross-validator (H1 #124: generator & verifier
/// independently assert schema integrity, unknown-effect fail-closed, handle & bounds invariants).
pub fn verify_golden_vectors() -> Result<usize, String> {
    let reg = IdlSchemaRegistry::<64>::with_builtins()
        .map_err(|e| format!("failed to build core registry: {e:?}"))?;
    let builtins = collect_core_contracts()?;
    let mut checks = 0usize;

    // 1. Every built-in contract must pass full structural + SHA-256 validation.
    for c in &builtins {
        c.validate()
            .map_err(|e| format!("contract {} failed validate: {e:?}", c.name_str()))?;
        checks += 1;
    }

    // 2. Positive roundtrip on `storage.cache.plan` (`--older-than 3600s --limit 65536B`).
    let plan = reg
        .lookup_by_name("storage.cache.plan")
        .ok_or_else(|| "missing storage.cache.plan".to_owned())?;
    let mut buf = [0u8; 128];
    let mut w = IdlWireWriter::new(&mut buf);
    w.write_scalar(1, IdlPrimitiveType::DurationSecs, 3600)
        .map_err(|e| format!("write f1: {e:?}"))?;
    w.write_scalar(2, IdlPrimitiveType::ByteSize, 65_536)
        .map_err(|e| format!("write f2: {e:?}"))?;
    let plen = w.bytes_written();
    let hdr = IdlMessageHeaderV2 {
        magic: 0,
        abi_version: 0,
        flags: IDL_MSG_FLAG_REQUEST,
        domain_id: plan.domain_id,
        payload_len: plen as u16,
        operation_id: plan.operation_id,
        schema_fingerprint: plan.schema_fingerprint(),
        handle_count: 0,
        depth: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let matched = reg
        .validate_wire_call(&hdr, &buf[..plen], &[])
        .map_err(|e| format!("positive vector rejected: {e:?}"))?;
    if matched.operation_id != plan.operation_id {
        return Err("operation_id mismatch".to_owned());
    }
    checks += 1;

    // 3. Negative vector A: stale schema fingerprint MUST fail closed.
    let mut stale_hdr = hdr;
    stale_hdr.schema_fingerprint ^= 1;
    stale_hdr = stale_hdr.seal();
    if reg.validate_wire_call(&stale_hdr, &buf[..plen], &[])
        != Err(KernelErrorCode::StalePolicyEpoch)
    {
        return Err("stale schema fingerprint was not rejected".to_owned());
    }
    checks += 1;

    // 4. Negative vector B: unknown critical effect bit MUST fail closed.
    let mut bad_eff = *plan;
    bad_eff.effect_mask = IdlEffectMask(1 << 30);
    bad_eff = bad_eff.sealed();
    if bad_eff.validate() != Err(KernelErrorCode::UnknownFlag) {
        return Err("unknown critical effect bit was not rejected".to_owned());
    }
    checks += 1;

    // 5. Negative vector C: out-of-range numeric parameter MUST fail closed (`limit = 1 < 4096`).
    let mut bad_buf = [0u8; 64];
    let mut bw = IdlWireWriter::new(&mut bad_buf);
    bw.write_scalar(2, IdlPrimitiveType::ByteSize, 1)
        .map_err(|e| format!("bad_buf write: {e:?}"))?;
    let blen = bw.bytes_written();
    let bhdr = IdlMessageHeaderV2 {
        payload_len: blen as u16,
        ..hdr
    }
    .seal();
    if reg.validate_wire_call(&bhdr, &bad_buf[..blen], &[]) != Err(KernelErrorCode::Overrun) {
        return Err("out-of-range ByteSize parameter was not rejected".to_owned());
    }
    checks += 1;

    // 6. Negative vector D: out-of-band handle count mismatch MUST fail closed.
    let mut hbuf = [0u8; 64];
    let mut hw = IdlWireWriter::new(&mut hbuf);
    let cap = NativeCapRef {
        slot: 3,
        generation: 1,
        rights_mask: KERN_CAP_RIGHT_READ,
        object_kind: KERN_OBJ_DEVICE,
    };
    hw.write_cap_handle(1, cap)
        .map_err(|e| format!("cap write: {e:?}"))?;
    let hlen = hw.bytes_written();
    let hhdr = IdlMessageHeaderV2 {
        payload_len: hlen as u16,
        handle_count: 1,
        ..hdr
    }
    .seal();
    let caps = [cap];
    let mut reader = IdlWireReader::new(&hhdr, &hbuf[..hlen], &caps)
        .map_err(|e| format!("valid handle read failed: {e:?}"))?;
    let field = reader
        .next_field()
        .map_err(|e| format!("next_field failed: {e:?}"))?;
    if !matches!(field.map(|f| f.value), Some(IdlFieldValue::CapHandle(c)) if c == cap) {
        return Err("handle value mismatch".to_owned());
    }
    if IdlWireReader::new(&hhdr, &hbuf[..hlen], &[]).is_ok() {
        return Err("missing out-of-band handle vector was not rejected".to_owned());
    }
    checks += 1;

    // 7. Cross-language emitters produce non-empty deterministic bindings covering all contracts.
    let c_hdr = emit_c_header(&builtins);
    let py = emit_python_stub(&builtins);
    let ts = emit_typescript_stub(&builtins);
    for c in &builtins {
        if !py.contains(c.name_str()) || !ts.contains(c.name_str()) {
            return Err(format!("emitter omitted contract {}", c.name_str()));
        }
    }
    if !c_hdr.contains("_Static_assert(sizeof(OsIdlMessageHeaderV2) == 32") {
        return Err("C header missing 32B static_assert".to_owned());
    }
    checks += 1;

    Ok(checks)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("verify-vectors");
    let builtins = match collect_core_contracts() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("os-idl-gen: FAIL: {e}");
            std::process::exit(1);
        }
    };
    match cmd {
        "emit-c" => print!("{}", emit_c_header(&builtins)),
        "emit-py" => print!("{}", emit_python_stub(&builtins)),
        "emit-ts" => print!("{}", emit_typescript_stub(&builtins)),
        "verify-vectors" => match verify_golden_vectors() {
            Ok(n) => {
                println!("os-idl-gen: PASS ({n} golden vectors & cross-language checks verified)")
            }
            Err(e) => {
                eprintln!("os-idl-gen: FAIL: {e}");
                std::process::exit(1);
            }
        },
        other => {
            eprintln!(
                "Unknown subcommand `{other}` (use emit-c | emit-py | emit-ts | verify-vectors)"
            );
            std::process::exit(2);
        }
    }
}
