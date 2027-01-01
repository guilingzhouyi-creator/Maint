//! Offline dev-tier Native OS IDL multi-language generator & independent golden vector verifier
//! (C11 header, Python/TypeScript typed stubs, JSON Schema projection; NEVER deployed to Ring 0/1).

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use os_abi::constants::{
    ABI_IDL_MSG_MAGIC, ABI_VERSION, IDL_EFFECT_ALL, IDL_MSG_FLAG_REQUEST, IDL_PARAM_HAS_BOUNDS,
    IDL_PARAM_REQUIRED, KERN_CAP_RIGHT_READ, KERN_OBJ_DEVICE,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{
    IdlEffectMask, IdlFieldValue, IdlMessageHeader, IdlOpContract, IdlPrimitiveType, IdlWireReader,
    IdlWireWriter,
};
use os_abi::native_bus::NativeCapRef;
use os_svc_bus::{IdlSchemaRegistry, register_core_domain_services};

fn collect_core_contracts() -> Result<Vec<IdlOpContract>, String> {
    let mut reg = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::new();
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
pub fn emit_c_header(contracts: &[IdlOpContract]) -> String {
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
        "typedef struct __attribute__((aligned(8))) {{\n    uint32_t magic;\n    uint16_t abi_version;\n    uint16_t flags;\n    uint16_t domain_id;\n    uint16_t payload_len;\n    uint32_t operation_id;\n    uint64_t schema_fingerprint;\n    uint8_t handle_count;\n    uint8_t depth;\n    uint16_t reserved0;\n    uint32_t crc32c;\n}} OsIdlMessageHeader;\n_Static_assert(sizeof(OsIdlMessageHeader) == 32, \"IDL header must be 32B\");\n"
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
pub fn emit_python_stub(contracts: &[IdlOpContract]) -> String {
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
        let params: Vec<String> = c
            .active_params()
            .iter()
            .map(|p| {
                format!(
                    "{{\"id\": {}, \"name\": {:?}, \"type\": {:?}, \"required\": {}, \"min\": {}, \"max\": {}, \"hints\": {:?}}}",
                    p.field_id,
                    p.name_str(),
                    p.prim_type.type_label(),
                    if (p.param_flags & IDL_PARAM_REQUIRED) != 0 {
                        "True"
                    } else {
                        "False"
                    },
                    p.min_val,
                    p.max_val,
                    c.param_value_hints(p)
                )
            })
            .collect();
        let _ = writeln!(
            out,
            "    {:?}: {{\"domain_id\": {}, \"op_id\": 0x{:04X}, \"tier\": {}, \"fingerprint\": 0x{:016X}, \"effects\": 0x{:02X}, \"params\": [{}]}},",
            c.name_str(),
            c.domain_id,
            c.operation_id,
            c.required_tier,
            c.schema_fingerprint(),
            c.effect_mask.bits(),
            params.join(", ")
        );
    }
    let _ = writeln!(out, "}}");
    out
}

/// Generate a TypeScript declaration & schema projection from SSOT contracts.
pub fn emit_typescript_stub(contracts: &[IdlOpContract]) -> String {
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
        let params: Vec<String> = c
            .active_params()
            .iter()
            .map(|p| {
                format!(
                    "{{ id: {}, name: {:?}, type: {:?}, required: {}, hasBounds: {}, min: {}, max: {}, hints: {:?} }}",
                    p.field_id,
                    p.name_str(),
                    p.prim_type.type_label(),
                    (p.param_flags & IDL_PARAM_REQUIRED) != 0,
                    (p.param_flags & IDL_PARAM_HAS_BOUNDS) != 0,
                    p.min_val,
                    p.max_val,
                    c.param_value_hints(p)
                )
            })
            .collect();
        let _ = writeln!(
            out,
            "  {:?}: {{ domainId: {}, operationId: 0x{:04X}, tier: {}, fingerprintHex: \"{:016x}\", effectMask: 0x{:02X}, params: [{}] }},",
            c.name_str(),
            c.domain_id,
            c.operation_id,
            c.required_tier,
            c.schema_fingerprint(),
            c.effect_mask.bits(),
            params.join(", ")
        );
    }
    let _ = writeln!(out, "}} as const;");
    out
}

/// Generate a Draft 2020-12 JSON Schema projection of every SSOT IDL contract (shared with MCP/AI tools).
pub fn emit_json_schema(contracts: &[IdlOpContract]) -> String {
    let mut out = String::from(
        "{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"abiVersion\": ",
    );
    let _ = writeln!(out, "{ABI_VERSION},\n  \"operations\": {{");
    for (ci, c) in contracts.iter().enumerate() {
        let comma = if ci + 1 < contracts.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {:?}: {{\n      \"domainId\": {}, \"operationId\": {}, \"tier\": {}, \"fingerprintHex\": \"{:016x}\", \"summary\": {:?}, \"params\": [",
            c.name_str(),
            c.domain_id,
            c.operation_id,
            c.required_tier,
            c.schema_fingerprint(),
            c.summary_str()
        );
        let params = c.active_params();
        for (pi, p) in params.iter().enumerate() {
            let pcomma = if pi + 1 < params.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "        {{\"fieldId\": {}, \"name\": {:?}, \"type\": {:?}, \"required\": {}, \"min\": {}, \"max\": {}, \"hints\": {:?}}}{pcomma}",
                p.field_id,
                p.name_str(),
                p.prim_type.type_label(),
                (p.param_flags & IDL_PARAM_REQUIRED) != 0,
                p.min_val,
                p.max_val,
                c.param_value_hints(p)
            );
        }
        let _ = writeln!(out, "      ]\n    }}{comma}");
    }
    out.push_str("  }\n}\n");
    out
}

/// Generate typed `#![no_std]` Rust Ring 2 operation descriptors directly from SSOT contracts.
pub fn emit_rust_client(contracts: &[IdlOpContract]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Auto-generated Native OS IDL Rust client descriptors (ABI v{ABI_VERSION})"
    );
    let _ = writeln!(
        out,
        "pub struct GeneratedIdlOp {{ pub name: &'static str, pub domain_id: u16, pub operation_id: u32, pub required_tier: u8, pub schema_fingerprint: u64 }}\n"
    );
    for c in contracts {
        let sym = c.name_str().replace('.', "_").to_ascii_uppercase();
        let _ = writeln!(
            out,
            "pub const IDL_OP_{sym}: GeneratedIdlOp = GeneratedIdlOp {{ name: {:?}, domain_id: {}, operation_id: 0x{:04X}, required_tier: {}, schema_fingerprint: 0x{:016X} }};",
            c.name_str(),
            c.domain_id,
            c.operation_id,
            c.required_tier,
            c.schema_fingerprint()
        );
    }
    out
}

/// Independent golden positive/negative vector cross-validator (H1 #124: generator & verifier
/// independently assert schema integrity, unknown-effect fail-closed, handle & bounds invariants).
pub fn verify_golden_vectors() -> Result<usize, String> {
    let reg = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::with_builtins()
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
    let hdr = IdlMessageHeader {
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
    let bhdr = IdlMessageHeader {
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
    let hhdr = IdlMessageHeader {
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
    let js = emit_json_schema(&builtins);
    let rs = emit_rust_client(&builtins);
    for c in &builtins {
        if !py.contains(c.name_str())
            || !ts.contains(c.name_str())
            || !js.contains(c.name_str())
            || !rs.contains(c.name_str())
        {
            return Err(format!("emitter omitted contract {}", c.name_str()));
        }
    }
    if !c_hdr.contains("_Static_assert(sizeof(OsIdlMessageHeader) == 32") {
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
        "emit-json-schema" => print!("{}", emit_json_schema(&builtins)),
        "emit-rust" => print!("{}", emit_rust_client(&builtins)),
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
                "Unknown subcommand `{other}` (use emit-c | emit-py | emit-ts | emit-json-schema | emit-rust | verify-vectors)"
            );
            std::process::exit(2);
        }
    }
}
