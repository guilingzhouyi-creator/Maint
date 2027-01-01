//! Hardware/driver, firmware, governance/settings, and input domain IDL contract descriptors
//! split from `core_services_sys.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

//! # Consolidated Ring 1 Domain Module (`core_services_platform`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `core_services_packed`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::constants::{
    DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV, DOMAIN_INPUT, IDL_EFFECT_WRITE_EPHEMERAL,
    IDL_PARAM_HAS_BOUNDS, IDL_PARAM_REQUIRED, OP_DEVMGR_BIND, OP_DEVMGR_DEV_INSPECT,
    OP_DEVMGR_DRV_LIST, OP_DEVMGR_PROBE, OP_DEVMGR_QUARANTINE, OP_DEVMGR_TREE,
    OP_FW_TELEMETRY_READ, OP_GOV_APPROVAL_DECIDE, OP_GOV_APPROVAL_LIST, OP_GOV_AUDIT_TAIL,
    OP_GOV_DIAG_LOG, OP_GOV_INSPECT, OP_GOV_NOTIFY_DISMISS, OP_GOV_NOTIFY_LIST,
    OP_GOV_SETTINGS_APPEARANCE, OP_GOV_SETTINGS_GET, OP_GOV_SETTINGS_RESET, OP_GOV_SETTINGS_SET,
    OP_GOV_SETTINGS_UX, OP_INPUT_DEVICE_STAT,
};
use os_abi::idl::IdlPrimitiveType as T;
use os_abi::native_bus::NativeOpKind;

use crate::core_services::{CoreDomainDescriptor, ro};
use crate::core_services_sys::{F_PERSIST_T1, F_SESS_T1, ParamDef, param_spec, t1};

const BND: u8 = IDL_PARAM_HAS_BOUNDS;

const REQ: u8 = IDL_PARAM_REQUIRED;

const P_DEV_LIST: &[ParamDef] = &[
    param_spec(1, "bus", T::BoundedUtf8, 0, 0, 16),
    param_spec(2, "bound", T::Bool, 0, 0, 1),
];

const P_DEV_TREE: &[ParamDef] = &[param_spec(1, "bus", T::BoundedUtf8, 0, 0, 16)];

const P_UID_REQ: &[ParamDef] = &[param_spec(1, "uid", T::U32, REQ | BND, 1, u32::MAX as u64)];

const P_DRV_LIST: &[ParamDef] = &[param_spec(1, "cluster", T::BoundedUtf8, 0, 0, 16)];

const P_FW_LIST: &[ParamDef] = &[param_spec(1, "sig", T::BoundedUtf8, 0, 0, 8)];

const P_GOV_INSPECT: &[ParamDef] = &[param_spec(1, "section", T::BoundedUtf8, 0, 0, 16)];

const P_AUDIT_TAIL: &[ParamDef] = &[param_spec(1, "limit", T::U16, BND, 1, 16)];

const P_PERSIST_OPT: &[ParamDef] = &[param_spec(1, "persist", T::Bool, 0, 0, 1)];

const P_APPROVAL_DECIDE: &[ParamDef] = &[
    param_spec(1, "id", T::U64, REQ | BND, 1, u64::MAX),
    param_spec(2, "decision", T::BoundedUtf8, REQ, 0, 12),
];

const P_NOTIFY_DISMISS: &[ParamDef] = &[param_spec(1, "id", T::U64, BND, 0, u32::MAX as u64)];

const P_DIAG_LOG: &[ParamDef] = &[
    param_spec(1, "level", T::BoundedUtf8, 0, 0, 12),
    param_spec(2, "ring", T::BoundedUtf8, 0, 0, 8),
    param_spec(3, "source", T::BoundedUtf8, 0, 0, 12),
];

const P_SETTINGS_SET: &[ParamDef] = &[
    param_spec(1, "theme", T::BoundedUtf8, 0, 0, 16),
    param_spec(2, "hotkey", T::BoundedUtf8, 0, 0, 16),
    param_spec(3, "profile", T::BoundedUtf8, 0, 0, 8),
    param_spec(4, "canvas-ratio", T::U16, BND, 500, 1000),
    param_spec(5, "compact", T::BoundedUtf8, 0, 0, 8),
    param_spec(6, "persist", T::Bool, 0, 0, 1),
];

const P_SETTINGS_APPEARANCE: &[ParamDef] = &[
    param_spec(1, "opacity", T::U16, BND, 500, 1000),
    param_spec(2, "material", T::BoundedUtf8, 0, 0, 16),
    param_spec(3, "blur", T::U8, BND, 0, 4),
    param_spec(4, "corner-radius", T::U8, BND, 0, 12),
    param_spec(5, "cursor", T::BoundedUtf8, 0, 0, 16),
    param_spec(6, "persist", T::Bool, 0, 0, 1),
];

const P_SETTINGS_UX: &[ParamDef] = &[
    param_spec(1, "padding", T::BoundedUtf8, 0, 0, 12),
    param_spec(2, "line-height", T::U16, BND, 1000, 1500),
    param_spec(3, "scrollbar", T::BoundedUtf8, 0, 0, 12),
    param_spec(4, "units", T::BoundedUtf8, 0, 0, 12),
    param_spec(5, "motion", T::BoundedUtf8, 0, 0, 12),
    param_spec(6, "persist", T::Bool, 0, 0, 1),
];

pub const DEVMGR_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_DEVMGR,
    service_name: "ring1.devmgr",
    ops: &[
        ro("dev.list", "Hardware device inventory", DOMAIN_DEVMGR, OP_DEVMGR_PROBE, NativeOpKind::Read, P_DEV_LIST)
            .with_hints("\x01pcie|acpi|virtio|fw|usb|all\x1FBus\x02true|false\x1FBound"),
        ro("dev.tree", "Device driver binding tree", DOMAIN_DEVMGR, OP_DEVMGR_TREE, NativeOpKind::Read, P_DEV_TREE)
            .with_hints("\x01pcie|acpi|virtio|fw|usb|all\x1FBus"),
        ro("dev.inspect", "Inspect device BAR/IRQ/IOMMU", DOMAIN_DEVMGR, OP_DEVMGR_DEV_INSPECT, NativeOpKind::Read, P_UID_REQ)
            .with_hints("\x01\x1FUID"),
        ro("drv.list", "List 6-cluster drivers", DOMAIN_DEVMGR, OP_DEVMGR_DRV_LIST, NativeOpKind::Read, P_DRV_LIST)
            .with_hints("\x01all|boot_core|input_hid|display_gpu|storage_block|platform_bus|accel_net\x1FCluster"),
        t1("drv.bind", "Bind driver by UID", DOMAIN_DEVMGR, OP_DEVMGR_BIND, IDL_EFFECT_WRITE_EPHEMERAL as u8, F_SESS_T1, P_UID_REQ, "\x01\x1FUID"),
        t1("drv.quarantine", "Quarantine driver by UID", DOMAIN_DEVMGR, OP_DEVMGR_QUARANTINE, IDL_EFFECT_WRITE_EPHEMERAL as u8, F_SESS_T1, P_UID_REQ, "\x01\x1FUID")
            .dev_only(),
    ],
};

pub const FIRMWARE_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_FIRMWARE,
    service_name: "drv.firmware",
    ops: &[ro(
        "fw.list",
        "ACPI/SMBIOS/TPM2 nodes",
        DOMAIN_FIRMWARE,
        OP_FW_TELEMETRY_READ,
        NativeOpKind::Read,
        P_FW_LIST,
    )
    .with_hints("\x01APIC|MCFG|DMAR|SRAT|FACP|HPET\x1FSig")
    .dev_only()],
};

pub const GOV_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_GOV,
    service_name: "ring1.governance",
    ops: &[
        ro(
            "gov.policy.inspect",
            "Governance policy & ceilings",
            DOMAIN_GOV,
            OP_GOV_INSPECT,
            NativeOpKind::Read,
            P_GOV_INSPECT,
        )
        .with_hints("\x01all|tiers|budget|audit|isolation\x1FSection")
        .dev_only(),
        ro(
            "audit.tail",
            "Governance audit receipts",
            DOMAIN_GOV,
            OP_GOV_AUDIT_TAIL,
            NativeOpKind::Read,
            P_AUDIT_TAIL,
        )
        .with_hints("\x01\x1FLimit"),
        ro(
            "settings.get",
            "Read system settings",
            DOMAIN_GOV,
            OP_GOV_SETTINGS_GET,
            NativeOpKind::Read,
            &[],
        )
        .no_gui_recommend(),
        t1(
            "settings.set",
            "Update settings & profile",
            DOMAIN_GOV,
            OP_GOV_SETTINGS_SET,
            F_PERSIST_T1,
            F_SESS_T1,
            P_SETTINGS_SET,
            "\x01slate-dark|midnight|high-contrast|obsidian-glass|claude-dark\x02both|super+x|alt+x\x03prod|dev\x05on|off\x06true|false",
        )
        .no_gui_recommend(),
        t1(
            "settings.appearance",
            "Surface appearance",
            DOMAIN_GOV,
            OP_GOV_SETTINGS_APPEARANCE,
            F_PERSIST_T1,
            F_SESS_T1,
            P_SETTINGS_APPEARANCE,
            "\x02solid|tinted|acrylic|liquid-glass\x05bar|block|underline|bar-smooth|block-smooth|underline-smooth",
        )
        .no_gui_recommend(),
        t1(
            "settings.ux",
            "Console UX & motion",
            DOMAIN_GOV,
            OP_GOV_SETTINGS_UX,
            F_PERSIST_T1,
            F_SESS_T1,
            P_SETTINGS_UX,
            "\x01compact|default|spacious\x03auto|visible|hidden\x04dual|compact|raw\x05reduced|snappy|gentle|bouncy",
        )
        .no_gui_recommend(),
        t1(
            "settings.reset",
            "Reset settings to defaults",
            DOMAIN_GOV,
            OP_GOV_SETTINGS_RESET,
            F_PERSIST_T1,
            F_SESS_T1,
            P_PERSIST_OPT,
            "\x01true|false\x1FPersist",
        )
        .no_gui_recommend(),
        ro(
            "approval.list",
            "List async T2 approvals",
            DOMAIN_GOV,
            OP_GOV_APPROVAL_LIST,
            NativeOpKind::Read,
            &[],
        ),
        t1(
            "approval.decide",
            "Decide async T2 approval",
            DOMAIN_GOV,
            OP_GOV_APPROVAL_DECIDE,
            IDL_EFFECT_WRITE_EPHEMERAL as u8,
            F_SESS_T1,
            P_APPROVAL_DECIDE,
            "\x01\x1FID\x02approve|deny\x1FAct",
        ),
        ro(
            "notify.list",
            "List public notifications",
            DOMAIN_GOV,
            OP_GOV_NOTIFY_LIST,
            NativeOpKind::Read,
            &[],
        ),
        t1(
            "notify.dismiss",
            "Dismiss notifications",
            DOMAIN_GOV,
            OP_GOV_NOTIFY_DISMISS,
            IDL_EFFECT_WRITE_EPHEMERAL as u8,
            F_SESS_T1,
            P_NOTIFY_DISMISS,
            "\x01\x1FID",
        ),
        ro(
            "diag.log",
            "Inspect 4-ring diag logs",
            DOMAIN_GOV,
            OP_GOV_DIAG_LOG,
            NativeOpKind::Read,
            P_DIAG_LOG,
        )
        .with_hints(
            "\x01anomaly|all\x1FSev\x02all|R0|R1|R2|DRV\x1FRing\x03live|persisted|dag|dag-persisted|trace\x1FSrc",
        ),
    ],
};

pub const INPUT_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_INPUT,
    service_name: "ring1.input",
    ops: &[ro(
        "input.status",
        "Input transports & hotkeys",
        DOMAIN_INPUT,
        OP_INPUT_DEVICE_STAT,
        NativeOpKind::Read,
        &[],
    )
    .dev_only()],
};

// ── Consolidated Submodule: `core_services_packed` ─────────────────────────────────────
/// Zero-relocation compile-time LZSS-packed core IDL descriptor pool for bare-metal `SYSD.ELF`
/// (`#![cfg(target_os = "none")]`, sequential cursor + deduplicated policy & bounds tables).
#[cfg(target_os = "none")]
pub(super) mod core_services_packed {
    use os_abi::constants::{
        DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_IDL_REGISTRY, DOMAIN_MEMORY,
        DOMAIN_NS, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED, DOMAIN_TIME, DOMAIN_USER_PROCMGR,
        IDL_MAX_PARAMS, KERN_OBJ_DEVICE, KERN_OBJ_DISPLAY_SURFACE, KERN_OBJ_ENDPOINT,
        KERN_OBJ_GOV_ADMIN, KERN_OBJ_NAMESPACE, KERN_OBJ_TCB,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::{IdlEffectMask, IdlOpContract, IdlParamSpec};
    use os_abi::native_bus::NativeOpKind;

    use crate::core_services::{CORE_DOMAIN_CONTRACT_COUNT, CORE_DOMAIN_SERVICES};
    use crate::core_services_storage::{ParamDef, pack_value_hints_into};
    use crate::idl_registry::IdlSchemaRegistry;

    const MAX_UNIQUE_BOUNDS: usize = 48;

    const MAX_UNIQUE_POLICIES: usize = 32;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PackedPolicy {
        contract_flags: u16,
        required_rights: u16,
        op_kind_tier: u8,
        effect_bits: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PackedParamDef {
        name_len: u8,
        prim_type: u8,
        field_and_flags: u8,
        bounds_idx: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PackedOpDef {
        operation_id: u16,
        domain_id: u8,
        policy_idx: u8,
        name_len: u8,
        summary_len: u8,
        hints_len: u8,
        params_len: u8,
    }

    const PACKED_COUNTS: (usize, usize) = {
        let (mut sp, mut pp, mut si) = (0usize, 0usize, 0usize);
        while si < CORE_DOMAIN_SERVICES.len() {
            let ops = CORE_DOMAIN_SERVICES[si].ops;
            let mut oi = 0usize;
            while oi < ops.len() {
                let op = ops[oi];
                sp += op.name.len() + op.summary.len() + op.value_hints.len();
                pp += op.params.len();
                let mut pi = 0usize;
                while pi < op.params.len() {
                    sp += op.params[pi].name_bytes().len();
                    pi += 1;
                }
                oi += 1;
            }
            si += 1;
        }
        (sp, pp)
    };

    const PACKED_STR_LEN: usize = PACKED_COUNTS.0;

    const PACKED_PARAM_LEN: usize = PACKED_COUNTS.1;

    struct RawCatalog {
        ops: [PackedOpDef; CORE_DOMAIN_CONTRACT_COUNT],
        params: [PackedParamDef; PACKED_PARAM_LEN],
        policies: [PackedPolicy; MAX_UNIQUE_POLICIES],
        pcount: usize,
        bmax: [u32; MAX_UNIQUE_BOUNDS],
        bmin: [u16; MAX_UNIQUE_BOUNDS],
        bcount: usize,
        strings: [u8; PACKED_STR_LEN],
    }

    const fn copy_str_into(dst: &mut [u8; PACKED_STR_LEN], mut sp: usize, src: &[u8]) -> usize {
        let mut k = 0;
        while k < src.len() {
            dst[sp] = src[k];
            sp += 1;
            k += 1;
        }
        sp
    }

    const ZERO_POLICY: PackedPolicy = PackedPolicy {
        contract_flags: 0,
        required_rights: 0,
        op_kind_tier: 0,
        effect_bits: 0,
    };

    const ZERO_PARAM: PackedParamDef = PackedParamDef {
        name_len: 0,
        prim_type: 0,
        field_and_flags: 0,
        bounds_idx: 0,
    };

    const ZERO_OP: PackedOpDef = PackedOpDef {
        operation_id: 0,
        domain_id: 0,
        policy_idx: 0,
        name_len: 0,
        summary_len: 0,
        hints_len: 0,
        params_len: 0,
    };

    const fn build_raw_catalog() -> RawCatalog {
        let mut ops = [ZERO_OP; CORE_DOMAIN_CONTRACT_COUNT];
        let mut params = [ZERO_PARAM; PACKED_PARAM_LEN];
        let mut policies = [ZERO_POLICY; MAX_UNIQUE_POLICIES];
        let (mut pcount, mut bcount) = (0usize, 0usize);
        let (mut bmax, mut bmin) = ([0u32; MAX_UNIQUE_BOUNDS], [0u16; MAX_UNIQUE_BOUNDS]);
        let mut strings = [0u8; PACKED_STR_LEN];
        let (mut sp, mut pp, mut op_i, mut si) = (0usize, 0usize, 0usize, 0usize);
        while si < CORE_DOMAIN_SERVICES.len() {
            let svc_ops = CORE_DOMAIN_SERVICES[si].ops;
            let mut oi = 0usize;
            while oi < svc_ops.len() {
                let op = svc_ops[oi];
                let (nb, sb, hb) = (
                    op.name.as_bytes(),
                    op.summary.as_bytes(),
                    op.value_hints.as_bytes(),
                );
                sp = copy_str_into(&mut strings, sp, nb);
                sp = copy_str_into(&mut strings, sp, sb);
                sp = copy_str_into(&mut strings, sp, hb);
                let mut pi = 0usize;
                while pi < op.params.len() {
                    let pd = op.params[pi];
                    let pb = pd.name_bytes();
                    sp = copy_str_into(&mut strings, sp, pb);
                    let (prim_u8, faf, min_v, max_enc) = pd.raw_fields();
                    let mut bidx = 0usize;
                    while bidx < bcount && !(bmin[bidx] == min_v && bmax[bidx] == max_enc) {
                        bidx += 1;
                    }
                    if bidx == bcount {
                        assert!(bcount < MAX_UNIQUE_BOUNDS);
                        (bmin[bcount], bmax[bcount]) = (min_v, max_enc);
                        bcount += 1;
                    }
                    params[pp] = PackedParamDef {
                        name_len: pb.len() as u8,
                        prim_type: prim_u8,
                        field_and_flags: faf,
                        bounds_idx: bidx as u8,
                    };
                    pp += 1;
                    pi += 1;
                }
                let pkt = ((op.op_kind as u8) << 4) | (op.required_tier & 0x0F);
                let mut pidx = 0usize;
                while pidx < pcount {
                    let p = policies[pidx];
                    if p.contract_flags == op.contract_flags
                        && p.required_rights == op.required_rights
                        && p.op_kind_tier == pkt
                        && p.effect_bits == op.effect_bits
                    {
                        break;
                    }
                    pidx += 1;
                }
                if pidx == pcount {
                    assert!(pcount < MAX_UNIQUE_POLICIES);
                    policies[pcount] = PackedPolicy {
                        contract_flags: op.contract_flags,
                        required_rights: op.required_rights,
                        op_kind_tier: pkt,
                        effect_bits: op.effect_bits,
                    };
                    pcount += 1;
                }
                ops[op_i] = PackedOpDef {
                    operation_id: op.operation_id,
                    domain_id: op.domain_id,
                    policy_idx: pidx as u8,
                    name_len: nb.len() as u8,
                    summary_len: sb.len() as u8,
                    hints_len: hb.len() as u8,
                    params_len: op.params.len() as u8,
                };
                op_i += 1;
                oi += 1;
            }
            si += 1;
        }
        RawCatalog {
            ops,
            params,
            policies,
            pcount,
            bmax,
            bmin,
            bcount,
            strings,
        }
    }

    const fn find_best_match(
        src: &[u8; PACKED_STR_LEN],
        head: &[u16; 1024],
        prev: &[u16; PACKED_STR_LEN],
        pos: usize,
    ) -> (usize, usize) {
        let mut best_l = 0usize;
        let mut best_d = 0usize;
        if pos + 2 < PACKED_STR_LEN {
            let h = (((src[pos] as usize) * 31 + (src[pos + 1] as usize)) * 17
                + (src[pos + 2] as usize))
                & 1023;
            let mut cand = head[h];
            let mut steps = 0u8;
            while cand != u16::MAX && steps < 64 {
                let c = cand as usize;
                let d = pos - c;
                if d > 4095 {
                    break;
                }
                if src[c] == src[pos] && src[c + 1] == src[pos + 1] && src[c + 2] == src[pos + 2] {
                    let mut l = 3usize;
                    while l < 130 && pos + l < PACKED_STR_LEN && src[c + l] == src[pos + l] {
                        l += 1;
                    }
                    if l > best_l {
                        best_l = l;
                        best_d = d;
                        if best_l == 130 {
                            break;
                        }
                    }
                }
                cand = prev[c];
                steps += 1;
            }
        }
        (best_l, best_d)
    }

    /// Pure `const fn` lazy-matching 12-bit-window (4095 B) LZSS compressor for 7-bit ASCII pools.
    const fn lzss_compress_buf(src: &[u8; PACKED_STR_LEN]) -> ([u8; PACKED_STR_LEN], usize) {
        let mut out = [0u8; PACKED_STR_LEN];
        let mut head = [u16::MAX; 1024];
        let mut prev = [u16::MAX; PACKED_STR_LEN];
        let (mut i, mut o) = (0usize, 0usize);
        while i < PACKED_STR_LEN {
            let (mut best_l, best_d) = find_best_match(src, &head, &prev, i);
            if best_l >= 3 && best_l < 16 && i + 1 < PACKED_STR_LEN {
                let (next_l, _) = find_best_match(src, &head, &prev, i + 1);
                if next_l > best_l + 1 {
                    best_l = 0;
                }
            }
            let adv = if best_l >= 10 {
                out[o] = 0xF0 | (((best_d >> 8) as u8) & 0x0F);
                out[o + 1] = (best_d & 0xFF) as u8;
                out[o + 2] = (best_l - 10) as u8;
                o += 3;
                best_l
            } else if best_l >= 3 {
                out[o] = 0x80 | (((best_l - 3) as u8) << 4) | (((best_d >> 8) as u8) & 0x0F);
                out[o + 1] = (best_d & 0xFF) as u8;
                o += 2;
                best_l
            } else {
                assert!(src[i] < 0x80);
                out[o] = src[i];
                o += 1;
                1
            };
            let mut k = 0usize;
            while k < adv {
                let p = i + k;
                if p + 2 < PACKED_STR_LEN {
                    let h = (((src[p] as usize) * 31 + (src[p + 1] as usize)) * 17
                        + (src[p + 2] as usize))
                        & 1023;
                    prev[p] = head[h];
                    head[h] = p as u16;
                }
                k += 1;
            }
            i += adv;
        }
        (out, o)
    }

    const UNIQUE_POLICIES_LEN: usize = build_raw_catalog().pcount;

    const UNIQUE_BOUNDS_LEN: usize = build_raw_catalog().bcount;

    const COMP_STR_LEN: usize = {
        let raw = build_raw_catalog().strings;
        lzss_compress_buf(&raw).1
    };

    struct PackedCoreCatalog {
        ops: [PackedOpDef; CORE_DOMAIN_CONTRACT_COUNT],
        params: [PackedParamDef; PACKED_PARAM_LEN],
        policies: [PackedPolicy; UNIQUE_POLICIES_LEN],
        bmax: [u32; UNIQUE_BOUNDS_LEN],
        bmin: [u16; UNIQUE_BOUNDS_LEN],
        comp_strings: [u8; COMP_STR_LEN],
    }

    const fn copy_slice<T: Copy, const M: usize, const K: usize>(src: &[T; M], zero: T) -> [T; K] {
        let mut dst = [zero; K];
        let mut i = 0;
        while i < K {
            dst[i] = src[i];
            i += 1;
        }
        dst
    }

    const PACKED_CORE_CATALOG: PackedCoreCatalog = {
        let raw = build_raw_catalog();
        let (buf, _len) = lzss_compress_buf(&raw.strings);
        PackedCoreCatalog {
            ops: raw.ops,
            params: raw.params,
            policies: copy_slice(&raw.policies, ZERO_POLICY),
            bmax: copy_slice(&raw.bmax, 0),
            bmin: copy_slice(&raw.bmin, 0),
            comp_strings: copy_slice(&buf, 0),
        }
    };

    #[cfg_attr(target_os = "none", inline(never))]
    fn take_str<'a>(pool: &'a [u8], cursor: &mut usize, len: u8) -> &'a str {
        let s = *cursor;
        let e = (s + usize::from(len)).min(pool.len());
        *cursor = e;
        core::str::from_utf8(&pool[s..e]).unwrap_or("")
    }

    fn lzss_decompress(src: &[u8], dst: &mut [u8]) {
        let (mut i, mut o) = (0usize, 0usize);
        while i < src.len() && o < dst.len() {
            let b = src[i];
            if b < 0x80 {
                dst[o] = b;
                o += 1;
                i += 1;
            } else if i + 1 < src.len() {
                let lcode = (b >> 4) & 0x07;
                let dist = (usize::from(b & 0x0F) << 8) | usize::from(src[i + 1]);
                let len = if lcode == 7 && i + 2 < src.len() {
                    i += 3;
                    usize::from(src[i - 1]) + 10
                } else {
                    i += 2;
                    usize::from(lcode) + 3
                };
                for _ in 0..len {
                    if o < dst.len() && dist > 0 && dist <= o {
                        dst[o] = dst[o - dist];
                        o += 1;
                    }
                }
            } else {
                break;
            }
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn copy_ascii_slice(dst: &mut [u8], s: &str) -> u8 {
        let src = s.as_bytes();
        let n = dst.len().min(src.len());
        let mut i = 0usize;
        while i < n {
            dst[i] = src[i];
            i += 1;
        }
        n as u8
    }

    #[inline(never)]
    pub(crate) fn register_packed_core_services<const CAP: usize>(
        registry: &mut IdlSchemaRegistry<CAP>,
    ) -> Result<usize, KernelErrorCode> {
        let mut pool = [0u8; PACKED_STR_LEN];
        lzss_decompress(&PACKED_CORE_CATALOG.comp_strings, &mut pool);
        let (mut sp, mut pp) = (0usize, 0usize);
        for op in &PACKED_CORE_CATALOG.ops {
            let Some(&pol) = PACKED_CORE_CATALOG.policies.get(usize::from(op.policy_idx)) else {
                continue;
            };
            let dom = u16::from(op.domain_id);
            let cap_kind = match dom {
                DOMAIN_COMPOSITOR => KERN_OBJ_DISPLAY_SURFACE,
                DOMAIN_GOV | DOMAIN_RESCUE | DOMAIN_TIME => KERN_OBJ_GOV_ADMIN,
                DOMAIN_PROCMGR | DOMAIN_USER_PROCMGR | DOMAIN_MEMORY | DOMAIN_SCHED => KERN_OBJ_TCB,
                DOMAIN_CONSOLE | DOMAIN_IDL_REGISTRY => KERN_OBJ_ENDPOINT,
                DOMAIN_NS => KERN_OBJ_NAMESPACE,
                _ => KERN_OBJ_DEVICE,
            };
            let pcount = usize::from(op.params_len).min(IDL_MAX_PARAMS);
            let mut c = IdlOpContract {
                domain_id: dom,
                operation_id: u32::from(op.operation_id),
                contract_version: 1,
                op_kind: NativeOpKind::from_u8(pol.op_kind_tier >> 4).unwrap_or(NativeOpKind::Read),
                required_tier: pol.op_kind_tier & 0x0F,
                contract_flags: pol.contract_flags,
                effect_mask: IdlEffectMask(u32::from(pol.effect_bits)),
                required_cap_rights: u32::from(pol.required_rights),
                required_cap_kind: cap_kind,
                max_args_bytes: 256,
                max_reply_bytes: 512,
                return_schema_id: 1,
                param_count: pcount as u8,
                params: [IdlParamSpec::empty(); IDL_MAX_PARAMS],
                name: [0u8; 48],
                name_len: 0,
                summary: [0u8; 64],
                summary_len: 0,
                value_hints_pool: [0u8; os_abi::constants::IDL_VALUE_HINTS_POOL_BYTES],
                schema_sha256: [0; 32],
            };
            c.name_len = copy_ascii_slice(&mut c.name, take_str(&pool, &mut sp, op.name_len));
            c.summary_len =
                copy_ascii_slice(&mut c.summary, take_str(&pool, &mut sp, op.summary_len));
            let hints = take_str(&pool, &mut sp, op.hints_len);
            for slot in c.params.iter_mut().take(pcount) {
                let Some(&pd) = PACKED_CORE_CATALOG.params.get(pp) else {
                    break;
                };
                pp += 1;
                let bi = usize::from(pd.bounds_idx);
                let bmin = PACKED_CORE_CATALOG.bmin.get(bi).copied().unwrap_or(0);
                let bmax = PACKED_CORE_CATALOG.bmax.get(bi).copied().unwrap_or(0);
                *slot = ParamDef::spec_from_raw(
                    take_str(&pool, &mut sp, pd.name_len),
                    pd.prim_type,
                    pd.field_and_flags,
                    bmin,
                    bmax,
                );
            }
            pack_value_hints_into(&mut c.params[..pcount], &mut c.value_hints_pool, hints);
            c.schema_sha256 = c.compute_schema_sha256();
            registry.register_verified_builtin(&c)?;
        }
        Ok(PACKED_CORE_CATALOG.ops.len())
    }
}
