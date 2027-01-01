//! Storage & namespace core domain contract descriptors split out of `core_services.rs`
//! to keep every module `<= 450` lines (`#![no_std]`, `#![forbid(unsafe_code)]`).

//! # Consolidated Ring 1 Domain Module (`core_services_storage`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `plumber`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::constants::{
    DOMAIN_NS, DOMAIN_STORAGE, IDL_CONTRACT_NO_GUI_RECOMMEND, IDL_EFFECT_DESTRUCTIVE,
    IDL_EFFECT_MUTATE_PERSISTENT, IDL_EFFECT_WRITE_EPHEMERAL, IDL_PARAM_HAS_BOUNDS,
    IDL_PARAM_REQUIRED, IDL_PARAM_SECRET_REDACT, IDL_VALUE_HINTS_POOL_BYTES,
    KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_WRITE, OP_NS_STAT,
    OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_CACHE_PLAN, OP_STORAGE_COLLECTION_CREATE,
    OP_STORAGE_DELETE, OP_STORAGE_DISK_FORMAT, OP_STORAGE_DISK_LIST, OP_STORAGE_DISK_PARTITIONS,
    OP_STORAGE_GROWTH_QUERY, OP_STORAGE_LIST, OP_STORAGE_MOUNT, OP_STORAGE_POOL_INSPECT,
    OP_STORAGE_READ, OP_STORAGE_RENAME, OP_STORAGE_SNAPSHOT, OP_STORAGE_STAT, OP_STORAGE_UNMOUNT,
    OP_STORAGE_WRITE_NEW_VERSION, SVC_TIER_T1_REVERSIBLE, SVC_TIER_T2_ELEVATED,
};
use os_abi::idl::{IdlParamSpec, IdlPrimitiveType as T};
use os_abi::native_bus::NativeOpKind;

use crate::core_services::{CoreDomainDescriptor, F_T1, F_T2, OpDef, ro};
pub(crate) use crate::core_services_sys::{ParamDef, param_spec};

const REQ: u8 = IDL_PARAM_REQUIRED;

const BND: u8 = IDL_PARAM_HAS_BOUNDS;

const SEC: u8 = IDL_PARAM_SECRET_REDACT;

pub(crate) const P_NAME: &[ParamDef] = &[param_spec(1, "name", T::BoundedUtf8, REQ, 0, 48)];
pub(crate) const P_APPROVAL: &[ParamDef] =
    &[param_spec(1, "approval-id", T::U64, SEC, 1, u64::MAX)];
pub(crate) const P_DEV_OPT: &[ParamDef] = &[param_spec(1, "device-id", T::U16, BND, 1, 1024)];
pub(crate) const P_JOB_CANCEL: &[ParamDef] =
    &[param_spec(1, "job-id", T::U64, REQ | BND, 1, u64::MAX)];

pub(crate) const fn pack_value_hints_into(
    params: &mut [IdlParamSpec],
    pool: &mut [u8; IDL_VALUE_HINTS_POOL_BYTES],
    packed: &str,
) {
    let raw = packed.as_bytes();
    let mut pos = 0usize;
    let mut off = 0usize;
    while pos < raw.len() {
        let field_id = raw[pos] as u16;
        pos += 1;
        let start = pos;
        while pos < raw.len() && raw[pos] >= 0x10 {
            pos += 1;
        }
        let avail = pool.len().saturating_sub(off);
        let raw_len = pos - start;
        let n = if raw_len < avail { raw_len } else { avail };
        if n > 0 {
            let mut pi = 0usize;
            while pi < params.len() {
                if params[pi].field_id == field_id {
                    let mut j = 0usize;
                    while j < n {
                        pool[off + j] = raw[start + j];
                        j += 1;
                    }
                    params[pi].hints_off = off as u8;
                    params[pi].hints_len = n as u8;
                    off += n;
                    break;
                }
                pi += 1;
            }
        }
    }
}

pub(crate) const fn pack_value_hints(
    params: &mut [IdlParamSpec],
    packed: &str,
) -> [u8; IDL_VALUE_HINTS_POOL_BYTES] {
    let mut pool = [0u8; IDL_VALUE_HINTS_POOL_BYTES];
    pack_value_hints_into(params, &mut pool, packed);
    pool
}

/// Compile-time precomputed `schema_sha256` table for all `CORE_DOMAIN_CONTRACT_COUNT` core ops
/// (`864 B` `.rodata`, eliminating 54 runtime SHA-256 computations during `SYSD.ELF` boot).
pub const CORE_CONTRACT_SHA256S: [[u8; 32]; crate::core_services::CORE_DOMAIN_CONTRACT_COUNT] = {
    let mut out = [[0u8; 32]; crate::core_services::CORE_DOMAIN_CONTRACT_COUNT];
    let mut flat = 0usize;
    let mut si = 0usize;
    while si < crate::core_services::CORE_DOMAIN_SERVICES.len() {
        let ops = crate::core_services::CORE_DOMAIN_SERVICES[si].ops;
        let mut oi = 0usize;
        while oi < ops.len() {
            let c = ops[oi].seal();
            assert!(c.domain_id != 0 && c.operation_id != 0 && c.name_len > 0);
            assert!(c.effect_mask.validate().is_ok());
            out[flat] = c.schema_sha256;
            flat += 1;
            oi += 1;
        }
        si += 1;
    }
    out
};

#[inline]
pub(crate) const fn core_domain_base_offset(domain_id: u16) -> Option<usize> {
    let mut flat = 0usize;
    let mut si = 0usize;
    while si < crate::core_services::CORE_DOMAIN_SERVICES.len() {
        let svc = crate::core_services::CORE_DOMAIN_SERVICES[si];
        if svc.domain_id == domain_id {
            return Some(flat);
        }
        flat += svc.ops.len();
        si += 1;
    }
    None
}

const P_CACHE_PLAN: &[ParamDef] = &[
    param_spec(1, "older-than", T::DurationSecs, BND, 1, 31_536_000),
    param_spec(2, "limit", T::ByteSize, BND, 4096, 1 << 40),
];

const P_DISK_FMT: &[ParamDef] = &[
    param_spec(1, "device-id", T::U16, REQ | BND, 1, 1024),
    param_spec(2, "approval-id", T::U64, SEC, 1, u64::MAX),
];

const P_GROWTH: &[ParamDef] = &[param_spec(
    1,
    "window",
    T::DurationSecs,
    BND,
    3600,
    31_536_000,
)];

const P_NS_STAT: &[ParamDef] = &[param_spec(1, "volume-id", T::U64, BND, 1, 1024)];

const P_MOUNT: &[ParamDef] = &[
    param_spec(1, "volume-id", T::U64, REQ | BND, 1, 1024),
    param_spec(2, "target", T::BoundedUtf8, REQ, 0, 48),
    param_spec(3, "mode", T::BoundedUtf8, 0, 0, 16),
    param_spec(4, "expected-gen", T::U32, BND, 1, u32::MAX as u64),
    param_spec(5, "approval-id", T::U64, SEC, 1, u64::MAX),
    param_spec(6, "lifetime", T::BoundedUtf8, 0, 0, 16),
];

const P_UNMOUNT: &[ParamDef] = &[param_spec(1, "target", T::BoundedUtf8, REQ, 0, 48)];

const P_STOR_LIST: &[ParamDef] = &[
    param_spec(1, "parent-id", T::U64, BND, 1, u64::MAX),
    param_spec(2, "cursor", T::U32, 0, 0, u32::MAX as u64),
    param_spec(3, "limit", T::U16, BND, 1, 24),
    param_spec(4, "purpose", T::U16, 0, 0, u16::MAX as u64),
    param_spec(5, "include-self", T::Bool, 0, 0, 1),
    param_spec(6, "expected-epoch", T::U32, BND, 1, u32::MAX as u64),
];

const P_STOR_STAT: &[ParamDef] = &[
    param_spec(1, "entry-id", T::U64, BND, 1, u64::MAX),
    param_spec(2, "tree", T::Bool, 0, 0, 1),
];

const P_STOR_CREATE: &[ParamDef] = &[
    param_spec(1, "parent-id", T::U64, BND, 1, u64::MAX),
    param_spec(2, "name", T::BoundedUtf8, REQ, 0, 43),
    param_spec(3, "kind", T::BoundedUtf8, 0, 0, 16),
    param_spec(4, "purpose", T::U16, 0, 0, u16::MAX as u64),
];

const P_STOR_DELETE: &[ParamDef] = &[
    param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX),
    param_spec(2, "restore", T::Bool, 0, 0, 1),
];

const P_STOR_RENAME: &[ParamDef] = &[
    param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX),
    param_spec(2, "name", T::BoundedUtf8, REQ, 0, 43),
];

const P_STOR_WRITE: &[ParamDef] = &[
    param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX),
    param_spec(2, "data", T::BoundedUtf8, REQ | SEC, 0, 200),
];

const P_STOR_READ: &[ParamDef] = &[param_spec(1, "entry-id", T::U64, REQ | BND, 2, u64::MAX)];

const fn t1_storage(
    name: &'static str,
    summary: &'static str,
    operation_id: u32,
    required_rights: u32,
    params: &'static [ParamDef],
    value_hints: &'static str,
) -> OpDef {
    OpDef {
        name,
        summary,
        domain_id: DOMAIN_STORAGE as u8,
        operation_id: operation_id as u16,
        op_kind: NativeOpKind::Execute,
        required_tier: SVC_TIER_T1_REVERSIBLE,
        effect_bits: IDL_EFFECT_MUTATE_PERSISTENT as u8,
        contract_flags: F_T1 | IDL_CONTRACT_NO_GUI_RECOMMEND,
        required_rights: required_rights as u16,
        params,
        value_hints,
    }
}

pub const NS_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_NS,
    service_name: "ring1.namespace",
    ops: &[
        ro(
            "ns.mounts.stat",
            "Namespace mounts & epoch",
            DOMAIN_NS,
            OP_NS_STAT,
            NativeOpKind::Read,
            P_NS_STAT,
        )
        .with_hints("\x01\x1FVolume ID"),
        OpDef {
            name: "workspace.activate",
            summary: "Activate session workspace",
            domain_id: DOMAIN_NS as u8,
            operation_id: OP_NS_WORKSPACE_ACTIVATE as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T1_REVERSIBLE,
            effect_bits: IDL_EFFECT_WRITE_EPHEMERAL as u8,
            contract_flags: F_T1,
            required_rights: (KERN_CAP_RIGHT_INVOKE | KERN_CAP_RIGHT_CONFIGURE) as u16,
            params: P_NAME,
            value_hints: "\x01workspace|build-only|audit\x1FProfile",
        },
    ],
};

pub const STORAGE_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_STORAGE,
    service_name: "ring1.storage",
    ops: &[
        ro(
            "disk.list",
            "Block disks & state",
            DOMAIN_STORAGE,
            OP_STORAGE_DISK_LIST,
            NativeOpKind::Read,
            &[],
        )
        .no_gui_recommend(),
        ro(
            "disk.partitions",
            "GPT/MBR partition table",
            DOMAIN_STORAGE,
            OP_STORAGE_DISK_PARTITIONS,
            NativeOpKind::Read,
            P_DEV_OPT,
        )
        .with_hints("\x01\x1FDevice ID")
        .no_gui_recommend(),
        ro(
            "storage.list",
            "List storage collections",
            DOMAIN_STORAGE,
            OP_STORAGE_LIST,
            NativeOpKind::Read,
            P_STOR_LIST,
        )
        .with_hints(
            "\x01\x1FParent collection ID\x02\x1FCursor\x03\x1FLimit\x04\x1FPurpose\x05true|false\x1FSelf\x06\x1FEpoch",
        )
        .no_gui_recommend(),
        ro(
            "storage.stat",
            "Entry metadata & bytes",
            DOMAIN_STORAGE,
            OP_STORAGE_STAT,
            NativeOpKind::Read,
            P_STOR_STAT,
        )
        .with_hints("\x01\x1FID\x02true|false\x1FTree")
        .no_gui_recommend(),
        ro(
            "storage.object.read",
            "Read verified CoW object",
            DOMAIN_STORAGE,
            OP_STORAGE_READ,
            NativeOpKind::Read,
            P_STOR_READ,
        )
        .with_hints("\x01\x1FID")
        .no_gui_recommend(),
        t1_storage(
            "storage.object.write",
            "Write CoW object version",
            OP_STORAGE_WRITE_NEW_VERSION,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_WRITE,
            "\x01\x1FID\x02\x1FPayload",
        ),
        t1_storage(
            "storage.entry.rename",
            "Rename catalog entry",
            OP_STORAGE_RENAME,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_RENAME,
            "\x01\x1FID\x02\x1FName",
        ),
        t1_storage(
            "storage.collection.create",
            "Create catalog entry",
            OP_STORAGE_COLLECTION_CREATE,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_CREATE,
            "\x01\x1FParent\x02\x1FName\x03collection|object\x1FKind\x04\x1FPurpose",
        ),
        t1_storage(
            "storage.delete",
            "Delete or restore entry",
            OP_STORAGE_DELETE,
            KERN_CAP_RIGHT_WRITE,
            P_STOR_DELETE,
            "\x01\x1FID\x02true|false\x1FRestore",
        ),
        ro(
            "storage.cache.plan",
            "Preview bounded cache reclaim plan (TTL/budget)",
            DOMAIN_STORAGE,
            OP_STORAGE_CACHE_PLAN,
            NativeOpKind::Preview,
            P_CACHE_PLAN,
        )
        .with_hints("\x017d|30d|90d\x1FAge\x0264MiB|256MiB|1GiB\x1FBudget")
        .no_gui_recommend(),
        OpDef {
            name: "storage.disk.format",
            summary: "Format block device (T2 destructive approval)",
            domain_id: DOMAIN_STORAGE as u8,
            operation_id: OP_STORAGE_DISK_FORMAT as u16,
            op_kind: NativeOpKind::Execute,
            required_tier: SVC_TIER_T2_ELEVATED,
            effect_bits: (IDL_EFFECT_MUTATE_PERSISTENT | IDL_EFFECT_DESTRUCTIVE) as u8,
            contract_flags: F_T2 | IDL_CONTRACT_NO_GUI_RECOMMEND,
            required_rights: (KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE) as u16,
            params: P_DISK_FMT,
            value_hints: "\x01\x1FDevice ID\x02\x1FT2 token",
        },
        ro(
            "storage.growth",
            "Storage growth by domain",
            DOMAIN_STORAGE,
            OP_STORAGE_GROWTH_QUERY,
            NativeOpKind::Read,
            P_GROWTH,
        )
        .with_hints("\x011h|24h|7d|30d\x1FWindow")
        .no_gui_recommend(),
        t1_storage(
            "storage.mount",
            "Mount volume in namespace",
            OP_STORAGE_MOUNT,
            KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            P_MOUNT,
            "\x01\x1FVol ID\x02\x1FTarget mount path\x03ro|rw\x1FMode\x04\x1FGen\x05\x1FT2\x06task|session|persistent\x1FLife",
        ),
        t1_storage(
            "storage.object.snapshot",
            "Create CoW snapshot",
            OP_STORAGE_SNAPSHOT,
            KERN_CAP_RIGHT_WRITE,
            P_DEV_OPT,
            "\x01\x1FDevice ID",
        ),
        ro(
            "storage.pool.inspect",
            "Storage pool health & layout",
            DOMAIN_STORAGE,
            OP_STORAGE_POOL_INSPECT,
            NativeOpKind::Read,
            P_DEV_OPT,
        )
        .with_hints("\x01\x1FDevice ID")
        .no_gui_recommend(),
        t1_storage(
            "storage.unmount",
            "Unmount namespace target",
            OP_STORAGE_UNMOUNT,
            KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_CONFIGURE,
            P_UNMOUNT,
            "\x01\x1FTarget",
        ),
    ],
};

// ── Consolidated Submodule: `plumber` ─────────────────────────────────────
/// Unified zero-copy Plan 9 plumber router (Ring 1 OS service): authenticated badge identity,
/// canonical TLV attribute validator, hop limits, and single zero-copy `FixedBuf` event ring.
pub mod plumber {
    use os_abi::bitset_pool::SlotMask64;
    use os_abi::constants::{SVC_MAX_PLUMB_ATTR_BYTES, SVC_MAX_PLUMB_HOPS};
    use os_abi::error::KernelErrorCode;
    use os_abi::fixed_ring::FixedRing;
    use os_abi::tlv::validate_args_tlv;

    pub const PLUMBER_MAX_HOPS: u8 = SVC_MAX_PLUMB_HOPS;

    pub const PLUMBER_MAX_ATTRS_BYTES: usize = SVC_MAX_PLUMB_ATTR_BYTES;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PlumberRule {
        pub rule_id: u32,
        pub source_domain: u32,
        pub dest_domain: u32,
        pub event_kind: u16,
        pub max_hops: u8,
    }

    /// Caller-supplied dispatch hints; plumber never treats these as authorization.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PlumberDispatch {
        pub event_kind: u16,
        pub requires_approval: bool,
        pub destructive: bool,
        pub hops_so_far: u8,
    }

    /// Validate canonical TLV attributes (`[u16 tag][u16 len][value]...`, bounded <= 16 items).
    pub fn validate_attrs(bytes: &[u8]) -> Result<usize, KernelErrorCode> {
        if bytes.len() > PLUMBER_MAX_ATTRS_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let count = validate_args_tlv(bytes)?;
        if count > 16 {
            return Err(KernelErrorCode::InvalidLength);
        }
        Ok(count)
    }

    /// Zero-copy event referencing a pre-registered `FixedBufTable` window (no inline payload copy).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PlumberRefEvent {
        pub event_id: u64,
        pub rule_id: u32,
        pub source_domain: u32,
        pub dest_domain: u32,
        pub event_kind: u16,
        pub buf_slot: u16,
        pub sender_badge: u64,
        pub buf_offset: u32,
        pub buf_len: u32,
        pub hops: u8,
    }

    /// Single-ring zero-copy Plan 9 plumber router (`R <= 64`, zero heap, O(1) bitmask rule lookup).
    #[derive(Debug, Clone)]
    pub struct PlumberRouter<const R: usize, const E: usize> {
        rule_active: SlotMask64<R>,
        rule_ids: [u32; R],
        rules: [PlumberRule; R],
        ref_events: FixedRing<PlumberRefEvent, E>,
        next_event_id: u64,
    }

    impl<const R: usize, const E: usize> Default for PlumberRouter<R, E> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const R: usize, const E: usize> PlumberRouter<R, E> {
        const EMPTY_EVENT: PlumberRefEvent = PlumberRefEvent {
            event_id: 0,
            rule_id: 0,
            source_domain: 0,
            dest_domain: 0,
            event_kind: 0,
            buf_slot: 0,
            sender_badge: 0,
            buf_offset: 0,
            buf_len: 0,
            hops: 0,
        };

        #[must_use]
        pub const fn new() -> Self {
            Self {
                rule_active: SlotMask64::new(),
                rule_ids: [0u32; R],
                rules: [const {
                    PlumberRule {
                        rule_id: 0,
                        source_domain: 0,
                        dest_domain: 0,
                        event_kind: 0,
                        max_hops: 0,
                    }
                }; R],
                ref_events: FixedRing::new_filled(Self::EMPTY_EVENT),
                next_event_id: 1,
            }
        }

        #[inline]
        fn find_rule(&self, rule_id: u32) -> Option<PlumberRule> {
            for idx in self.rule_active.iter() {
                if self.rule_ids[idx] == rule_id {
                    return Some(self.rules[idx]);
                }
            }
            None
        }

        pub fn add_rule(
            &mut self,
            rule_id: u32,
            source_domain: u32,
            dest_domain: u32,
            event_kind: u16,
            max_hops: u8,
        ) -> Result<(), KernelErrorCode> {
            if rule_id == 0
                || source_domain == 0
                || dest_domain == 0
                || event_kind == 0
                || max_hops == 0
                || max_hops > PLUMBER_MAX_HOPS
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.find_rule(rule_id).is_some() {
                return Err(KernelErrorCode::ProviderConflict);
            }
            let Some(slot) = self.rule_active.alloc() else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            self.rule_ids[slot] = rule_id;
            self.rules[slot] = PlumberRule {
                rule_id,
                source_domain,
                dest_domain,
                event_kind,
                max_hops,
            };
            Ok(())
        }

        /// Zero-copy high-throughput dispatch referencing a pre-registered `FixedBuf` slice.
        // ALLOW_REASON: flat zero-copy dispatch fields avoiding heap wrapper allocation.
        #[allow(clippy::too_many_arguments)]
        pub fn dispatch_ref(
            &mut self,
            rule_id: u32,
            authenticated_domain: u32,
            sender_badge: u64,
            buf_slot: u16,
            buf_offset: u32,
            buf_len: u32,
            input: &PlumberDispatch,
        ) -> Result<u64, KernelErrorCode> {
            if sender_badge == 0 || authenticated_domain == 0 {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            let Some(rule) = self.find_rule(rule_id) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            if rule.source_domain != authenticated_domain || rule.event_kind != input.event_kind {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            if input.requires_approval || input.destructive {
                return Err(KernelErrorCode::ApprovalRequired);
            }
            let next_hop = input
                .hops_so_far
                .checked_add(1)
                .ok_or(KernelErrorCode::Overrun)?;
            if next_hop > rule.max_hops.min(PLUMBER_MAX_HOPS) {
                return Err(KernelErrorCode::Overrun);
            }
            if self.ref_events.is_full() {
                return Err(KernelErrorCode::BackpressureFull);
            }
            let event_id = self.next_event_id;
            self.next_event_id = self
                .next_event_id
                .checked_add(1)
                .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
            self.ref_events.push(PlumberRefEvent {
                event_id,
                rule_id,
                source_domain: authenticated_domain,
                dest_domain: rule.dest_domain,
                event_kind: rule.event_kind,
                buf_slot,
                sender_badge,
                buf_offset,
                buf_len,
                hops: next_hop,
            })?;
            Ok(event_id)
        }

        pub fn pop_ref_event(&mut self) -> Option<PlumberRefEvent> {
            self.ref_events.pop()
        }

        #[must_use]
        pub const fn pending(&self) -> usize {
            self.ref_events.len()
        }

        /// Remove all plumber rules sourced from or destined to `domain_id` on service teardown.
        pub fn remove_rules_by_domain(&mut self, domain_id: u32) -> usize {
            let mut removed = 0usize;
            for idx in self.rule_active.iter() {
                let r = self.rules[idx];
                if r.source_domain == domain_id || r.dest_domain == domain_id {
                    self.rule_active.clear(idx);
                    self.rule_ids[idx] = 0;
                    removed += 1;
                }
            }
            removed
        }
    }
}
