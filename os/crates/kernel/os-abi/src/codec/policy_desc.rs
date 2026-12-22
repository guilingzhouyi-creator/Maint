//! Zero-allocation static policy descriptor (StaticPolicyDesc).

use crate::codec::{crc32c_abi, crc32c_update, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    ABI_POLICY_DESC_MAGIC, ABI_VERSION, KERN_MAX_BUDGET_DEPTH, SVC_MAX_DELEGATION_DEPTH,
    SVC_MAX_POLICY_BINDINGS, SVC_MAX_POLICY_CEILINGS, SVC_MAX_POLICY_PREFIXES, SVC_POLICY_ID_BYTES,
    SVC_POLICY_SCHEMA_VERSION,
};
use crate::crypto::domain_hash;
use crate::error::KernelErrorCode;
use crate::policy::{PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix, tail_all_zero_64};

/// Serialized size of [`StaticPolicyDesc`].
pub const SVC_POLICY_DESC_BYTES: usize = 2720;
const POLICY_FIELDS_BYTES: usize = 2684;
const POLICY_CRC_OFFSET: usize = 2716;
/// Complete zero-allocation static governance policy descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticPolicyDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub deny_agent_subprocesses: u8,
    pub fail_closed_ledger: u8,
    pub schema_version: u32,
    pub default_permit_ttl_secs: u32,
    pub max_delegation_depth: u8,
    pub max_budget_depth: u8,
    pub reserved0: u16,
    pub protected_count: u16,
    pub allowed_count: u16,
    pub binding_count: u16,
    pub ceiling_count: u16,
    pub profile_id_len: u16,
    pub reserved1: u16,
    pub profile_id: [u8; SVC_POLICY_ID_BYTES],
    pub protected_uri_prefixes: [StaticUriPrefix; SVC_MAX_POLICY_PREFIXES],
    pub allowed_mutation_prefixes: [StaticUriPrefix; SVC_MAX_POLICY_PREFIXES],
    pub ceilings: [PrincipalCeiling; SVC_MAX_POLICY_CEILINGS],
    pub bindings: [StaticNamespaceBinding; SVC_MAX_POLICY_BINDINGS],
    pub policy_sha256: [u8; 32],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<StaticPolicyDesc>() == SVC_POLICY_DESC_BYTES);
    assert!(core::mem::align_of::<StaticPolicyDesc>() == 8);
    assert!(core::mem::offset_of!(StaticPolicyDesc, protected_uri_prefixes) == 96);
    assert!(core::mem::offset_of!(StaticPolicyDesc, ceilings) == 1152);
    assert!(core::mem::offset_of!(StaticPolicyDesc, bindings) == 1472);
    assert!(core::mem::offset_of!(StaticPolicyDesc, policy_sha256) == POLICY_FIELDS_BYTES);
    assert!(core::mem::offset_of!(StaticPolicyDesc, crc32c) == POLICY_CRC_OFFSET);
};

impl StaticPolicyDesc {
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            magic: ABI_POLICY_DESC_MAGIC,
            abi_version: ABI_VERSION,
            deny_agent_subprocesses: 1,
            fail_closed_ledger: 1,
            schema_version: SVC_POLICY_SCHEMA_VERSION,
            default_permit_ttl_secs: 60,
            max_delegation_depth: SVC_MAX_DELEGATION_DEPTH,
            max_budget_depth: KERN_MAX_BUDGET_DEPTH,
            reserved0: 0,
            protected_count: 0,
            allowed_count: 0,
            binding_count: 0,
            ceiling_count: 0,
            profile_id_len: 0,
            reserved1: 0,
            profile_id: [0u8; SVC_POLICY_ID_BYTES],
            protected_uri_prefixes: [StaticUriPrefix::empty(); SVC_MAX_POLICY_PREFIXES],
            allowed_mutation_prefixes: [StaticUriPrefix::empty(); SVC_MAX_POLICY_PREFIXES],
            ceilings: [PrincipalCeiling::zeroed(); SVC_MAX_POLICY_CEILINGS],
            bindings: [StaticNamespaceBinding::zeroed(); SVC_MAX_POLICY_BINDINGS],
            policy_sha256: [0u8; 32],
            crc32c: 0,
        }
    }

    fn encode_fields(&self) -> [u8; SVC_POLICY_DESC_BYTES] {
        let mut out = [0u8; SVC_POLICY_DESC_BYTES];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(
            &mut out,
            6,
            &[self.deny_agent_subprocesses, self.fail_closed_ledger],
        );
        let _ = write_bytes(&mut out, 8, &self.schema_version.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.default_permit_ttl_secs.to_le_bytes());
        let _ = write_bytes(
            &mut out,
            16,
            &[self.max_delegation_depth, self.max_budget_depth],
        );
        let _ = write_bytes(&mut out, 18, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.protected_count.to_le_bytes());
        let _ = write_bytes(&mut out, 22, &self.allowed_count.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.binding_count.to_le_bytes());
        let _ = write_bytes(&mut out, 26, &self.ceiling_count.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.profile_id_len.to_le_bytes());
        let _ = write_bytes(&mut out, 30, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.profile_id);
        let mut pos = 96usize;
        for p in &self.protected_uri_prefixes {
            let _ = write_bytes(&mut out, pos, &p.len.to_le_bytes());
            let _ = write_bytes(&mut out, pos + 2, &p.bytes);
            pos += 66;
        }
        for p in &self.allowed_mutation_prefixes {
            let _ = write_bytes(&mut out, pos, &p.len.to_le_bytes());
            let _ = write_bytes(&mut out, pos + 2, &p.bytes);
            pos += 66;
        }
        for c in &self.ceilings {
            let _ = write_bytes(
                &mut out,
                pos,
                &[
                    c.kind,
                    c.max_tier,
                    c.require_elicitation_for_t2,
                    c.allow_subprocesses,
                ],
            );
            let _ = write_bytes(&mut out, pos + 8, &c.max_targets.to_le_bytes());
            let _ = write_bytes(&mut out, pos + 16, &c.max_bytes.to_le_bytes());
            let _ = write_bytes(&mut out, pos + 24, &c.max_deletes.to_le_bytes());
            let _ = write_bytes(&mut out, pos + 32, &c.max_subprocesses.to_le_bytes());
            let _ = write_bytes(&mut out, pos + 36, &c.reserved.to_le_bytes());
            pos += 40;
        }
        for b in &self.bindings {
            for p in [&b.mount_prefix, &b.provider_scheme, &b.target_root] {
                let _ = write_bytes(&mut out, pos, &p.len.to_le_bytes());
                let _ = write_bytes(&mut out, pos + 2, &p.bytes);
                pos += 66;
            }
            let _ = write_bytes(&mut out, pos, &[b.read_only, b.flags]);
            let _ = write_bytes(&mut out, pos + 2, &b.reserved.to_le_bytes());
            pos += 4;
        }
        out
    }

    /// Seal canonical digest and CRC fields after mutating policy fields (single pass).
    pub fn seal(&mut self) {
        let mut fields = self.encode_fields();
        let digest = domain_hash(
            crate::constants::ABI_DOM_POLICY_V2,
            &fields[..POLICY_FIELDS_BYTES],
        );
        self.policy_sha256 = digest;
        let _ = write_bytes(&mut fields, POLICY_FIELDS_BYTES, &digest);
        self.crc32c = crc32c_abi(&fields[..POLICY_CRC_OFFSET]);
    }

    /// Canonical policy SHA-256 digest computed over deterministic serialized fields.
    #[must_use]
    pub fn compute_policy_sha256(&self) -> [u8; 32] {
        let fields = self.encode_fields();
        domain_hash(
            crate::constants::ABI_DOM_POLICY_V2,
            &fields[..POLICY_FIELDS_BYTES],
        )
    }

    /// Encode to little-endian bytes (fields + canonical digest + CRC32C).
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; SVC_POLICY_DESC_BYTES] {
        let mut out = self.encode_fields();
        let digest = domain_hash(
            crate::constants::ABI_DOM_POLICY_V2,
            &out[..POLICY_FIELDS_BYTES],
        );
        let _ = write_bytes(&mut out, POLICY_FIELDS_BYTES, &digest);
        let crc = crc32c_abi(&out[..POLICY_CRC_OFFSET]);
        let _ = write_bytes(&mut out, POLICY_CRC_OFFSET, &crc.to_le_bytes());
        out
    }

    /// Decode from bytes without trusting stored digest/CRC until [`Self::validate`].
    #[must_use]
    pub fn from_le_bytes(buf: &[u8]) -> Self {
        let mut profile_id = [0u8; SVC_POLICY_ID_BYTES];
        let _ = write_bytes(&mut profile_id, 0, &buf[32..96]);
        let mut protected = [StaticUriPrefix::empty(); SVC_MAX_POLICY_PREFIXES];
        let mut allowed = [StaticUriPrefix::empty(); SVC_MAX_POLICY_PREFIXES];
        let mut ceilings = [PrincipalCeiling::zeroed(); SVC_MAX_POLICY_CEILINGS];
        let mut bindings = [StaticNamespaceBinding::zeroed(); SVC_MAX_POLICY_BINDINGS];
        let mut pos = 96usize;
        for slot in &mut protected {
            slot.len = read_u16_le(buf, pos);
            let _ = write_bytes(&mut slot.bytes, 0, &buf[pos + 2..pos + 66]);
            pos += 66;
        }
        for slot in &mut allowed {
            slot.len = read_u16_le(buf, pos);
            let _ = write_bytes(&mut slot.bytes, 0, &buf[pos + 2..pos + 66]);
            pos += 66;
        }
        for slot in &mut ceilings {
            slot.kind = *buf.get(pos).unwrap_or(&0);
            slot.max_tier = *buf.get(pos + 1).unwrap_or(&0);
            slot.require_elicitation_for_t2 = *buf.get(pos + 2).unwrap_or(&0);
            slot.allow_subprocesses = *buf.get(pos + 3).unwrap_or(&0);
            slot.max_targets = read_u64_le(buf, pos + 8);
            slot.max_bytes = read_u64_le(buf, pos + 16);
            slot.max_deletes = read_u64_le(buf, pos + 24);
            slot.max_subprocesses = read_u32_le(buf, pos + 32);
            slot.reserved = read_u32_le(buf, pos + 36);
            pos += 40;
        }
        for slot in &mut bindings {
            for target in [
                &mut slot.mount_prefix,
                &mut slot.provider_scheme,
                &mut slot.target_root,
            ] {
                target.len = read_u16_le(buf, pos);
                let _ = write_bytes(&mut target.bytes, 0, &buf[pos + 2..pos + 66]);
                pos += 66;
            }
            slot.read_only = *buf.get(pos).unwrap_or(&0);
            slot.flags = *buf.get(pos + 1).unwrap_or(&0);
            slot.reserved = read_u16_le(buf, pos + 2);
            pos += 4;
        }
        let mut policy_sha256 = [0u8; 32];
        let _ = write_bytes(
            &mut policy_sha256,
            0,
            &buf[POLICY_FIELDS_BYTES..POLICY_CRC_OFFSET],
        );
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            deny_agent_subprocesses: *buf.get(6).unwrap_or(&0),
            fail_closed_ledger: *buf.get(7).unwrap_or(&0),
            schema_version: read_u32_le(buf, 8),
            default_permit_ttl_secs: read_u32_le(buf, 12),
            max_delegation_depth: *buf.get(16).unwrap_or(&0),
            max_budget_depth: *buf.get(17).unwrap_or(&0),
            reserved0: read_u16_le(buf, 18),
            protected_count: read_u16_le(buf, 20),
            allowed_count: read_u16_le(buf, 22),
            binding_count: read_u16_le(buf, 24),
            ceiling_count: read_u16_le(buf, 26),
            profile_id_len: read_u16_le(buf, 28),
            reserved1: read_u16_le(buf, 30),
            profile_id,
            protected_uri_prefixes: protected,
            allowed_mutation_prefixes: allowed,
            ceilings,
            bindings,
            policy_sha256,
            crc32c: read_u32_le(buf, POLICY_CRC_OFFSET),
        }
    }

    /// Validate structural invariants, digest, and CRC.
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_POLICY_DESC_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.deny_agent_subprocesses != 1 || self.fail_closed_ledger != 1 {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        if self.schema_version != SVC_POLICY_SCHEMA_VERSION {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        if self.default_permit_ttl_secs == 0
            || self.max_delegation_depth > SVC_MAX_DELEGATION_DEPTH
            || self.max_budget_depth > KERN_MAX_BUDGET_DEPTH
        {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        if usize::from(self.protected_count) > SVC_MAX_POLICY_PREFIXES
            || usize::from(self.allowed_count) > SVC_MAX_POLICY_PREFIXES
            || usize::from(self.ceiling_count) > SVC_MAX_POLICY_CEILINGS
            || usize::from(self.binding_count) > SVC_MAX_POLICY_BINDINGS
        {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        let pid_len = usize::from(self.profile_id_len);
        if pid_len == 0 || pid_len > SVC_POLICY_ID_BYTES {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        let mut pid_i = 0usize;
        while pid_i < pid_len {
            let b = self.profile_id[pid_i];
            if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
                return Err(KernelErrorCode::InvalidPolicy);
            }
            pid_i += 1;
        }
        if !tail_all_zero_64(&self.profile_id, pid_len) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        for (i, p) in self.protected_uri_prefixes.iter().enumerate() {
            if i < usize::from(self.protected_count) {
                p.validate()?;
            } else if !p.is_empty() {
                return Err(KernelErrorCode::ReservedNonZero);
            }
        }
        for (i, p) in self.allowed_mutation_prefixes.iter().enumerate() {
            if i < usize::from(self.allowed_count) {
                p.validate()?;
            } else if !p.is_empty() {
                return Err(KernelErrorCode::ReservedNonZero);
            }
        }
        for (i, c) in self.ceilings.iter().enumerate() {
            if i < usize::from(self.ceiling_count) {
                c.validate()?;
                for prev in self.ceilings.iter().take(i) {
                    if prev.kind == c.kind {
                        return Err(KernelErrorCode::InvalidPolicy);
                    }
                }
            } else if *c != PrincipalCeiling::zeroed() {
                return Err(KernelErrorCode::ReservedNonZero);
            }
        }
        for (i, b) in self.bindings.iter().enumerate() {
            if i < usize::from(self.binding_count) {
                b.validate()?;
            } else if !b.is_zeroed() {
                return Err(KernelErrorCode::ReservedNonZero);
            }
        }
        if self.protected_count == 0 {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        if self.ceiling_count == 0 {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        self.verify_seal()
    }

    /// Verify canonical SHA-256 digest and CRC32C seal in one single pass (zero double-hash).
    pub fn verify_seal(&self) -> Result<(), KernelErrorCode> {
        let fields = self.encode_fields();
        let digest = domain_hash(
            crate::constants::ABI_DOM_POLICY_V2,
            &fields[..POLICY_FIELDS_BYTES],
        );
        if !crate::crypto::ct_eq(&digest, &self.policy_sha256) {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let crc = crc32c_update(crc32c_abi(&fields[..POLICY_FIELDS_BYTES]), &digest);
        if crc != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
