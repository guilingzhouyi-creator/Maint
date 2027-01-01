//! Pure `#![no_std]` Castagnoli CRC32C and panic-free little-endian byte helpers.

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

#[cfg(not(feature = "compact-crc"))]
const fn build_crc32c_tables() -> [[u32; 256]; 4] {
    let mut tables = [[0u32; 256]; 4];
    let mut i = 0usize;
    while i < 256 {
        let (mut crc, mut bit) = (i as u32, 0u8);
        while bit < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ CRC32C_POLY_REFLECTED
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 4 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
}

/// 4 KiB Slice-by-4 Castagnoli CRC32C LUT (halves L1d pressure vs 8 KiB Slice-by-8).
#[cfg(not(feature = "compact-crc"))]
const CRC32C_TABLES: [[u32; 256]; 4] = build_crc32c_tables();

#[cfg(feature = "compact-crc")]
const CRC32C_NIBBLE: [u32; 16] = {
    let (mut t, mut i) = ([0u32; 16], 0usize);
    while i < 16 {
        let (mut c, mut b) = (i as u32, 0u8);
        while b < 4 {
            c = if (c & 1) != 0 {
                (c >> 1) ^ CRC32C_POLY_REFLECTED
            } else {
                c >> 1
            };
            b += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

#[cfg(feature = "compact-crc")]
#[inline(always)]
const fn compact_step_byte(mut c: u32, b: u8) -> u32 {
    c ^= b as u32;
    c = (c >> 4) ^ CRC32C_NIBBLE[(c & 0xF) as usize];
    (c >> 4) ^ CRC32C_NIBBLE[(c & 0xF) as usize]
}

#[cfg(not(feature = "compact-crc"))]
const fn step_zero_words(mut crc_inv: u32, words: usize) -> u32 {
    let mut k = 0usize;
    while k < words {
        crc_inv = CRC32C_TABLES[3][(crc_inv & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((crc_inv >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((crc_inv >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][(crc_inv >> 24) as usize];
        k += 1;
    }
    crc_inv
}

#[cfg(not(feature = "compact-crc"))]
const fn build_shift_nibbles(zero_words: usize) -> [[u32; 16]; 8] {
    let mut tbl = [[0u32; 16]; 8];
    let mut nib = 0usize;
    while nib < 8 {
        let mut v = 0u32;
        while v < 16 {
            tbl[nib][v as usize] = step_zero_words(v << (nib * 4), zero_words);
            v += 1;
        }
        nib += 1;
    }
    tbl
}

/// 512 B GF(2) nibble matrix shifting an inverted CRC32C state by 16 zero bytes (`T^4`).
#[cfg(not(feature = "compact-crc"))]
const CRC32C_SHIFT16_NIB: [[u32; 16]; 8] = build_shift_nibbles(4);
/// 512 B GF(2) nibble matrix shifting an inverted CRC32C state by 32 zero bytes (`T^8`).
#[cfg(not(feature = "compact-crc"))]
const CRC32C_SHIFT32_NIB: [[u32; 16]; 8] = build_shift_nibbles(8);

#[cfg(not(feature = "compact-crc"))]
#[inline(always)]
const fn shift_nib(tbl: &[[u32; 16]; 8], s: u32) -> u32 {
    tbl[0][(s & 0xF) as usize]
        ^ tbl[1][((s >> 4) & 0xF) as usize]
        ^ tbl[2][((s >> 8) & 0xF) as usize]
        ^ tbl[3][((s >> 12) & 0xF) as usize]
        ^ tbl[4][((s >> 16) & 0xF) as usize]
        ^ tbl[5][((s >> 20) & 0xF) as usize]
        ^ tbl[6][((s >> 24) & 0xF) as usize]
        ^ tbl[7][((s >> 28) & 0xF) as usize]
}

#[cfg(not(feature = "compact-crc"))]
#[inline(always)]
const fn step_u32_inline(crc_inv: u32, word_le: u32) -> u32 {
    let x = crc_inv ^ word_le;
    CRC32C_TABLES[3][(x & 0xFF) as usize]
        ^ CRC32C_TABLES[2][((x >> 8) & 0xFF) as usize]
        ^ CRC32C_TABLES[1][((x >> 16) & 0xFF) as usize]
        ^ CRC32C_TABLES[0][(x >> 24) as usize]
}

/// 3-lane GF(2)-parallel seeded CRC32C over 10 `u32` words (40 B payload after 4 B magic seed).
#[cfg_attr(not(feature = "compact-crc"), inline)]
#[cfg_attr(feature = "compact-crc", inline(never))]
#[must_use]
pub const fn crc32c_words10_seeded(seed_inv: u32, w: [u32; 10]) -> u32 {
    #[cfg(feature = "compact-crc")]
    {
        let mut h = Crc32cHasher::from_raw_seed(seed_inv);
        h.write_u32_words(&w);
        h.finish()
    }
    #[cfg(not(feature = "compact-crc"))]
    {
        let a_s = shift_nib(
            &CRC32C_SHIFT32_NIB,
            step_u32_inline(step_u32_inline(seed_inv, w[0]), w[1]),
        );
        let (mut b, mut c) = (0u32, 0u32);
        let mut i = 0usize;
        while i < 4 {
            b = step_u32_inline(b, w[2 + i]);
            c = step_u32_inline(c, w[6 + i]);
            i += 1;
        }
        !(a_s ^ shift_nib(&CRC32C_SHIFT16_NIB, b) ^ c)
    }
}

/// 4-lane GF(2)-parallel seeded CRC32C over 14 `u32` words (56 B payload after 4 B magic seed).
#[cfg_attr(not(feature = "compact-crc"), inline)]
#[cfg_attr(feature = "compact-crc", inline(never))]
#[must_use]
pub const fn crc32c_words14_seeded(seed_inv: u32, w: [u32; 14]) -> u32 {
    #[cfg(feature = "compact-crc")]
    {
        let mut h = Crc32cHasher::from_raw_seed(seed_inv);
        h.write_u32_words(&w);
        h.finish()
    }
    #[cfg(not(feature = "compact-crc"))]
    {
        let a_s = shift_nib(
            &CRC32C_SHIFT16_NIB,
            step_u32_inline(step_u32_inline(seed_inv, w[0]), w[1]),
        );
        let (mut b, mut c, mut d) = (0u32, 0u32, 0u32);
        let mut i = 0usize;
        while i < 4 {
            b = step_u32_inline(b, w[2 + i]);
            c = step_u32_inline(c, w[6 + i]);
            d = step_u32_inline(d, w[10 + i]);
            i += 1;
        }
        !(shift_nib(&CRC32C_SHIFT32_NIB, a_s ^ b) ^ shift_nib(&CRC32C_SHIFT16_NIB, c) ^ d)
    }
}

/// Incremental Castagnoli CRC32C update over a byte slice (zero `unsafe`, zero SIMD).
#[cfg_attr(not(feature = "compact-crc"), inline)]
#[cfg_attr(feature = "compact-crc", inline(never))]
#[must_use]
pub const fn crc32c_update(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut crc = !crc_in;
    #[cfg(feature = "compact-crc")]
    {
        let mut i = 0usize;
        while i < bytes.len() {
            crc = compact_step_byte(crc, bytes[i]);
            i += 1;
        }
        !crc
    }
    #[cfg(not(feature = "compact-crc"))]
    {
        let (t0, t1, t2, t3) = (
            &CRC32C_TABLES[0],
            &CRC32C_TABLES[1],
            &CRC32C_TABLES[2],
            &CRC32C_TABLES[3],
        );
        let mut i = 0usize;
        while i + 4 <= bytes.len() {
            crc ^= u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
            crc = t3[(crc & 0xFF) as usize]
                ^ t2[((crc >> 8) & 0xFF) as usize]
                ^ t1[((crc >> 16) & 0xFF) as usize]
                ^ t0[(crc >> 24) as usize];
            i += 4;
        }
        while i < bytes.len() {
            crc = (crc >> 8) ^ t0[((crc ^ (bytes[i] as u32)) & 0xFF) as usize];
            i += 1;
        }
        !crc
    }
}

/// Pure `#![no_std]` Castagnoli CRC32C (`0x82F6_3B78`, zero `unsafe`, zero FPU/SIMD).
#[inline]
#[must_use]
pub const fn crc32c_abi(bytes: &[u8]) -> u32 {
    crc32c_update(0, bytes)
}

/// Fold one little-endian `u32` word directly into an inverted CRC32C accumulator.
#[cfg_attr(not(feature = "compact-crc"), inline)]
#[cfg_attr(feature = "compact-crc", inline(never))]
#[must_use]
pub const fn crc32c_step_u32(crc_inv: u32, word_le: u32) -> u32 {
    #[cfg(feature = "compact-crc")]
    {
        !crc32c_update(!crc_inv, &word_le.to_le_bytes())
    }
    #[cfg(not(feature = "compact-crc"))]
    {
        let x = crc_inv ^ word_le;
        CRC32C_TABLES[3][(x & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((x >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((x >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][(x >> 24) as usize]
    }
}

/// Fold one little-endian `u64` word (two `u32` steps) into an inverted CRC32C accumulator.
#[inline]
#[must_use]
pub const fn crc32c_step_u64(crc_inv: u32, word_le: u64) -> u32 {
    let lo = crc32c_step_u32(crc_inv, word_le as u32);
    crc32c_step_u32(lo, (word_le >> 32) as u32)
}

/// Streaming Slice-by-4 Castagnoli CRC32C hasher (register-fed, zero stack staging buffer).
#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
pub struct Crc32cHasher(u32);

impl Default for Crc32cHasher {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32cHasher {
    #[inline(always)]
    #[must_use]
    pub const fn new() -> Self {
        Self(!0u32)
    }

    /// Initialize from a pre-folded inverted CRC32C seed (`!crc32c_const(prefix_bytes)`).
    #[inline(always)]
    #[must_use]
    pub const fn from_raw_seed(raw_inv: u32) -> Self {
        Self(raw_inv)
    }

    /// Compute a compile-time pre-folded inverted seed for a constant header prefix.
    #[inline(always)]
    #[must_use]
    pub const fn const_seed(prefix: &[u8]) -> u32 {
        !crc32c_const(prefix)
    }

    #[inline]
    pub const fn write_u32(&mut self, word_le: u32) {
        self.0 = crc32c_step_u32(self.0, word_le);
    }

    #[inline]
    pub const fn write_u64(&mut self, word_le: u64) {
        self.0 = crc32c_step_u64(self.0, word_le);
    }

    /// Compact shared loop over `u32` words (keeps bare-metal `.text` small for large descriptors).
    #[inline(never)]
    pub const fn write_u32_words(&mut self, words: &[u32]) {
        let mut crc = self.0;
        let mut i = 0usize;
        while i < words.len() {
            crc = crc32c_step_u32(crc, words[i]);
            i += 1;
        }
        self.0 = crc;
    }

    #[inline(always)]
    pub const fn write_u16_pair(&mut self, lo: u16, hi: u16) {
        self.write_u32((lo as u32) | ((hi as u32) << 16));
    }

    #[inline(always)]
    pub const fn write_u16_u8_u8(&mut self, lo: u16, b2: u8, b3: u8) {
        self.write_u32((lo as u32) | ((b2 as u32) << 16) | ((b3 as u32) << 24));
    }

    #[inline(always)]
    pub const fn write_u8_u8_u16(&mut self, b0: u8, b1: u8, hi: u16) {
        self.write_u32((b0 as u32) | ((b1 as u32) << 8) | ((hi as u32) << 16));
    }

    #[inline]
    pub const fn write_bytes(&mut self, bytes: &[u8]) {
        self.0 = !crc32c_update(!self.0, bytes);
    }

    #[inline(always)]
    #[must_use]
    pub const fn finish(self) -> u32 {
        !self.0
    }
}

/// Compile-time Castagnoli CRC32C update using only the 1 KiB base table (`CRC32C_TABLES[0]`).
#[inline]
#[must_use]
pub const fn crc32c_update_const(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut crc = !crc_in;
    let mut i = 0usize;
    while i < bytes.len() {
        #[cfg(feature = "compact-crc")]
        {
            crc = compact_step_byte(crc, bytes[i]);
        }
        #[cfg(not(feature = "compact-crc"))]
        {
            crc = (crc >> 8) ^ CRC32C_TABLES[0][((crc ^ (bytes[i] as u32)) & 0xFF) as usize];
        }
        i += 1;
    }
    !crc
}

/// Compile-time Castagnoli CRC32C (`const fn`, bit-identical to [`crc32c_abi`]).
#[inline]
#[must_use]
pub const fn crc32c_const(bytes: &[u8]) -> u32 {
    crc32c_update_const(0, bytes)
}

pub use crate::codec_bytes::{
    is_all_zero, is_all_zero_fast, pack_u64_pair, read_u16_le, read_u32_le, read_u64_le,
    wrap_ring_index, write_bytes,
};

/// Fail-closed half-open `[start, start + len)` range overlap predicate (single source of truth).
/// Overflowing intervals are treated conservatively as overlapping.
#[inline(always)]
#[must_use]
pub const fn ranges_overlap_u64(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

// ── Consolidated Submodule: `policy_desc` ─────────────────────────────────────
/// Zero-allocation static policy descriptor (StaticPolicyDesc).
pub mod policy_desc {
    use crate::codec::{
        crc32c_abi, crc32c_update, read_u16_le, read_u32_le, read_u64_le, write_bytes,
    };
    use crate::constants::{
        ABI_POLICY_DESC_MAGIC, ABI_VERSION, KERN_MAX_BUDGET_DEPTH, SVC_MAX_DELEGATION_DEPTH,
        SVC_MAX_POLICY_BINDINGS, SVC_MAX_POLICY_CEILINGS, SVC_MAX_POLICY_PREFIXES,
        SVC_POLICY_ID_BYTES, SVC_POLICY_SCHEMA_VERSION,
    };
    use crate::crypto::domain_hash;
    use crate::error::KernelErrorCode;
    use crate::policy::{
        PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix, tail_all_zero_64,
    };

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
}
