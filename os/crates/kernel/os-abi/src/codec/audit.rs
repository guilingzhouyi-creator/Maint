//! Canonical Option-B Ring 0 audit record (`MacAuditEntry <= 96 B`) and lightweight
//! keyed symmetric PRF (`siphash24_128`) + zero-SHA T0 summary helper (`fast_summary16`).

/// Fixed 96-byte cache-aligned Ring 0 audit entry (Option B: zero Merkle tree in Ring 0).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MacAuditEntry {
    pub seq: u64,
    pub policy_epoch: u64,
    pub tool_id: u32,
    pub domain_id: u16,
    pub error_code: u16,
    pub decision: u8,
    pub reserved: [u8; 7],
    pub args_sha256_prefix: [u8; 16],
    pub uri_sha256_prefix: [u8; 16],
    pub prev_mac: [u8; 16],
    pub mac: [u8; 16],
}

const _: () = {
    assert!(core::mem::size_of::<MacAuditEntry>() <= 96);
    assert!(core::mem::size_of::<MacAuditEntry>() == 96);
    assert!(core::mem::align_of::<MacAuditEntry>() == 8);
};

impl MacAuditEntry {
    /// Deterministic 80-byte MAC input serialization (all payload + link fields excluding `mac`).
    #[must_use]
    pub fn serialize_mac_input(&self) -> [u8; 80] {
        let mut buf = [0u8; 80];
        buf[0..8].copy_from_slice(&self.seq.to_le_bytes());
        buf[8..16].copy_from_slice(&self.policy_epoch.to_le_bytes());
        buf[16..20].copy_from_slice(&self.tool_id.to_le_bytes());
        buf[20..22].copy_from_slice(&self.domain_id.to_le_bytes());
        buf[22..24].copy_from_slice(&self.error_code.to_le_bytes());
        buf[24] = self.decision;
        buf[25..32].copy_from_slice(&self.reserved);
        buf[32..48].copy_from_slice(&self.prev_mac);
        buf[48..64].copy_from_slice(&self.args_sha256_prefix);
        buf[64..80].copy_from_slice(&self.uri_sha256_prefix);
        buf
    }

    /// Zero-copy register-packed 10-word representation bit-identical to `serialize_mac_input()`.
    #[inline(always)]
    #[must_use]
    pub const fn to_mac_words10(&self) -> [u64; 10] {
        use crate::codec::read_u64_le;
        let w2 = (self.tool_id as u64)
            | ((self.domain_id as u64) << 32)
            | ((self.error_code as u64) << 48);
        let w3 = u64::from_le_bytes([
            self.decision,
            self.reserved[0],
            self.reserved[1],
            self.reserved[2],
            self.reserved[3],
            self.reserved[4],
            self.reserved[5],
            self.reserved[6],
        ]);
        [
            self.seq,
            self.policy_epoch,
            w2,
            w3,
            read_u64_le(&self.prev_mac, 0),
            read_u64_le(&self.prev_mac, 8),
            read_u64_le(&self.args_sha256_prefix, 0),
            read_u64_le(&self.args_sha256_prefix, 8),
            read_u64_le(&self.uri_sha256_prefix, 0),
            read_u64_le(&self.uri_sha256_prefix, 8),
        ]
    }
}

#[inline(always)]
const fn sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13);
    v[1] ^= v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16);
    v[3] ^= v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21);
    v[3] ^= v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17);
    v[1] ^= v[2];
    v[2] = v[2].rotate_left(32);
}

/// Single-pass standard SipHash-2-4-128 keyed directly by derived `(k0, k1)` (no raw key kept in RAM).
#[inline]
#[must_use]
pub fn siphash24_128_keyed(k0: u64, k1: u64, bytes: &[u8]) -> [u8; 16] {
    siphash24_128_k(k0, k1, bytes)
}

/// Single-pass standard SipHash-2-4-128 (`v1 ^= 0xee`, `v2 ^= 0xee`, `v1 ^= 0xdd`).
#[inline]
fn siphash24_128_k(k0: u64, k1: u64, bytes: &[u8]) -> [u8; 16] {
    let mut v = [
        k0 ^ 0x736F_6D65_7073_6575,
        k1 ^ 0x646F_7261_6E64_6F6D ^ 0xEE,
        k0 ^ 0x6C79_6765_6E65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let chunks = bytes.len() / 8;
    let mut i = 0usize;
    while i < chunks {
        let off = i * 8;
        let m = u64::from_le_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        v[3] ^= m;
        sip_round(&mut v);
        sip_round(&mut v);
        v[0] ^= m;
        i += 1;
    }
    let rem_off = chunks * 8;
    let rem = bytes.len() - rem_off;
    let mut tail = ((bytes.len() as u64) & 0xFF) << 56;
    let mut r = 0usize;
    while r < rem {
        tail |= u64::from(bytes[rem_off + r]) << (r * 8);
        r += 1;
    }
    v[3] ^= tail;
    sip_round(&mut v);
    sip_round(&mut v);
    v[0] ^= tail;

    v[2] ^= 0xEE;
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    let lo = v[0] ^ v[1] ^ v[2] ^ v[3];

    v[1] ^= 0xDD;
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    let hi = v[0] ^ v[1] ^ v[2] ^ v[3];

    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&lo.to_le_bytes());
    out[8..16].copy_from_slice(&hi.to_le_bytes());
    out
}

/// Pre-derive the `(k0, k1)` SipHash-2-4-128 key words once from a 32-byte key.
#[inline(always)]
#[must_use]
pub const fn siphash_derive_keys(key: &[u8; 32]) -> (u64, u64) {
    use crate::codec::read_u64_le;
    let k0 = read_u64_le(key, 0) ^ read_u64_le(key, 16).rotate_left(17);
    let k1 = read_u64_le(key, 8) ^ read_u64_le(key, 24).rotate_left(31);
    (k0, k1)
}

/// Register-native SipHash-2-4-128 over an exact 80-byte (`[u64; 10]`) audit payload.
/// Bit-identical to `siphash24_128(key, &entry.serialize_mac_input())` with zero byte-copy buffer.
#[inline(always)]
#[must_use]
pub fn siphash24_128_words10(k0: u64, k1: u64, words: [u64; 10]) -> [u8; 16] {
    let mut v = [
        k0 ^ 0x736F_6D65_7073_6575,
        k1 ^ 0x646F_7261_6E64_6F6D ^ 0xEE,
        k0 ^ 0x6C79_6765_6E65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    macro_rules! absorb {
        ($m:expr) => {{
            let m = $m;
            v[3] ^= m;
            sip_round(&mut v);
            sip_round(&mut v);
            v[0] ^= m;
        }};
    }
    absorb!(words[0]);
    absorb!(words[1]);
    absorb!(words[2]);
    absorb!(words[3]);
    absorb!(words[4]);
    absorb!(words[5]);
    absorb!(words[6]);
    absorb!(words[7]);
    absorb!(words[8]);
    absorb!(words[9]);
    // Exact 80-byte length trailer: `(80u64 & 0xFF) << 56`.
    absorb!(80u64 << 56);

    v[2] ^= 0xEE;
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    let lo = v[0] ^ v[1] ^ v[2] ^ v[3];

    v[1] ^= 0xDD;
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    let hi = v[0] ^ v[1] ^ v[2] ^ v[3];

    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&lo.to_le_bytes());
    out[8..16].copy_from_slice(&hi.to_le_bytes());
    out
}

/// Lightweight 128-bit keyed symmetric MAC (`SipHash-2-4-128`, single pass, zero SHA-256).
#[must_use]
pub fn siphash24_128(key: &[u8; 32], bytes: &[u8]) -> [u8; 16] {
    let (k0, k1) = siphash_derive_keys(key);
    siphash24_128_k(k0, k1, bytes)
}

/// Non-cryptographic domain-separated 16-byte summary for fast-path logging without SHA-256
/// (single-pass SipHash-2-4-128).
#[must_use]
pub fn fast_summary16(domain: &[u8; 8], bytes: &[u8]) -> [u8; 16] {
    use crate::codec::read_u64_le;
    let k0 = read_u64_le(domain, 0);
    let k1 = 0x9E37_79B9_7F4A_7C15_u64 ^ (bytes.len() as u64);
    siphash24_128_k(k0, k1, bytes)
}
