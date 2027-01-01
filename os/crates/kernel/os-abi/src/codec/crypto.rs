//! Pure `#![no_std]`, zero-allocation SHA-256 (FIPS 180-4) and constant-time equality.

#[rustfmt::skip]
const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

#[rustfmt::skip]
const H0: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];

/// Pure `#![no_std]` incremental SHA-256 hasher (zero allocations, zero `unsafe`).
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub const fn update(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        let mut off = 0usize;
        let len = data.len();
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if len < need {
                let mut i = 0usize;
                while i < len {
                    self.buf[self.buf_len + i] = data[i];
                    i += 1;
                }
                self.buf_len += len;
                return;
            }
            let mut i = 0usize;
            while i < need {
                self.buf[self.buf_len + i] = data[i];
                i += 1;
            }
            let block = self.buf;
            sha256_compress_block(&mut self.state, &block);
            self.buf_len = 0;
            off = need;
        }
        while off + 64 <= len {
            let mut block = [0u8; 64];
            let mut i = 0usize;
            while i < 64 {
                block[i] = data[off + i];
                i += 1;
            }
            sha256_compress_block(&mut self.state, &block);
            off += 64;
        }
        let rem = len - off;
        if rem > 0 {
            let mut i = 0usize;
            while i < rem {
                self.buf[i] = data[off + i];
                i += 1;
            }
            self.buf_len = rem;
        }
    }

    #[must_use]
    pub const fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            let mut i = self.buf_len;
            while i < 64 {
                self.buf[i] = 0;
                i += 1;
            }
            let block = self.buf;
            sha256_compress_block(&mut self.state, &block);
            self.buf_len = 0;
        }
        let mut i = self.buf_len;
        while i < 56 {
            self.buf[i] = 0;
            i += 1;
        }
        let bl = bit_len.to_be_bytes();
        let mut k = 0usize;
        while k < 8 {
            self.buf[56 + k] = bl[k];
            k += 1;
        }
        let block = self.buf;
        sha256_compress_block(&mut self.state, &block);
        state_to_bytes(self.state)
    }
}

/// Single 64-byte FIPS 180-4 SHA-256 block compression function (`#![no_std]`, zero `unsafe`).
/// Uses a compact 16-word rolling schedule (zero heap, ~350 B `.text` for UEFI/Ring 0 footprint).
#[cfg_attr(target_os = "none", inline(never))]
pub const fn sha256_compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 16];
    let mut j = 0usize;
    while j < 16 {
        let o = j * 4;
        w[j] = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        j += 1;
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    let mut i = 0usize;
    while i < 64 {
        let wi = if i < 16 {
            w[i]
        } else {
            let idx = i & 15;
            let w15 = w[(idx + 1) & 15];
            let w2 = w[(idx + 14) & 15];
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            let next = w[idx]
                .wrapping_add(s0)
                .wrapping_add(w[(idx + 9) & 15])
                .wrapping_add(s1);
            w[idx] = next;
            next
        };
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(wi);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
        i += 1;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Precomputed FIPS 180-4 SHA-256 digest of the empty byte slice `b""`.
pub const SHA256_EMPTY: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

#[inline(always)]
const fn state_to_bytes(state: [u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0usize;
    while i < 8 {
        let b = state[i].to_be_bytes();
        let o = i * 4;
        out[o] = b[0];
        out[o + 1] = b[1];
        out[o + 2] = b[2];
        out[o + 3] = b[3];
        i += 1;
    }
    out
}

/// One-shot SHA-256 over `data` (usable in `const` evaluation and runtime).
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Single-block SHA-256 fastpath for `<= 55 B` inputs (0 `Sha256` framing/padding struct on stack;
/// automatically falls back to `sha256` for `> 55 B`).
#[cfg_attr(not(target_os = "none"), inline)]
#[must_use]
pub const fn sha256_one_block(data: &[u8]) -> [u8; 32] {
    #[cfg(target_os = "none")]
    {
        sha256(data)
    }
    #[cfg(not(target_os = "none"))]
    {
        if data.len() > 55 {
            return sha256(data);
        }
        let mut block = [0u8; 64];
        let mut i = 0usize;
        while i < data.len() {
            block[i] = data[i];
            i += 1;
        }
        block[data.len()] = 0x80;
        let bl = ((data.len() as u64) * 8).to_be_bytes();
        let mut k = 0usize;
        while k < 8 {
            block[56 + k] = bl[k];
            k += 1;
        }
        let mut state = H0;
        sha256_compress_block(&mut state, &block);
        state_to_bytes(state)
    }
}

/// Direct 2-block RFC 6962 internal node hash (`SHA-256(0x01 || left[32] || right[32])`),
/// bypassing `Sha256` framing/padding state overhead (100% bit-identical to `sha256`).
#[must_use]
pub const fn sha256_rfc6962_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut state = H0;
    let mut b0 = [0u8; 64];
    b0[0] = 0x01;
    let mut i = 0usize;
    while i < 32 {
        b0[1 + i] = left[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < 31 {
        b0[33 + j] = right[j];
        j += 1;
    }
    sha256_compress_block(&mut state, &b0);

    let mut b1 = [0u8; 64];
    b1[0] = right[31];
    b1[1] = 0x80;
    // 65 bytes = 520 bits = 0x0208.
    b1[62] = 0x02;
    b1[63] = 0x08;
    sha256_compress_block(&mut state, &b1);
    state_to_bytes(state)
}

/// Direct 2-block RFC 6962 leaf hash over a 96-byte audit record (`SHA-256(0x00 || raw[96])`).
#[must_use]
pub const fn sha256_rfc6962_leaf_96(raw: &[u8; 96]) -> [u8; 32] {
    let mut state = H0;
    let mut b0 = [0u8; 64];
    b0[0] = 0x00;
    let mut i = 0usize;
    while i < 63 {
        b0[1 + i] = raw[i];
        i += 1;
    }
    sha256_compress_block(&mut state, &b0);

    let mut b1 = [0u8; 64];
    let mut j = 0usize;
    while j < 33 {
        b1[j] = raw[63 + j];
        j += 1;
    }
    b1[33] = 0x80;
    // 97 bytes = 776 bits = 0x0308.
    b1[62] = 0x03;
    b1[63] = 0x08;
    sha256_compress_block(&mut state, &b1);
    state_to_bytes(state)
}

/// Domain-separated SHA-256 (`H(domain || 0x00 || data)`).
#[must_use]
pub const fn domain_hash(domain: &[u8], data: &[u8]) -> [u8; 32] {
    #[cfg(not(target_os = "none"))]
    {
        let total = domain.len().saturating_add(1).saturating_add(data.len());
        if total <= 55 {
            let mut block = [0u8; 64];
            let mut i = 0usize;
            while i < domain.len() {
                block[i] = domain[i];
                i += 1;
            }
            block[domain.len()] = 0;
            let data_start = domain.len() + 1;
            let mut j = 0usize;
            while j < data.len() {
                block[data_start + j] = data[j];
                j += 1;
            }
            block[total] = 0x80;
            let bl = ((total as u64) * 8).to_be_bytes();
            let mut k = 0usize;
            while k < 8 {
                block[56 + k] = bl[k];
                k += 1;
            }
            let mut state = H0;
            sha256_compress_block(&mut state, &block);
            return state_to_bytes(state);
        }
    }
    let mut h = Sha256::new();
    h.update(domain);
    h.update(&[0u8]);
    h.update(data);
    h.finalize()
}

/// Constant-time equality for secrets (nonces, MAC comparisons).
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    #[cfg(not(target_os = "none"))]
    while i + 8 <= a.len() {
        diff |= (a[i] ^ b[i])
            | (a[i + 1] ^ b[i + 1])
            | (a[i + 2] ^ b[i + 2])
            | (a[i + 3] ^ b[i + 3])
            | (a[i + 4] ^ b[i + 4])
            | (a[i + 5] ^ b[i + 5])
            | (a[i + 6] ^ b[i + 6])
            | (a[i + 7] ^ b[i + 7]);
        i += 8;
    }
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Reject all-zero or single-byte-repeated entropy/nonce buffers.
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn is_entropy_healthy(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let first = bytes[0];
    let mut any_nonzero = false;
    let mut any_diff = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        any_nonzero |= b != 0;
        any_diff |= b != first;
        i += 1;
    }
    any_nonzero && any_diff
}

/// Decode a single ASCII hexadecimal nibble.
#[inline]
#[must_use]
pub const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Pure `#![no_std]`, zero-alloc RFC 2104 HMAC-SHA256 over `(key, domain, data)`.
/// Domain separation prevents cross-protocol tag reuse (`domain || 0x00 || data`).
#[must_use]
pub const fn hmac_sha256_domain(key: &[u8], domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut kh = Sha256::new();
        kh.update(key);
        let digest = kh.finalize();
        let mut i = 0usize;
        while i < 32 {
            k_block[i] = digest[i];
            i += 1;
        }
    } else {
        let mut i = 0usize;
        while i < key.len() {
            k_block[i] = key[i];
            i += 1;
        }
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    let mut i = 0usize;
    while i < 64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
        i += 1;
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    if !domain.is_empty() {
        inner.update(domain);
        inner.update(&[0u8]);
    }
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Pure `#![no_std]` RFC 2104 HMAC-SHA256 (`hmac_sha256_domain(key, b"", data)`).
#[must_use]
pub const fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_domain(key, b"", data)
}

/// Constant-time verification of domain-separated HMAC-SHA256 tag.
#[must_use]
pub const fn verify_hmac_sha256_domain(
    key: &[u8],
    domain: &[u8],
    data: &[u8],
    expected_tag: &[u8; 32],
) -> bool {
    let computed = hmac_sha256_domain(key, domain, data);
    ct_eq(&computed, expected_tag)
}

// ── Consolidated Submodule: `tlv` ─────────────────────────────────────
/// Canonical ascending-tag TLV argument codec and single-pass dispatch metadata extraction
/// (`#![no_std]`, zero-alloc, panic-free).
pub mod tlv {
    use crate::bus_payload::PayloadCursor;
    use crate::constants::{ABI_TLV_TAG_APPROVAL_ID, ABI_TLV_TAG_OP_MODE, ABI_TLV_TAG_TOOL_ID};
    use crate::error::KernelErrorCode;

    /// Maximum number of TLV items accepted in canonical args.
    pub const KERN_MAX_ARGS_TLV_ITEMS: usize = 32;

    /// Validate canonical TLV argument bytes: ascending unique tags, bounded sizes/items.
    pub fn validate_args_tlv(bytes: &[u8]) -> Result<usize, KernelErrorCode> {
        let mut cursor = PayloadCursor::new(bytes);
        let mut prev_tag = 0u16;
        let mut count = 0usize;
        while cursor.remaining() > 0 {
            if count >= KERN_MAX_ARGS_TLV_ITEMS {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let tag = cursor.read_u16_le()?;
            if tag == 0 || (count > 0 && tag <= prev_tag) {
                return Err(KernelErrorCode::InvalidField);
            }
            let len = usize::from(cursor.read_u16_le()?);
            let _ = cursor.read_bytes(len)?;
            prev_tag = tag;
            count += 1;
        }
        Ok(count)
    }

    /// Encode canonical TLV arguments from ordered `(tag, value)` slices.
    pub fn encode_args_tlv(
        items: &[(u16, &[u8])],
        out: &mut [u8],
    ) -> Result<usize, KernelErrorCode> {
        if items.len() > KERN_MAX_ARGS_TLV_ITEMS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let mut pos = 0usize;
        let mut prev_tag = 0u16;
        for (idx, (tag, value)) in items.iter().enumerate() {
            if *tag == 0 || (idx > 0 && *tag <= prev_tag) {
                return Err(KernelErrorCode::InvalidField);
            }
            let vlen = u16::try_from(value.len()).map_err(|_| KernelErrorCode::InvalidLength)?;
            let end = pos
                .checked_add(4)
                .and_then(|p| p.checked_add(value.len()))
                .ok_or(KernelErrorCode::InvalidLength)?;
            let dst = out
                .get_mut(pos..end)
                .ok_or(KernelErrorCode::BufferTooSmall)?;
            dst[0..2].copy_from_slice(&tag.to_le_bytes());
            dst[2..4].copy_from_slice(&vlen.to_le_bytes());
            dst[4..].copy_from_slice(value);
            pos = end;
            prev_tag = *tag;
        }
        Ok(pos)
    }

    /// Lookup a single canonical TLV tag after validating canonical ordering and bounds.
    pub fn find_tlv_value(bytes: &[u8], target_tag: u16) -> Result<Option<&[u8]>, KernelErrorCode> {
        if target_tag == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut cursor = PayloadCursor::new(bytes);
        let mut prev_tag = 0u16;
        let mut count = 0usize;
        let mut found = None;
        while cursor.remaining() > 0 {
            if count >= KERN_MAX_ARGS_TLV_ITEMS {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let tag = cursor.read_u16_le()?;
            if tag == 0 || (count > 0 && tag <= prev_tag) {
                return Err(KernelErrorCode::InvalidField);
            }
            let len = usize::from(cursor.read_u16_le()?);
            let value = cursor.read_bytes(len)?;
            if tag == target_tag {
                found = Some(value);
            }
            prev_tag = tag;
            count += 1;
        }
        Ok(found)
    }

    /// Read an optional little-endian `u8` from a canonical TLV tag (rejects wrong lengths).
    pub fn read_tlv_u8(bytes: &[u8], target_tag: u16) -> Result<Option<u8>, KernelErrorCode> {
        match find_tlv_value(bytes, target_tag)? {
            None => Ok(None),
            Some([v]) => Ok(Some(*v)),
            Some(_) => Err(KernelErrorCode::InvalidLength),
        }
    }

    /// Read an optional little-endian `u32` from a canonical TLV tag (rejects wrong lengths).
    pub fn read_tlv_u32(bytes: &[u8], target_tag: u16) -> Result<Option<u32>, KernelErrorCode> {
        match find_tlv_value(bytes, target_tag)? {
            None => Ok(None),
            Some(r) if r.len() == 4 => Ok(Some(u32::from_le_bytes([r[0], r[1], r[2], r[3]]))),
            Some(_) => Err(KernelErrorCode::InvalidLength),
        }
    }

    /// Read an optional little-endian `u64` from a canonical TLV tag (rejects wrong lengths).
    pub fn read_tlv_u64(bytes: &[u8], target_tag: u16) -> Result<Option<u64>, KernelErrorCode> {
        match find_tlv_value(bytes, target_tag)? {
            None => Ok(None),
            Some(r) if r.len() == 8 => Ok(Some(u64::from_le_bytes([
                r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
            ]))),
            Some(_) => Err(KernelErrorCode::InvalidLength),
        }
    }

    /// Typed kernel dispatch metadata extracted in a single canonical TLV pass.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DispatchTlvMeta {
        pub tool_id: Option<u32>,
        pub op_mode: Option<u8>,
        pub approval_id: Option<u64>,
    }

    /// Validate canonical TLV ordering + item cap while extracting `(tool_id, op_mode, approval_id)`
    /// in a single linear pass (replaces 4 separate TLV scans on the syscall hot path).
    pub fn parse_dispatch_tlv_meta(bytes: &[u8]) -> Result<DispatchTlvMeta, KernelErrorCode> {
        let mut cursor = PayloadCursor::new(bytes);
        let mut prev_tag = 0u16;
        let mut count = 0usize;
        let mut meta = DispatchTlvMeta::default();
        while cursor.remaining() > 0 {
            if count >= KERN_MAX_ARGS_TLV_ITEMS {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let tag = cursor.read_u16_le()?;
            if tag == 0 || (count > 0 && tag <= prev_tag) {
                return Err(KernelErrorCode::InvalidField);
            }
            let len = usize::from(cursor.read_u16_le()?);
            let v = cursor.read_bytes(len)?;
            match tag {
                ABI_TLV_TAG_TOOL_ID => {
                    if v.len() != 4 {
                        return Err(KernelErrorCode::InvalidLength);
                    }
                    meta.tool_id = Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
                }
                ABI_TLV_TAG_OP_MODE => {
                    if v.len() != 1 {
                        return Err(KernelErrorCode::InvalidLength);
                    }
                    meta.op_mode = Some(v[0]);
                }
                ABI_TLV_TAG_APPROVAL_ID => {
                    if v.len() != 8 {
                        return Err(KernelErrorCode::InvalidLength);
                    }
                    meta.approval_id = Some(u64::from_le_bytes([
                        v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7],
                    ]));
                }
                _ => {}
            }
            prev_tag = tag;
            count += 1;
        }
        Ok(meta)
    }
}

// ── Consolidated Submodule: `codec_bytes` ─────────────────────────────────────
/// Panic-free `#![no_std]` little-endian byte, range, and ring-index helpers re-exported by `codec`.
pub(crate) mod codec_bytes {
    /// Panic-free little-endian `u16` reader (returns 0 if out of bounds).
    #[inline]
    #[must_use]
    pub const fn read_u16_le(buf: &[u8], off: usize) -> u16 {
        if let Some(end) = off.checked_add(2)
            && end <= buf.len()
        {
            return u16::from_le_bytes([buf[off], buf[off + 1]]);
        }
        0
    }

    /// Panic-free little-endian `u32` reader.
    #[inline]
    #[must_use]
    pub const fn read_u32_le(buf: &[u8], off: usize) -> u32 {
        if let Some(end) = off.checked_add(4)
            && end <= buf.len()
        {
            return u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        }
        0
    }

    /// Panic-free little-endian `u64` reader.
    #[inline]
    #[must_use]
    pub const fn read_u64_le(buf: &[u8], off: usize) -> u64 {
        if let Some(end) = off.checked_add(8)
            && end <= buf.len()
        {
            return u64::from_le_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ]);
        }
        0
    }

    /// Copy `src` into `dst[off..off + src.len()]` if it fits; returns `true` on success.
    #[inline]
    pub const fn write_bytes(dst: &mut [u8], off: usize, src: &[u8]) -> bool {
        let Some(end) = off.checked_add(src.len()) else {
            return false;
        };
        if end > dst.len() {
            return false;
        }
        let mut i = 0usize;
        while i < src.len() {
            dst[off + i] = src[i];
            i += 1;
        }
        true
    }

    /// Pack two `u64` words into a 16-byte little-endian summary buffer (single source of truth).
    #[inline(always)]
    #[must_use]
    pub const fn pack_u64_pair(a: u64, b: u64) -> [u8; 16] {
        let (lo, hi) = (a.to_le_bytes(), b.to_le_bytes());
        [
            lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3],
            hi[4], hi[5], hi[6], hi[7],
        ]
    }

    /// True iff every byte in `bytes` is zero.
    #[inline]
    #[must_use]
    pub const fn is_all_zero(bytes: &[u8]) -> bool {
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Word-at-a-time runtime zero check (`8 B/step` SWAR OR, zero `unsafe`).
    #[inline]
    #[must_use]
    pub fn is_all_zero_fast(bytes: &[u8]) -> bool {
        let (chunks, rem) = bytes.as_chunks::<8>();
        let mut acc = 0u64;
        for chunk in chunks {
            acc |= u64::from_ne_bytes(*chunk);
        }
        if acc != 0 {
            return false;
        }
        let mut tail = 0u8;
        for &b in rem {
            tail |= b;
        }
        tail == 0
    }

    /// Zero-division ring index wrap helper (power-of-two compiles to single bitmask AND).
    #[inline(always)]
    #[must_use]
    pub const fn wrap_ring_index<const CAP: usize>(idx: usize) -> usize {
        assert!(CAP > 0);
        if CAP.is_power_of_two() {
            idx & (CAP - 1)
        } else {
            idx % CAP
        }
    }
}
