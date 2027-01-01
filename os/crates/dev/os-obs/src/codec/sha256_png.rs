//! Zero-dependency SHA-256 hex helper (backed by `os_abi::codec::sha256`) and pure-Rust
//! RFC 1950 / ISO 15948 PNG encoder (IEEE CRC32 + Adler-32 + DEFLATE stored blocks, 0 external deps).

use os_abi::codec::crypto::Sha256;

/// Compute lowercase 64-char hex SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    bytes_to_hex(&h.finalize())
}

/// Convert a 32-byte digest into lowercase hex string.
#[must_use]
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Standard IEEE 802.3 CRC32 (required by PNG chunks).
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// RFC 1950 Adler-32 checksum over uncompressed scanline bytes.
#[must_use]
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let (mut s1, mut s2) = (1u32, 0u32);
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encode an RGB24 buffer (`width * height * 3` bytes) into a valid standard PNG image using
/// zero external crates (PNG filter type 0 + zlib DEFLATE stored blocks).
/// Returns `None` if `rgb.len() != width * height * 3` or dimensions are zero.
#[must_use]
pub fn encode_rgb24_png(width: u32, height: u32, rgb: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 {
        return None;
    }
    let row_bytes = (width as usize).checked_mul(3)?;
    let expected = row_bytes.checked_mul(height as usize)?;
    if rgb.len() != expected {
        return None;
    }
    let scan_row = row_bytes + 1;
    let raw_len = scan_row.checked_mul(height as usize)?;
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..(height as usize) {
        raw.push(0u8); // Filter type 0 (None)
        let start = y * row_bytes;
        raw.extend_from_slice(&rgb[start..start + row_bytes]);
    }

    // Wrap raw scanlines in RFC 1950 zlib stream with RFC 1951 stored DEFLATE blocks (<= 65535 B).
    let max_blk = 65_535usize;
    let blocks = raw.len().div_ceil(max_blk).max(1);
    let mut zdata = Vec::with_capacity(2 + raw.len() + blocks * 5 + 4);
    zdata.push(0x78); // CMF: DEFLATE, 32 KiB window
    zdata.push(0x01); // FLG: no dict, check bits valid (0x7801 % 31 == 0)
    let mut off = 0usize;
    while off < raw.len() {
        let take = (raw.len() - off).min(max_blk);
        let is_final = off + take == raw.len();
        zdata.push(u8::from(is_final)); // BFINAL | BTYPE=00 (stored)
        let len16 = take as u16;
        zdata.extend_from_slice(&len16.to_le_bytes());
        zdata.extend_from_slice(&(!len16).to_le_bytes());
        zdata.extend_from_slice(&raw[off..off + take]);
        off += take;
    }
    zdata.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(64 + zdata.len());
    png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // color type: Truecolor RGB
    ihdr[10] = 0; // compression: deflate
    ihdr[11] = 0; // filter: adaptive
    ihdr[12] = 0; // interlace: none
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    push_png_chunk(&mut png, b"IDAT", &zdata);
    push_png_chunk(&mut png, b"IEND", &[]);
    Some(png)
}

/// Validate a PNG byte stream's signature, chunk CRCs, and IHDR dimensions (used in tests & QA).
#[must_use]
pub fn verify_png_integrity(png: &[u8]) -> Option<(u32, u32)> {
    if png.len() < 8 + 25 || png[0..8] != [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return None;
    }
    let mut pos = 8usize;
    let mut dims = None;
    let mut saw_iend = false;
    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
        let tag = &png[pos + 4..pos + 8];
        let end = pos.checked_add(12)?.checked_add(len)?;
        if end > png.len() {
            return None;
        }
        let stored_crc =
            u32::from_be_bytes([png[end - 4], png[end - 3], png[end - 2], png[end - 1]]);
        if crc32_ieee(&png[pos + 4..end - 4]) != stored_crc {
            return None;
        }
        if tag == b"IHDR" && len == 13 {
            let w = u32::from_be_bytes([png[pos + 8], png[pos + 9], png[pos + 10], png[pos + 11]]);
            let h =
                u32::from_be_bytes([png[pos + 12], png[pos + 13], png[pos + 14], png[pos + 15]]);
            dims = Some((w, h));
        } else if tag == b"IEND" {
            saw_iend = true;
            pos = end;
            break;
        }
        pos = end;
    }
    (saw_iend && pos == png.len()).then_some(dims?)
}
