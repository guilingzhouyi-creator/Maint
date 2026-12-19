use crate::error::{MaintError, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Streaming SHA-256 hasher avoiding full-file allocations on large files or chunked archives.
pub struct StreamingSha256(Sha256);

impl Default for StreamingSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSha256 {
    #[must_use]
    pub fn new() -> Self {
        Self(Sha256::new())
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[inline]
    pub fn update_len_prefixed(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
    }

    #[must_use]
    pub fn finalize_raw(self) -> [u8; 32] {
        self.0.finalize().into()
    }

    #[must_use]
    pub fn finalize_hex(self) -> String {
        maint_primitives::format_hex_lower_32(&self.finalize_raw())
    }

    /// Encode finalized digest into a reusable `String` buffer via `HEX_PAIRS` (zero `from_utf8`).
    pub fn finalize_hex_into(self, out: &mut String) -> &str {
        out.clear();
        let raw = self.finalize_raw();
        maint_primitives::push_hex_lower_32(&raw, out);
        out.as_str()
    }
}

/// [`std::io::Write`] adapter over [`StreamingSha256`] enabling zero-allocation streaming digests
/// directly from `serde_json::to_writer` or archive serializers.
pub struct Sha256Writer(pub StreamingSha256);

impl Default for Sha256Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Writer {
    #[must_use]
    pub fn new() -> Self {
        Self(StreamingSha256::new())
    }

    #[must_use]
    pub fn into_inner(self) -> StreamingSha256 {
        self.0
    }

    #[must_use]
    pub fn finalize_raw(self) -> [u8; 32] {
        self.0.finalize_raw()
    }

    #[must_use]
    pub fn finalize_hex(self) -> String {
        self.0.finalize_hex()
    }
}

/// Serialize `value` as canonical JSON into a streaming SHA-256 via `&mut dyn Write`
/// so callers share a single `serde_json::Serializer<&mut dyn Write>` instantiation.
pub fn sha256_json_canonical<T: serde::Serialize + ?Sized>(
    value: &T,
) -> serde_json::Result<String> {
    let mut writer = Sha256Writer::new();
    let dst: &mut dyn std::io::Write = &mut writer;
    serde_json::to_writer(dst, value)?;
    Ok(writer.finalize_hex())
}

impl std::io::Write for Sha256Writer {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Compute length-prefixed SHA-256 policy fingerprint without intermediate heap buffers.
#[must_use]
pub fn sha256_policy_fingerprint(version: &str, protected_prefixes: &[String]) -> String {
    let mut hasher = StreamingSha256::new();
    hasher.update_len_prefixed(version.as_bytes());
    hasher.update(&(protected_prefixes.len() as u64).to_le_bytes());
    for p in protected_prefixes {
        hasher.update_len_prefixed(p.as_bytes());
    }
    hasher.finalize_hex()
}

/// Compute raw 32-byte SHA-256 digest of an in-memory byte slice.
#[must_use]
pub fn sha256_bytes_raw(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Compute lowercase hex SHA-256 digest of an in-memory byte slice via `HEX_PAIRS`.
#[must_use]
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    maint_primitives::format_hex_lower_32(&sha256_bytes_raw(bytes))
}

/// Stream SHA-256 across ordered byte slices into a caller-owned `String` via `HEX_PAIRS` (zero `from_utf8`).
pub fn sha256_parts_hex_into<'a>(parts: &[&[u8]], out: &'a mut String) -> &'a str {
    let mut hasher = StreamingSha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize_hex_into(out)
}

/// Stream-hash an arbitrary reader directly into the pooled I/O buffer, returning `(raw_32B_sha256, byte_len)`.
#[inline]
pub fn sha256_reader_raw<R: Read>(mut reader: R) -> std::io::Result<([u8; 32], u64)> {
    sha256_reader_raw_dyn(&mut reader)
}

#[inline(never)]
fn sha256_reader_raw_dyn(reader: &mut dyn Read) -> std::io::Result<([u8; 32], u64)> {
    let mut hasher = Sha256::new();
    let mut buf = crate::pool::global_io_buffer_pool().acquire();
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hasher.finalize().into(), total))
}

/// Stream-hash a file directly into the pooled I/O buffer (avoiding extra `BufReader` copy), returning `(raw_32B_sha256, byte_len)`.
pub fn sha256_file_raw(path: &Path) -> Result<([u8; 32], u64)> {
    let f = File::open(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    sha256_reader_raw(f).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })
}

/// Stream-hash a file using the shared `ByteBufferPool`, returning `(lowercase_hex_sha256, byte_len)`.
pub fn sha256_hex_file(path: &Path) -> Result<(String, u64)> {
    let (raw, total) = sha256_file_raw(path)?;
    Ok((maint_primitives::format_hex_lower_32(&raw), total))
}

/// Derive platform-scoped `<ipc_mutex_prefix><hash16>` mutex name for file keys.
#[must_use]
pub fn path_mutex_name(key: &str) -> String {
    let mut hasher = Sha256::new();
    let mut lower_buf = [0u8; 128];
    for chunk in key.as_bytes().chunks(lower_buf.len()) {
        for (dst, &b) in lower_buf.iter_mut().zip(chunk.iter()) {
            *dst = b.to_ascii_lowercase();
        }
        hasher.update(&lower_buf[..chunk.len()]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let prefix = crate::pal::platform_ports().profile.ipc_mutex_prefix();
    let mut out = String::with_capacity(prefix.len() + 16);
    out.push_str(prefix);
    maint_primitives::push_hex_lower(&digest[..8], &mut out);
    out
}

/// Derive platform-scoped `<ipc_mutex_prefix><safeKey>` mutex name.
#[must_use]
pub fn named_mutex_key(key: &str) -> String {
    let prefix = crate::pal::platform_ports().profile.ipc_mutex_prefix();
    let mut out = String::with_capacity(prefix.len() + key.len());
    out.push_str(prefix);
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}
