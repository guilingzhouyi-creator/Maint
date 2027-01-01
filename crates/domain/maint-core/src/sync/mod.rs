mod fs_ops;
mod hash;
mod zip;

use std::path::{Path, PathBuf};

pub use fs_ops::{
    StageAge, StageSweep, TempStageDir, find_git_repo_root_in_ancestors, find_repo_root_near,
    read_json_no_bom, read_utf8_no_bom, strip_utf8_bom, strip_utf8_bom_bytes,
    sweep_deploy_backup_purgatory, sweep_stale_sync_artifacts, sweep_stale_sync_artifacts_in,
    write_atomic_bytes, write_atomic_bytes_no_sync, write_atomic_slices,
    write_atomic_slices_no_sync, write_atomic_utf8, write_atomic_utf8_no_sync, write_json_atomic,
    write_json_atomic_no_sync,
};
pub use hash::{
    Sha256Writer, StreamingSha256, named_mutex_key, path_mutex_name, sha256_bytes_raw,
    sha256_file_raw, sha256_hex_bytes, sha256_hex_file, sha256_json_canonical,
    sha256_parts_hex_into, sha256_policy_fingerprint, sha256_reader_raw,
};
pub use zip::{ZipExtractLimits, crc32_update, extract_zip_archive_safe};

/// Return `true` when `text` embeds a concrete local `file:///` URI target (`file:///C:/...`,
/// `file:///Users/...`, or Markdown link `](file:///...)`), ignoring bare prose references to the `file:///` scheme.
#[must_use]
pub fn contains_local_file_uri(text: &str) -> bool {
    const ROOT_PREFIXES: &[&[u8]] = &[b"users/", b"home/", b"root/", b"mnt/", b"wsl/"];
    let bytes = text.as_bytes();
    for idx in memchr::memmem::find_iter(bytes, b"file:///") {
        if idx >= 2 && &bytes[idx - 2..idx] == b"](" {
            return true;
        }
        let rest = &bytes[idx + 8..];
        if rest.first().is_some_and(u8::is_ascii_alphabetic) {
            let tail = &rest[1..];
            if tail.starts_with(b":/")
                || tail.starts_with(b":\\")
                || tail
                    .get(..3)
                    .is_some_and(|s| s.eq_ignore_ascii_case(b"%3a"))
            {
                return true;
            }
        }
        if ROOT_PREFIXES.iter().any(|p| {
            rest.get(..p.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(p))
        }) {
            return true;
        }
    }
    false
}

/// Convert an ASCII camelCase key into canonical `snake_case`.
#[must_use]
pub fn camel_to_snake_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    for (idx, ch) in raw.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Validate a filesystem-safe operation / plan identifier (`1..=96` ASCII alphanumeric, `-`, `_`).
#[must_use]
pub fn is_safe_op_id(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 96
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Truncate string at `max_chars` Unicode scalar boundaries, appending `"..."` when shortened.
#[must_use]
pub fn truncate_chars_ellipsis(s: &str, max_chars: usize) -> String {
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars - 3).collect();
    let tail_preview: String = chars.by_ref().take(4).collect();
    if tail_preview.chars().count() <= 3 && chars.next().is_none() {
        let mut full = head;
        full.push_str(&tail_preview);
        full
    } else {
        let mut out = head;
        out.push_str("...");
        out
    }
}

/// Lexically resolve `path` to an absolute normalized `PathBuf` without resolving symlinks on disk.
pub fn lexically_normalize_abs(path: &Path) -> std::io::Result<PathBuf> {
    let abs = std::path::absolute(path)?;
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::Prefix(_) | std::path::Component::RootDir => out.push(comp),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = out.pop();
            }
            std::path::Component::Normal(seg) => out.push(seg),
        }
    }
    Ok(out)
}

/// Zero-allocation ASCII case-insensitive prefix match.
#[inline]
#[must_use]
pub fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Zero-allocation ASCII case-insensitive substring match without lowering the whole string.
#[inline]
#[must_use]
pub fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}
