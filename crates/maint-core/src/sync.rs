use crate::error::{MaintError, Result};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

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

/// Strip optional UTF-8 BOM (`U+FEFF`) cleanly from text loaded across Windows tools/PowerShell.
#[inline]
#[must_use]
pub fn strip_utf8_bom(s: &str) -> &str {
    s.strip_prefix('\u{FEFF}').unwrap_or(s)
}

/// Read UTF-8 file text while stripping an optional leading BOM without cloning on the common no-BOM path.
pub fn read_utf8_no_bom(path: &Path) -> Result<String> {
    let raw = std::fs::read_to_string(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    if raw.starts_with('\u{FEFF}') {
        Ok(raw['\u{FEFF}'.len_utf8()..].to_owned())
    } else {
        Ok(raw)
    }
}

/// Compute raw 32-byte SHA-256 digest of an in-memory byte slice.
#[must_use]
pub fn sha256_bytes_raw(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Compute lowercase hex SHA-256 digest of an in-memory byte slice.
#[must_use]
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    hex::encode(sha256_bytes_raw(bytes))
}

/// Stream-hash an arbitrary reader directly into the pooled I/O buffer, returning `(raw_32B_sha256, byte_len)`.
pub fn sha256_reader_raw<R: Read>(mut reader: R) -> std::io::Result<([u8; 32], u64)> {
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
    Ok((hex::encode(raw), total))
}

/// Locate the workspace repository root (`Cargo.toml` + `crates/`) near `cwd` or an ancestor of `hint`.
#[must_use]
pub fn find_repo_root_near(hint: &Path) -> Option<PathBuf> {
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.join("Cargo.toml").is_file() && cwd.join("crates").is_dir() {
            return Some(cwd);
        }
    }
    hint.ancestors()
        .find(|p| p.join("Cargo.toml").is_file() && p.join("crates").is_dir())
        .map(Path::to_path_buf)
}

/// Self-cleaning staging/sandbox directory using deterministic unique op-ID suffix.
pub struct TempSandboxDir {
    path: PathBuf,
}

impl TempSandboxDir {
    pub fn create(prefix: &str) -> Result<Self> {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", crate::logging::new_op_id("tmp")));
        std::fs::create_dir_all(&p).map_err(|source| MaintError::IoPath {
            path: p.clone(),
            source,
        })?;
        Ok(Self { path: p })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSandboxDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Read and deserialize a JSON file while stripping an optional leading UTF-8 BOM.
pub fn read_json_no_bom<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = read_utf8_no_bom(path)?;
    Ok(serde_json::from_str(&text)?)
}

/// Derive canonical `Local\Maint_<hash16>` mutex name for file keys (`Save-MaintRuntimeTrendEntry`).
#[must_use]
pub fn path_mutex_name(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    let hex_full = hex::encode_upper(digest);
    format!(
        "{}{}",
        crate::config::catalog::IPC_MUTEX_PREFIX,
        &hex_full[..16]
    )
}

/// Derive canonical `Local\Maint_<safeKey>` mutex name.
#[must_use]
pub fn named_mutex_key(key: &str) -> String {
    let mut out = String::with_capacity(crate::config::catalog::IPC_MUTEX_PREFIX.len() + key.len());
    out.push_str(crate::config::catalog::IPC_MUTEX_PREFIX);
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

static ATOMIC_WRITE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Atomic binary file write via same-directory unique staging file (`pid + seq`) + flush + rename.
pub fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let pid = std::process::id();
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "maint".to_owned());
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));

    let write_res: std::io::Result<()> = (|| {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.flush()?;
        Ok(())
    })();
    if let Err(source) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MaintError::IoPath {
            path: tmp_path,
            source,
        });
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MaintError::IoPath {
            path: path.to_path_buf(),
            source: err,
        });
    }
    Ok(())
}

/// Atomic UTF-8 (no BOM, LF) file write via [`write_atomic_bytes`].
pub fn write_atomic_utf8(path: &Path, content: &str) -> Result<()> {
    write_atomic_bytes(path, content.as_bytes())
}

/// Best-effort cleanup of stale sync staging artifacts in `dir`:
/// - unlocked `*.old-sync` files are removed immediately regardless of age
/// - `*.tmp-sync` files are removed only when `age >= max_age` (preserving concurrent copies)
#[must_use]
pub fn sweep_stale_sync_artifacts_in(dir: &Path, max_age: Duration) -> usize {
    if !dir.is_dir() {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for ent in rd.flatten() {
        let name_lower = ent.file_name().to_string_lossy().to_ascii_lowercase();
        let is_old_sync = name_lower.ends_with(".old-sync");
        let is_tmp_sync = name_lower.ends_with(".tmp-sync");
        if !is_old_sync && !is_tmp_sync {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
        }
        if is_old_sync {
            if std::fs::remove_file(&path).is_ok() {
                removed += 1;
            }
            continue;
        }
        let Ok(mtime) = meta.modified() else {
            continue;
        };
        if now.duration_since(mtime).is_ok_and(|age| age >= max_age)
            && std::fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// Best-effort cleanup of stale `*.old-sync` (immediate) and `*.tmp-sync` (>= 60s) in `<exe_dir>`.
#[must_use]
pub fn sweep_stale_sync_artifacts() -> usize {
    let Ok(exe) = std::env::current_exe() else {
        return 0;
    };
    let Some(dir) = exe.parent() else {
        return 0;
    };
    sweep_stale_sync_artifacts_in(dir, Duration::from_secs(60))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_stale_sync_artifacts_handles_old_tmp_dirs_and_missing_dirs() {
        let missing = Path::new(r"Z:\nonexistent-maint-sweep-dir-000");
        assert_eq!(
            sweep_stale_sync_artifacts_in(missing, Duration::from_secs(60)),
            0
        );

        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let dir = td.path();
        let old_file = dir.join("maint.old-sync");
        let fresh_tmp = dir.join("fresh.tmp-sync");
        let stale_tmp = dir.join("stale.tmp-sync");
        let prod_file = dir.join("maint.exe");
        let old_dir = dir.join("dir.old-sync");
        let tmp_dir = dir.join("dir.tmp-sync");

        assert!(std::fs::write(&old_file, b"old").is_ok());
        assert!(std::fs::write(&fresh_tmp, b"fresh").is_ok());
        assert!(std::fs::write(&stale_tmp, b"stale").is_ok());
        assert!(std::fs::write(&prod_file, b"exe").is_ok());
        assert!(std::fs::create_dir(&old_dir).is_ok());
        assert!(std::fs::create_dir(&tmp_dir).is_ok());

        let old_time = SystemTime::now() - Duration::from_secs(120);
        if let Ok(f) = OpenOptions::new().write(true).open(&stale_tmp) {
            assert!(f.set_modified(old_time).is_ok());
        } else {
            return;
        }

        let swept = sweep_stale_sync_artifacts_in(dir, Duration::from_secs(60));
        assert_eq!(swept, 2);
        assert!(!old_file.exists());
        assert!(!stale_tmp.exists());
        assert!(fresh_tmp.is_file());
        assert!(prod_file.is_file());
        assert!(old_dir.is_dir());
        assert!(tmp_dir.is_dir());
    }

    #[test]
    fn contains_local_file_uri_flags_concrete_uris_and_allows_scheme_prose() {
        assert!(contains_local_file_uri("open file:///C:/secret/a.md now"));
        assert!(contains_local_file_uri("vscode file:///c%3A/repo/x.rs"));
        assert!(contains_local_file_uri("bad [doc](file:///Users/me/a.md)"));
        assert!(contains_local_file_uri("unix file:///home/dev/x"));
        assert!(!contains_local_file_uri(
            "Tighten markdown file:/// URI regex"
        ));
        assert!(!contains_local_file_uri("free of `file:///` URIs"));
    }

    #[test]
    fn ascii_case_and_truncate_helpers_allocate_minimally() {
        assert!(starts_with_ignore_ascii_case(
            "Proc-Macro-Srv.EXE",
            "proc-macro"
        ));
        assert!(!starts_with_ignore_ascii_case("ab", "abc"));
        assert!(contains_ignore_ascii_case(
            r"R:\Cargo\Bin\rustc.exe",
            r"\cargo\bin\"
        ));
        assert_eq!(truncate_chars_ellipsis("hello", 10), "hello");
        assert_eq!(truncate_chars_ellipsis("abcdefghij", 7), "abcd...");
        assert_eq!(truncate_chars_ellipsis("中文字符测试数据", 5), "中文...");
    }
}
