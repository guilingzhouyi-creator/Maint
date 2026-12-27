#[cfg(feature = "gzip-logs")]
use super::LOG_COMPRESSION_ERRORS;
#[cfg(feature = "gzip-logs")]
use super::format_utc_compact_iso;
use super::{LOG_ROTATIONS, matches_rotated_archive_name, utc_compact_iso_stamp};
use crate::error::{MaintError, Result};
#[cfg(feature = "gzip-logs")]
use crate::utc_time::UtcTimestamp;
#[cfg(feature = "gzip-logs")]
use flate2::Compression;
#[cfg(feature = "gzip-logs")]
use flate2::write::GzEncoder;
#[cfg(feature = "gzip-logs")]
use std::fs::{File, OpenOptions};
#[cfg(feature = "gzip-logs")]
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

/// Compress a file to `.gz` via staging `.tmp` rename and return saved byte count.
pub fn compress_file_to_gz(path: &Path, delete_source: bool) -> Result<Option<(PathBuf, u64)>> {
    compress_file_to_gz_dest(path, None, delete_source)
}

fn compress_file_to_gz_dest(
    path: &Path,
    explicit_stem_path: Option<&Path>,
    delete_source: bool,
) -> Result<Option<(PathBuf, u64)>> {
    #[cfg(not(feature = "gzip-logs"))]
    {
        let _ = (path, explicit_stem_path, delete_source);
        Err(MaintError::InvalidConfig(
            "gzip-logs feature disabled in this binary".to_owned(),
        ))
    }
    #[cfg(feature = "gzip-logs")]
    {
        let Ok(meta) = std::fs::metadata(path) else {
            return Ok(None);
        };
        if !meta.is_file() || path.extension().is_some_and(|e| e == "gz") {
            return Ok(None);
        }
        let orig_len = meta.len();
        let mtime = meta.modified().ok();
        let base_for_name = explicit_stem_path.unwrap_or(path);
        let mut gz_path = PathBuf::from(format!("{}.gz", base_for_name.display()));
        if gz_path.exists() {
            let stamp = format_utc_compact_iso(
                mtime
                    .map(UtcTimestamp::from)
                    .unwrap_or_else(UtcTimestamp::now),
            );
            gz_path = PathBuf::from(format!("{}.{stamp}.gz", base_for_name.display()));
        }
        let tmp_path = PathBuf::from(format!("{}.tmp", gz_path.display()));
        {
            let src = File::open(path).map_err(|source| MaintError::IoPath {
                path: path.to_path_buf(),
                source,
            })?;
            let mut src_reader =
                BufReader::with_capacity(crate::config::catalog::DEFAULT_IO_BUF_BYTES, src);
            let out_file = File::create(&tmp_path).map_err(|source| MaintError::IoPath {
                path: tmp_path.clone(),
                source,
            })?;
            let out_writer =
                BufWriter::with_capacity(crate::config::catalog::DEFAULT_IO_BUF_BYTES, out_file);
            let mut enc = GzEncoder::new(out_writer, Compression::fast());
            std::io::copy(&mut src_reader, &mut enc)?;
            let _out_writer = enc.finish()?;
        }
        let tmp_len = std::fs::metadata(&tmp_path).map(|m| m.len()).unwrap_or(0);
        if tmp_len == 0 {
            let _ = std::fs::remove_file(&tmp_path);
            return Ok(None);
        }
        std::fs::rename(&tmp_path, &gz_path).map_err(|source| MaintError::IoPath {
            path: gz_path.clone(),
            source,
        })?;
        if let Some(mt) = mtime
            && let Ok(f) = OpenOptions::new().write(true).open(&gz_path)
        {
            let _ = f.set_modified(mt);
        }
        if delete_source {
            let _ = std::fs::remove_file(path);
        }
        Ok(Some((gz_path, orig_len.saturating_sub(tmp_len))))
    }
}

pub(super) fn compress_pending_shard_best_effort(pending: &Path) -> Result<Option<(PathBuf, u64)>> {
    let target_stem = pending
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_suffix(".pending"))
        .and_then(|s| pending.parent().map(|p| p.join(s)));
    #[cfg(not(feature = "gzip-logs"))]
    {
        let Some(stem_path) = target_stem else {
            return Ok(None);
        };
        let mut dest = stem_path.clone();
        if dest.exists() {
            let stamp = utc_compact_iso_stamp();
            dest = PathBuf::from(format!("{}.{stamp}", stem_path.display()));
        }
        match std::fs::rename(pending, &dest) {
            Ok(()) => Ok(Some((dest, 0))),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(MaintError::IoPath {
                path: pending.to_path_buf(),
                source,
            }),
        }
    }
    #[cfg(feature = "gzip-logs")]
    match compress_file_to_gz_dest(pending, target_stem.as_deref(), true) {
        Ok(res) => Ok(res),
        Err(err) => {
            LOG_COMPRESSION_ERRORS.fetch_add(1, Ordering::Relaxed);
            Err(err)
        }
    }
}

/// Sweep and gzip-compress any `.pending` rotated shards left behind in `dir` after lock release or crash.
pub fn flush_pending_rotated_archives(dir: &Path) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut done = 0usize;
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_file()
            && p.extension().is_some_and(|e| e == "pending")
            && compress_pending_shard_best_effort(&p).is_ok_and(|o| o.is_some())
        {
            done += 1;
        }
    }
    done
}

/// Perform an O(1) atomic rename rotation to `<stem>.<stamp><ext>.pending` inside lock without compressing inline.
pub fn rotate_log_file_defer_compress(
    path: &Path,
    max_bytes: u64,
    keep_archives: usize,
) -> Result<Option<PathBuf>> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(None);
    };
    if !meta.is_file() || meta.len() <= max_bytes {
        return Ok(None);
    }
    let Some(dir) = path.parent() else {
        return Ok(None);
    };
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "log".to_owned());
    let ext = path
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();

    let stamp = utc_compact_iso_stamp();

    let suffix = if cfg!(feature = "gzip-logs") {
        ".pending"
    } else {
        ""
    };
    let mut dest = dir.join(format!("{stem}.{stamp}{ext}{suffix}"));
    let mut n = 1usize;
    while dest.exists()
        || dir.join(format!("{stem}.{stamp}-{n}{ext}.gz")).exists()
        || (n == 1 && dir.join(format!("{stem}.{stamp}{ext}.gz")).exists())
    {
        dest = dir.join(format!("{stem}.{stamp}-{n}{ext}{suffix}"));
        n += 1;
    }
    if std::fs::rename(path, &dest).is_err() {
        return Ok(None);
    }
    LOG_ROTATIONS.fetch_add(1, Ordering::Relaxed);

    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut matched: Vec<(std::time::SystemTime, PathBuf)> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let p = e.path();
                let name = p.file_name()?.to_string_lossy();
                if matches_rotated_archive_name(&name, &stem, &ext, true) {
                    let m = e
                        .metadata()
                        .ok()
                        .and_then(|md| md.modified().ok())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    Some((m, p))
                } else {
                    None
                }
            })
            .collect();
        matched.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, p) in matched.into_iter().skip(keep_archives) {
            let _ = std::fs::remove_file(p);
        }
    }
    Ok(Some(dest))
}

/// Rotate file if length exceeds `max_bytes`; gzip-compress rotated shard and prune beyond `keep_archives`.
pub fn rotate_log_file(
    path: &Path,
    max_bytes: u64,
    keep_archives: usize,
    use_proxy_stamp_fmt: bool,
) -> Result<bool> {
    let _ = use_proxy_stamp_fmt;
    match rotate_log_file_defer_compress(path, max_bytes, keep_archives)? {
        Some(pending) => {
            let _ = compress_pending_shard_best_effort(&pending);
            Ok(true)
        }
        None => Ok(false),
    }
}
