use crate::error::Result;
use crate::sync::{
    path_mutex_name, write_atomic_bytes, write_atomic_bytes_no_sync, write_atomic_slices,
    write_atomic_slices_no_sync,
};
use crate::utc_time::UtcTimestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use super::cache::{
    cached_row_count, invalidate_row_count, meta_mtime_ns, row_cache_key, store_row_count,
};
use super::{compact_tail_slice, for_each_nonempty_jsonl_line, scan_tail_jsonl_bytes_rev};

static ROLLING_BUF_POOL: std::sync::OnceLock<crate::pool::ByteBufferPool> =
    std::sync::OnceLock::new();

#[inline]
fn rolling_buf_pool() -> &'static crate::pool::ByteBufferPool {
    ROLLING_BUF_POOL.get_or_init(|| crate::pool::ByteBufferPool::new(256 * 1024, 2))
}

#[inline]
pub(super) fn write_bytes_line_single_syscall(f: &mut File, bytes: &[u8]) -> std::io::Result<()> {
    if bytes.len() < 512 {
        let mut stack = [0u8; 512];
        stack[..bytes.len()].copy_from_slice(bytes);
        stack[bytes.len()] = b'\n';
        f.write_all(&stack[..bytes.len() + 1])
    } else {
        let mut buf = crate::pool::global_io_buffer_pool().acquire();
        buf.clear();
        buf.reserve(bytes.len() + 1);
        buf.extend_from_slice(bytes);
        buf.push(b'\n');
        f.write_all(&buf)
    }
}

fn write_raw_lines_buf(
    path: &Path,
    buf: &[u8],
    row_count: usize,
    durable_sync: bool,
) -> Result<usize> {
    if durable_sync {
        write_atomic_bytes(path, buf)?;
    } else {
        write_atomic_bytes_no_sync(path, buf)?;
    }
    let key = row_cache_key(path);
    if let Ok(meta) = fs::metadata(path) {
        store_row_count(key, meta.len(), meta_mtime_ns(&meta), row_count);
    } else {
        invalidate_row_count(key);
    }
    Ok(row_count)
}

/// Non-generic core backing [`RollingStore::append_raw_line_capped`].
pub fn append_raw_line_capped_inner(
    path: &Path,
    max_rows: usize,
    compaction_slack: usize,
    line: &str,
) -> Result<usize> {
    append_raw_bytes_capped_inner(path, max_rows, compaction_slack, line.as_bytes(), false)
}

pub(super) fn append_raw_bytes_capped_inner(
    path: &Path,
    max_rows: usize,
    compaction_slack: usize,
    line_bytes: &[u8],
    durable_sync: bool,
) -> Result<usize> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
    }
    if !path.is_file() {
        if durable_sync {
            write_atomic_slices(path, &[line_bytes, b"\n"])?;
        } else {
            write_atomic_slices_no_sync(path, &[line_bytes, b"\n"])?;
        }
        return Ok(1);
    }
    let append_cap = if max_rows == 0 {
        0
    } else {
        max_rows.saturating_add(compaction_slack)
    };
    let cache_key = row_cache_key(path);
    let mut pooled_raw: Option<crate::pool::PooledByteBuf<'_>> = None;
    let mut heap_raw: Option<Vec<u8>> = None;
    if let Ok(mut f) = OpenOptions::new().read(true).write(true).open(path)
        && let Ok(meta) = f.metadata()
    {
        let len = meta.len();
        let mtime_ns = meta_mtime_ns(&meta);
        if len > 0 {
            let cached_rows_opt = cached_row_count(cache_key, len, mtime_ns);
            if let Some(cached_rows) = cached_rows_opt
                && cached_rows > 0
                && (append_cap == 0 || cached_rows < append_cap)
            {
                let mut last_byte = [0u8; 1];
                let ends_lf = f.seek(SeekFrom::End(-1)).is_ok()
                    && f.read_exact(&mut last_byte).is_ok()
                    && last_byte[0] == b'\n';
                if ends_lf {
                    f.seek(SeekFrom::End(0))?;
                    write_bytes_line_single_syscall(&mut f, line_bytes)?;
                    let new_rows = cached_rows + 1;
                    if let Ok(after_meta) = f.metadata() {
                        store_row_count(
                            cache_key,
                            after_meta.len(),
                            meta_mtime_ns(&after_meta),
                            new_rows,
                        );
                    } else {
                        invalidate_row_count(cache_key);
                    }
                    return Ok(new_rows);
                }
            }
            let known_at_cap =
                append_cap > 0 && cached_rows_opt.is_some_and(|rows| rows >= append_cap);

            if len <= 512 * 1024 {
                let mut pooled = rolling_buf_pool().acquire();
                pooled.clear();
                let need = (len as usize).saturating_add(1);
                let cap = pooled.capacity();
                if cap < need {
                    pooled.reserve(need - cap);
                }
                if f.read_to_end(&mut pooled).is_ok() {
                    if !known_at_cap && pooled.last().copied() == Some(b'\n') {
                        let mut lf_count = 0usize;
                        let mut exceeded = false;
                        for _ in memchr::memchr_iter(b'\n', &pooled) {
                            lf_count += 1;
                            if append_cap > 0 && lf_count >= append_cap {
                                exceeded = true;
                                break;
                            }
                        }
                        if lf_count > 0 && !exceeded {
                            f.seek(SeekFrom::End(0))?;
                            write_bytes_line_single_syscall(&mut f, line_bytes)?;
                            let new_rows = lf_count + 1;
                            if let Ok(after_meta) = f.metadata() {
                                store_row_count(
                                    cache_key,
                                    after_meta.len(),
                                    meta_mtime_ns(&after_meta),
                                    new_rows,
                                );
                            }
                            return Ok(new_rows);
                        }
                    }
                    pooled_raw = Some(pooled);
                }
            } else if len <= 4 * 1024 * 1024 {
                let mut content = Vec::with_capacity(len as usize + 1);
                if f.read_to_end(&mut content).is_ok() {
                    if !known_at_cap && content.last().copied() == Some(b'\n') {
                        let mut lf_count = 0usize;
                        let mut exceeded = false;
                        for _ in memchr::memchr_iter(b'\n', &content) {
                            lf_count += 1;
                            if append_cap > 0 && lf_count >= append_cap {
                                exceeded = true;
                                break;
                            }
                        }
                        if lf_count > 0 && !exceeded {
                            f.seek(SeekFrom::End(0))?;
                            write_bytes_line_single_syscall(&mut f, line_bytes)?;
                            let new_rows = lf_count + 1;
                            if let Ok(after_meta) = f.metadata() {
                                store_row_count(
                                    cache_key,
                                    after_meta.len(),
                                    meta_mtime_ns(&after_meta),
                                    new_rows,
                                );
                            }
                            return Ok(new_rows);
                        }
                    }
                    heap_raw = Some(content);
                }
            } else {
                let mut last_byte = [0u8; 1];
                let ends_lf = f.seek(SeekFrom::End(-1)).is_ok()
                    && f.read_exact(&mut last_byte).is_ok()
                    && last_byte[0] == b'\n';
                if !known_at_cap && ends_lf && f.seek(SeekFrom::Start(0)).is_ok() {
                    let mut lf_count = 0usize;
                    let mut buf = crate::pool::global_io_buffer_pool().acquire();
                    while let Ok(n) = f.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        lf_count += memchr::memchr_iter(b'\n', &buf[..n]).count();
                        if append_cap > 0 && lf_count >= append_cap {
                            break;
                        }
                    }
                    if lf_count > 0 && (append_cap == 0 || lf_count < append_cap) {
                        f.seek(SeekFrom::End(0))?;
                        write_bytes_line_single_syscall(&mut f, line_bytes)?;
                        let new_rows = lf_count + 1;
                        if let Ok(after_meta) = f.metadata() {
                            store_row_count(
                                cache_key,
                                after_meta.len(),
                                meta_mtime_ns(&after_meta),
                                new_rows,
                            );
                        }
                        return Ok(new_rows);
                    }
                }
            }
        }
    }
    let fallback_raw = if pooled_raw.is_none() && heap_raw.is_none() {
        Some(fs::read(path).unwrap_or_default())
    } else {
        None
    };
    let raw_bytes: &[u8] = if let Some(ref p) = pooled_raw {
        p.as_slice()
    } else if let Some(ref h) = heap_raw {
        h.as_slice()
    } else if let Some(ref fb) = fallback_raw {
        fb.as_slice()
    } else {
        &[]
    };
    let (tail_slice, existing_rows) = compact_tail_slice(raw_bytes, max_rows.saturating_sub(1));
    let tail_sep: &[u8] = if !tail_slice.is_empty() && !tail_slice.ends_with(b"\n") {
        b"\n"
    } else {
        b""
    };
    if durable_sync {
        write_atomic_slices(path, &[tail_slice, tail_sep, line_bytes, b"\n"])?;
    } else {
        write_atomic_slices_no_sync(path, &[tail_slice, tail_sep, line_bytes, b"\n"])?;
    }
    let out_rows = existing_rows.saturating_add(1).min(max_rows.max(1));
    if let Ok(meta) = fs::metadata(path) {
        store_row_count(cache_key, meta.len(), meta_mtime_ns(&meta), out_rows);
    } else {
        invalidate_row_count(cache_key);
    }
    Ok(out_rows)
}

/// Thread/process-safe bounded JSONL rolling store supporting O(1) appends and high-watermark slack compaction.
#[derive(Debug, Clone)]
pub struct RollingStore<T> {
    path: PathBuf,
    max_rows: usize,
    compaction_slack: usize,
    durable_sync: bool,
    _marker: PhantomData<T>,
}

impl<T> RollingStore<T>
where
    T: Serialize + DeserializeOwned,
{
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, max_rows: usize) -> Self {
        Self {
            path: path.into(),
            max_rows,
            compaction_slack: 0,
            durable_sync: false,
            _marker: PhantomData,
        }
    }

    #[must_use]
    pub fn with_compaction_slack(mut self, slack: usize) -> Self {
        self.compaction_slack = slack;
        self
    }

    /// Opt in to `sync_data()` (`fsync`) on atomic rewrite/compaction paths for audit logs.
    #[must_use]
    pub fn with_durable_sync(mut self, durable_sync: bool) -> Self {
        self.durable_sync = durable_sync;
        self
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn lock_key(&self) -> String {
        path_mutex_name(&self.path.to_string_lossy())
    }

    #[must_use]
    pub fn read_all(&self) -> Vec<T> {
        let mut out = Vec::new();
        for_each_nonempty_jsonl_line(&self.path, &mut |line| {
            if let Ok(item) = crate::from_json_bytes::<T>(line) {
                out.push(item);
            }
        });
        out
    }

    #[must_use]
    pub fn read_tail(&self, limit: usize) -> Vec<T> {
        self.read_tail_until(limit, |_| false)
    }

    pub fn for_each_tail_until<F>(&self, limit: usize, mut on_item: F)
    where
        F: FnMut(T) -> bool,
    {
        if limit == 0 {
            return;
        }
        let mut visited = 0usize;
        scan_tail_jsonl_bytes_rev(&self.path, &mut |trimmed| {
            if let Ok(item) = crate::from_json_bytes::<T>(trimmed) {
                if on_item(item) {
                    return true;
                }
                visited += 1;
                if visited >= limit {
                    return true;
                }
            }
            false
        });
    }

    #[must_use]
    pub fn read_tail_until<F>(&self, limit: usize, mut should_stop: F) -> Vec<T>
    where
        F: FnMut(&T) -> bool,
    {
        if limit == 0 {
            return Vec::new();
        }
        let mut rev_items: Vec<T> = Vec::new();
        self.for_each_tail_until(limit, |item| {
            if should_stop(&item) {
                return true;
            }
            rev_items.push(item);
            false
        });
        rev_items.reverse();
        rev_items.truncate(limit);
        rev_items
    }

    pub fn write_capped(&self, items: &[T]) -> Result<usize> {
        let slice = if self.max_rows > 0 && items.len() > self.max_rows {
            &items[items.len() - self.max_rows..]
        } else {
            items
        };
        let mut buf = rolling_buf_pool().acquire();
        buf.clear();
        let target_cap = slice.len().saturating_mul(160).min(512 * 1024);
        let cap = buf.capacity();
        if cap < target_cap {
            buf.reserve(target_cap - cap);
        }
        for item in slice {
            serde_json::to_writer(&mut *buf, item)?;
            buf.push(b'\n');
        }
        write_raw_lines_buf(&self.path, &buf, slice.len(), self.durable_sync)
    }

    pub fn append_serialized_capped<S: Serialize>(&self, item: &S) -> Result<usize> {
        let mut buf = crate::pool::global_io_buffer_pool().acquire();
        buf.clear();
        serde_json::to_writer(&mut *buf, item)?;
        append_raw_bytes_capped_inner(
            &self.path,
            self.max_rows,
            self.compaction_slack,
            &buf,
            self.durable_sync,
        )
    }

    pub fn append_capped(&self, item: &T) -> Result<usize> {
        self.append_serialized_capped(item)
    }

    pub fn append_raw_line_capped(&self, line: &str) -> Result<usize> {
        append_raw_bytes_capped_inner(
            &self.path,
            self.max_rows,
            self.compaction_slack,
            line.as_bytes(),
            self.durable_sync,
        )
    }

    pub fn append_or_replace_last_capped<F>(
        &self,
        item: &T,
        should_replace_last: F,
    ) -> Result<(usize, bool)>
    where
        F: FnOnce(&T) -> bool,
    {
        if self.path.is_file()
            && let Ok(mut f) = OpenOptions::new().read(true).write(true).open(&self.path)
            && let Ok(meta) = f.metadata()
        {
            let len = meta.len();
            let mtime_ns = meta_mtime_ns(&meta);
            if len > 0 {
                let tail_cap = len.min(16_384);
                let tail_off = len - tail_cap;
                if f.seek(SeekFrom::Start(tail_off)).is_ok() {
                    let mut tail_buf = Vec::with_capacity(tail_cap as usize);
                    if f.read_to_end(&mut tail_buf).is_ok() {
                        let bom_off =
                            usize::from(tail_off == 0 && tail_buf.starts_with(b"\xEF\xBB\xBF"));
                        let clean = &tail_buf[bom_off..];
                        let trimmed = clean.strip_suffix(b"\n").unwrap_or(clean);
                        let last_start_rel = memchr::memchr_iter(b'\n', trimmed)
                            .next_back()
                            .map_or(0, |idx| idx + 1);
                        let last_slice = trimmed[last_start_rel..]
                            .strip_suffix(b"\r")
                            .unwrap_or(&trimmed[last_start_rel..]);
                        if let Ok(last) = crate::from_json_bytes::<T>(last_slice)
                            && should_replace_last(&last)
                        {
                            let line = serde_json::to_string(item)?;
                            let key = row_cache_key(&self.path);
                            if tail_off == 0 || last_start_rel > 0 {
                                let abs_last_start = tail_off + (bom_off + last_start_rel) as u64;
                                let cached = cached_row_count(key, len, mtime_ns);
                                f.seek(SeekFrom::Start(abs_last_start))?;
                                write_bytes_line_single_syscall(&mut f, line.as_bytes())?;
                                let new_len = abs_last_start + line.len() as u64 + 1;
                                f.set_len(new_len)?;
                                let rows = if let Some(c) = cached {
                                    c.max(1)
                                } else if tail_off == 0 {
                                    memchr::memchr_iter(b'\n', &trimmed[..last_start_rel]).count()
                                        + 1
                                } else {
                                    1
                                };
                                if cached.is_some() || tail_off == 0 {
                                    if let Ok(after_meta) = f.metadata() {
                                        store_row_count(
                                            key,
                                            after_meta.len(),
                                            meta_mtime_ns(&after_meta),
                                            rows,
                                        );
                                    } else {
                                        invalidate_row_count(key);
                                    }
                                } else {
                                    invalidate_row_count(key);
                                }
                                return Ok((rows, true));
                            }
                            drop(f);
                            if let Ok(raw) = fs::read(&self.path) {
                                let r_clean = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
                                let r_trimmed = r_clean.strip_suffix(b"\n").unwrap_or(r_clean);
                                let last_start = memchr::memchr_iter(b'\n', r_trimmed)
                                    .next_back()
                                    .map_or(0, |idx| idx + 1);
                                let prefix = &r_trimmed[..last_start];
                                let mut out = Vec::with_capacity(prefix.len() + line.len() + 2);
                                out.extend_from_slice(prefix);
                                if !out.is_empty() && !out.ends_with(b"\n") {
                                    out.push(b'\n');
                                }
                                out.extend_from_slice(line.as_bytes());
                                out.push(b'\n');
                                let rows = memchr::memchr_iter(b'\n', &out).count();
                                if self.durable_sync {
                                    write_atomic_bytes(&self.path, &out)?;
                                } else {
                                    write_atomic_bytes_no_sync(&self.path, &out)?;
                                }
                                if let Ok(meta) = fs::metadata(&self.path) {
                                    store_row_count(key, meta.len(), meta_mtime_ns(&meta), rows);
                                } else {
                                    invalidate_row_count(key);
                                }
                                return Ok((rows, true));
                            }
                        }
                    }
                }
            }
        }
        let rows = self.append_capped(item)?;
        Ok((rows, false))
    }

    pub fn prune_by_age<F>(&self, cutoff_utc: UtcTimestamp, extract_ts: F) -> Result<usize>
    where
        F: Fn(&T) -> Option<UtcTimestamp>,
    {
        if !self.path.is_file() {
            return Ok(0);
        }
        let mut items = self.read_all();
        let before = items.len();
        items.retain(|it| extract_ts(it).is_none_or(|ts| ts >= cutoff_utc));
        let removed = before.saturating_sub(items.len());
        if removed > 0 {
            let _ = self.write_capped(&items)?;
        }
        Ok(removed)
    }
}

/// Lossless typed JSON-object wrapper for `RollingStore` history streams (`history-metrics.jsonl`),
/// avoiding `RollingStore<serde_json::Value>` DOM monomorphization bloat.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuditHistoryRecord(pub serde_json::Map<String, serde_json::Value>);
