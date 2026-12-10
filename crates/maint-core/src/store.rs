use crate::arena::FastHashMap;
use crate::error::Result;
use crate::sync::{path_mutex_name, write_atomic_bytes, write_atomic_utf8};
use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

#[derive(Clone, Copy)]
struct RowCountEntry {
    len: u64,
    mtime_ns: u128,
    rows: usize,
}

type RowCountMap = Mutex<FastHashMap<String, RowCountEntry>>;

static ROLLING_ROW_COUNT_CACHE: OnceLock<RowCountMap> = OnceLock::new();

fn row_cache_key(path: &Path) -> String {
    crate::config::normalize_win_path(path).to_ascii_lowercase()
}

fn meta_mtime_ns(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

fn cached_row_count(key: &str, len: u64, mtime_ns: u128) -> Option<usize> {
    let map = ROLLING_ROW_COUNT_CACHE.get_or_init(|| Mutex::new(FastHashMap::default()));
    let guard = map.lock().ok()?;
    guard
        .get(key)
        .and_then(|ent| (ent.len == len && ent.mtime_ns == mtime_ns).then_some(ent.rows))
}

fn store_row_count(key: String, len: u64, mtime_ns: u128, rows: usize) {
    let map = ROLLING_ROW_COUNT_CACHE.get_or_init(|| Mutex::new(FastHashMap::default()));
    if let Ok(mut guard) = map.lock() {
        if !guard.contains_key(&key) && guard.len() >= 128 {
            guard.clear();
        }
        guard.insert(
            key,
            RowCountEntry {
                len,
                mtime_ns,
                rows,
            },
        );
    }
}

fn invalidate_row_count(key: &str) {
    if let Some(map) = ROLLING_ROW_COUNT_CACHE.get() {
        if let Ok(mut guard) = map.lock() {
            guard.remove(key);
        }
    }
}

/// Write at most `max_rows` trailing JSONL lines atomically (0 means uncapped).
pub fn write_capped_lines(path: &Path, lines: &[String], max_rows: usize) -> Result<usize> {
    let slice = if max_rows > 0 && lines.len() > max_rows {
        &lines[lines.len() - max_rows..]
    } else {
        lines
    };
    let total_bytes: usize = slice.iter().map(|s| s.len() + 1).sum();
    let mut body = String::with_capacity(total_bytes);
    for l in slice {
        body.push_str(l);
        body.push('\n');
    }
    write_atomic_utf8(path, &body)?;
    Ok(slice.len())
}

/// Read at most the last `limit` non-empty raw lines from a potentially large UTF-8 text file via reverse `memchr` chunks.
#[must_use]
pub fn read_tail_lines(path: &Path, limit: usize) -> Vec<String> {
    if limit == 0 {
        return Vec::new();
    }
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if file_len == 0 {
        return Vec::new();
    }
    const CHUNK_SZ: u64 = 16_384;
    let mut target_start = 0u64;
    if file_len > 65_536 {
        let mut pos = file_len;
        let mut seen_lf = 0usize;
        let mut buf = [0u8; 16_384];
        let mut skip_trailing_lf = true;
        'scan: while pos > 0 {
            let read_len = pos.min(CHUNK_SZ) as usize;
            let chunk_start = pos - read_len as u64;
            if f.seek(SeekFrom::Start(chunk_start)).is_err()
                || f.read_exact(&mut buf[..read_len]).is_err()
            {
                break;
            }
            for idx in memchr::memchr_iter(b'\n', &buf[..read_len]).rev() {
                if skip_trailing_lf && chunk_start + (idx as u64) + 1 == file_len {
                    skip_trailing_lf = false;
                    continue;
                }
                skip_trailing_lf = false;
                seen_lf += 1;
                if seen_lf >= limit {
                    target_start = chunk_start + (idx as u64) + 1;
                    break 'scan;
                }
            }
            pos = chunk_start;
        }
    }
    if f.seek(SeekFrom::Start(target_start)).is_err() {
        return Vec::new();
    }
    let mut tail_raw = String::new();
    if f.read_to_string(&mut tail_raw).is_err() {
        return Vec::new();
    }
    let mut lines: Vec<String> = crate::sync::strip_utf8_bom(&tail_raw)
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if lines.len() > limit {
        lines = lines.split_off(lines.len() - limit);
    }
    lines
}

/// Thread/process-safe bounded JSONL rolling store supporting O(1) appends and high-watermark slack compaction.
#[derive(Debug, Clone)]
pub struct RollingStore<T> {
    path: PathBuf,
    max_rows: usize,
    compaction_slack: usize,
    _marker: PhantomData<T>,
}

impl<T> RollingStore<T>
where
    T: Serialize + DeserializeOwned,
{
    /// Construct a rolling store backed by `path`, keeping at most `max_rows` items (0 = uncapped).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, max_rows: usize) -> Self {
        Self {
            path: path.into(),
            max_rows,
            compaction_slack: 0,
            _marker: PhantomData,
        }
    }

    /// Enable high-watermark lazy compaction: allow O(1) appends up to `max_rows + slack` before trimming to `max_rows`.
    #[must_use]
    pub fn with_compaction_slack(mut self, slack: usize) -> Self {
        self.compaction_slack = slack;
        self
    }

    /// Backing JSONL file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Synchronization key derived cleanly from the backing file path.
    #[must_use]
    pub fn lock_key(&self) -> String {
        path_mutex_name(&self.path.to_string_lossy())
    }

    /// Parse all valid JSONL entries in order, tolerating UTF-8 BOM and blank/corrupt lines.
    #[must_use]
    pub fn read_all(&self) -> Vec<T> {
        let Ok(raw) = fs::read(&self.path) else {
            return Vec::new();
        };
        let clean = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
        let mut out = Vec::with_capacity((clean.len() / 160).clamp(16, 4096));
        let mut start = 0usize;
        for nl in memchr::memchr_iter(b'\n', clean) {
            let line = clean[start..nl]
                .strip_suffix(b"\r")
                .unwrap_or(&clean[start..nl]);
            if !line.iter().all(|b| b.is_ascii_whitespace()) {
                if let Ok(item) = serde_json::from_slice::<T>(line) {
                    out.push(item);
                }
            }
            start = nl + 1;
        }
        if start < clean.len() {
            let line = clean[start..]
                .strip_suffix(b"\r")
                .unwrap_or(&clean[start..]);
            if !line.iter().all(|b| b.is_ascii_whitespace()) {
                if let Ok(item) = serde_json::from_slice::<T>(line) {
                    out.push(item);
                }
            }
        }
        out
    }

    /// Read up to the most recent `limit` parsed entries, reverse-seeking from EOF on large files.
    #[must_use]
    pub fn read_tail(&self, limit: usize) -> Vec<T> {
        if limit == 0 {
            return Vec::new();
        }
        let Ok(mut f) = File::open(&self.path) else {
            return Vec::new();
        };
        let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if file_len == 0 {
            return Vec::new();
        }
        if file_len <= 65_536 {
            let mut raw = String::with_capacity(file_len as usize);
            if f.read_to_string(&mut raw).is_err() {
                return Vec::new();
            }
            let mut all: Vec<T> = crate::sync::strip_utf8_bom(&raw)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str::<T>(l).ok())
                .collect();
            if all.len() > limit {
                all = all.split_off(all.len() - limit);
            }
            return all;
        }
        // Scan backwards in 64 KiB pooled chunks to find at least `limit + 1` newlines so we avoid parsing old rows.
        const CHUNK_SZ: u64 = 65_536;
        let mut pos = file_len;
        let mut target_start = 0u64;
        let mut seen_lf = 0usize;
        let mut buf = crate::pool::global_io_buffer_pool().acquire();
        let mut skip_trailing_lf = true;
        'scan: while pos > 0 {
            let read_len = pos.min(CHUNK_SZ) as usize;
            let chunk_start = pos - read_len as u64;
            if f.seek(SeekFrom::Start(chunk_start)).is_err()
                || f.read_exact(&mut buf[..read_len]).is_err()
            {
                break;
            }
            for idx in memchr::memchr_iter(b'\n', &buf[..read_len]).rev() {
                if skip_trailing_lf && chunk_start + (idx as u64) + 1 == file_len {
                    skip_trailing_lf = false;
                    continue;
                }
                skip_trailing_lf = false;
                seen_lf += 1;
                if seen_lf >= limit {
                    target_start = chunk_start + (idx as u64) + 1;
                    break 'scan;
                }
            }
            pos = chunk_start;
        }
        if f.seek(SeekFrom::Start(target_start)).is_err() {
            return Vec::new();
        }
        let mut tail_raw = String::new();
        if f.read_to_string(&mut tail_raw).is_err() {
            return Vec::new();
        }
        let mut parsed: Vec<T> = crate::sync::strip_utf8_bom(&tail_raw)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<T>(l).ok())
            .collect();
        if parsed.len() > limit {
            parsed = parsed.split_off(parsed.len() - limit);
        }
        parsed
    }

    /// Scan backwards from EOF in bounded 64 KiB chunks, parsing JSONL rows until `should_stop(&item)` returns `true` or `limit` is reached.
    #[must_use]
    pub fn read_tail_until<F>(&self, limit: usize, mut should_stop: F) -> Vec<T>
    where
        F: FnMut(&T) -> bool,
    {
        if limit == 0 {
            return Vec::new();
        }
        let Ok(mut file) = File::open(&self.path) else {
            return Vec::new();
        };
        let Ok(file_len) = file.metadata().map(|m| m.len()) else {
            return Vec::new();
        };
        if file_len == 0 {
            return Vec::new();
        }

        const CHUNK_BYTES: u64 = 64 * 1024;
        let mut pos = file_len;
        let mut carry: Vec<u8> = Vec::new();
        let mut rev_items: Vec<T> = Vec::new();
        let mut chunk_buf = Vec::with_capacity(CHUNK_BYTES as usize);
        let mut join_buf = Vec::new();

        'chunks: while pos > 0 {
            let start = pos.saturating_sub(CHUNK_BYTES);
            let len = (pos - start) as usize;
            chunk_buf.resize(len, 0);
            if file.seek(SeekFrom::Start(start)).is_err()
                || file.read_exact(&mut chunk_buf).is_err()
            {
                break;
            }
            pos = start;

            let use_joined = !carry.is_empty();
            if use_joined {
                join_buf.clear();
                join_buf.reserve(len + carry.len());
                join_buf.extend_from_slice(&chunk_buf);
                join_buf.extend_from_slice(&carry);
                carry.clear();
            }
            let segment: &[u8] = if use_joined { &join_buf } else { &chunk_buf };

            let search_from = if pos > 0 {
                match memchr::memchr(b'\n', segment) {
                    Some(nl_idx) => {
                        carry.extend_from_slice(&segment[..nl_idx]);
                        nl_idx + 1
                    }
                    None => {
                        carry.extend_from_slice(segment);
                        continue;
                    }
                }
            } else {
                0
            };

            let slice = &segment[search_from..];
            let mut end = slice.len();
            for nl in memchr::memchr_iter(b'\n', slice).rev() {
                let raw = &slice[nl + 1..end];
                end = nl;
                let mut trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
                if pos == 0 && nl == 0 {
                    trimmed = trimmed.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(trimmed);
                }
                if !trimmed.iter().all(|b| b.is_ascii_whitespace()) {
                    if let Ok(item) = serde_json::from_slice::<T>(trimmed) {
                        if should_stop(&item) {
                            break 'chunks;
                        }
                        rev_items.push(item);
                        if rev_items.len() >= limit {
                            break 'chunks;
                        }
                    }
                }
            }
            if rev_items.len() < limit && end > 0 {
                let raw = &slice[..end];
                let mut trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
                if pos == 0 {
                    trimmed = trimmed.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(trimmed);
                }
                if !trimmed.iter().all(|b| b.is_ascii_whitespace()) {
                    if let Ok(item) = serde_json::from_slice::<T>(trimmed) {
                        if should_stop(&item) {
                            break 'chunks;
                        }
                        rev_items.push(item);
                    }
                }
            }
        }

        if !carry.is_empty() && rev_items.len() < limit {
            let mut trimmed = carry.as_slice().strip_suffix(b"\r").unwrap_or(&carry);
            trimmed = trimmed.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(trimmed);
            if !trimmed.iter().all(|b| b.is_ascii_whitespace()) {
                if let Ok(item) = serde_json::from_slice::<T>(trimmed) {
                    if !should_stop(&item) {
                        rev_items.push(item);
                    }
                }
            }
        }

        rev_items.reverse();
        rev_items.truncate(limit);
        rev_items
    }

    /// Atomically replace file contents with `items`, retaining only the newest `max_rows`.
    pub fn write_capped(&self, items: &[T]) -> Result<usize> {
        let slice = if self.max_rows > 0 && items.len() > self.max_rows {
            &items[items.len() - self.max_rows..]
        } else {
            items
        };
        let mut buf = Vec::with_capacity(slice.len().saturating_mul(160));
        for item in slice {
            let line = serde_json::to_string(item)?;
            buf.extend_from_slice(line.as_bytes());
            buf.push(b'\n');
        }
        write_atomic_bytes(&self.path, &buf)?;
        let key = row_cache_key(&self.path);
        if let Ok(meta) = fs::metadata(&self.path) {
            store_row_count(key, meta.len(), meta_mtime_ns(&meta), slice.len());
        } else {
            invalidate_row_count(&key);
        }
        Ok(slice.len())
    }

    /// Append a serializable item directly to the JSONL store without building an intermediate `serde_json::Value`.
    pub fn append_serialized_capped<S: Serialize>(&self, item: &S) -> Result<usize> {
        let line = serde_json::to_string(item)?;
        self.append_raw_line_capped(&line)
    }

    /// Append a single item using O(1) append when below `max_rows + compaction_slack`, or single-slice atomic rewrite on watermark compaction.
    pub fn append_capped(&self, item: &T) -> Result<usize> {
        let line = serde_json::to_string(item)?;
        self.append_raw_line_capped(&line)
    }

    /// Append a pre-serialized JSON line using O(1) append below watermark or zero-copy `memchr` tail-slicing on compaction.
    pub fn append_raw_line_capped(&self, line: &str) -> Result<usize> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)?;
            }
        }
        if !self.path.is_file() {
            let mut single = String::with_capacity(line.len() + 1);
            single.push_str(line);
            single.push('\n');
            write_atomic_utf8(&self.path, &single)?;
            return Ok(1);
        }
        let append_cap = if self.max_rows == 0 {
            0
        } else {
            self.max_rows.saturating_add(self.compaction_slack)
        };
        let cache_key = row_cache_key(&self.path);
        let mut raw_bytes: Option<Vec<u8>> = None;
        if let Ok(mut f) = OpenOptions::new().read(true).write(true).open(&self.path) {
            if let Ok(meta) = f.metadata() {
                let len = meta.len();
                let mtime_ns = meta_mtime_ns(&meta);
                if len > 0 {
                    // Zero-scan O(1) append when in-process stat+mtime+row-count cache matches & tail ends with LF.
                    if let Some(cached_rows) = cached_row_count(&cache_key, len, mtime_ns) {
                        if cached_rows > 0 && (append_cap == 0 || cached_rows < append_cap) {
                            let mut last_byte = [0u8; 1];
                            let ends_lf = f.seek(SeekFrom::End(-1)).is_ok()
                                && f.read_exact(&mut last_byte).is_ok()
                                && last_byte[0] == b'\n';
                            if ends_lf {
                                f.seek(SeekFrom::End(0))?;
                                f.write_all(line.as_bytes())?;
                                f.write_all(b"\n")?;
                                let new_rows = cached_rows + 1;
                                if let Ok(after_meta) = f.metadata() {
                                    store_row_count(
                                        cache_key,
                                        after_meta.len(),
                                        meta_mtime_ns(&after_meta),
                                        new_rows,
                                    );
                                } else {
                                    invalidate_row_count(&cache_key);
                                }
                                return Ok(new_rows);
                            }
                        }
                    }

                    // Cold start or external file modification: single-read count + populate cache.
                    if len <= 4 * 1024 * 1024 {
                        let mut content = Vec::with_capacity(len as usize + 1);
                        if f.read_to_end(&mut content).is_ok() {
                            let ends_lf = content.last().copied() == Some(b'\n');
                            if ends_lf {
                                let lf_count = memchr::memchr_iter(b'\n', &content).count();
                                if lf_count > 0 && (append_cap == 0 || lf_count < append_cap) {
                                    f.seek(SeekFrom::End(0))?;
                                    f.write_all(line.as_bytes())?;
                                    f.write_all(b"\n")?;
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
                            raw_bytes = Some(content);
                        }
                    } else {
                        let mut last_byte = [0u8; 1];
                        let ends_lf = f.seek(SeekFrom::End(-1)).is_ok()
                            && f.read_exact(&mut last_byte).is_ok()
                            && last_byte[0] == b'\n';
                        if ends_lf && f.seek(SeekFrom::Start(0)).is_ok() {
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
                                f.write_all(line.as_bytes())?;
                                f.write_all(b"\n")?;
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
        }
        // Single-allocation raw compaction using `memchr` reverse newline scan (no `Vec<String>` + lossy UTF-8 roundtrip).
        let raw_bytes = raw_bytes.unwrap_or_else(|| fs::read(&self.path).unwrap_or_default());
        let clean_bytes = raw_bytes
            .strip_prefix(b"\xEF\xBB\xBF")
            .unwrap_or(&raw_bytes);
        let trimmed_bytes = if clean_bytes.ends_with(b"\n") {
            &clean_bytes[..clean_bytes.len() - 1]
        } else {
            clean_bytes
        };
        let mut keep_start = 0usize;
        let mut existing_rows = 0usize;
        if !trimmed_bytes.is_empty() {
            if self.max_rows <= 1 {
                keep_start = trimmed_bytes.len();
            } else {
                let keep_prev = self.max_rows - 1;
                let mut seen = 0usize;
                for idx in memchr::memchr_iter(b'\n', trimmed_bytes).rev() {
                    seen += 1;
                    if seen == keep_prev {
                        keep_start = idx + 1;
                        break;
                    }
                }
                existing_rows = seen.min(keep_prev) + usize::from(keep_start == 0);
            }
        }
        let tail_slice = &trimmed_bytes[keep_start..];
        let cap_bytes = tail_slice.len() + 2 + line.len();
        let mut out = Vec::with_capacity(cap_bytes);
        if !tail_slice.is_empty() {
            out.extend_from_slice(tail_slice);
            if !out.ends_with(b"\n") {
                out.push(b'\n');
            }
        }
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
        write_atomic_bytes(&self.path, &out)?;
        let out_rows = existing_rows.saturating_add(1).min(self.max_rows.max(1));
        if let Ok(meta) = fs::metadata(&self.path) {
            store_row_count(cache_key, meta.len(), meta_mtime_ns(&meta), out_rows);
        } else {
            invalidate_row_count(&cache_key);
        }
        Ok(out_rows)
    }

    /// Update the trailing entry in-place when `should_replace_last(&last)` is true, otherwise append via `append_raw_line_capped`.
    pub fn append_or_replace_last_capped<F>(
        &self,
        item: &T,
        should_replace_last: F,
    ) -> Result<(usize, bool)>
    where
        F: FnOnce(&T) -> bool,
    {
        if self.path.is_file() {
            if let Ok(mut f) = OpenOptions::new().read(true).write(true).open(&self.path) {
                if let Ok(meta) = f.metadata() {
                    let len = meta.len();
                    let mtime_ns = meta_mtime_ns(&meta);
                    if len > 0 {
                        // Inspect only the trailing 16 KiB to avoid full-file read when updating or skipping replacement.
                        let tail_cap = len.min(16_384);
                        let tail_off = len - tail_cap;
                        if f.seek(SeekFrom::Start(tail_off)).is_ok() {
                            let mut tail_buf = Vec::with_capacity(tail_cap as usize);
                            if f.read_to_end(&mut tail_buf).is_ok() {
                                let bom_off = usize::from(
                                    tail_off == 0 && tail_buf.starts_with(b"\xEF\xBB\xBF"),
                                );
                                let clean = &tail_buf[bom_off..];
                                let trimmed = clean.strip_suffix(b"\n").unwrap_or(clean);
                                let last_start_rel = memchr::memchr_iter(b'\n', trimmed)
                                    .next_back()
                                    .map_or(0, |idx| idx + 1);
                                let last_slice = trimmed[last_start_rel..]
                                    .strip_suffix(b"\r")
                                    .unwrap_or(&trimmed[last_start_rel..]);
                                if let Ok(last) = serde_json::from_slice::<T>(last_slice) {
                                    if should_replace_last(&last) {
                                        let line = serde_json::to_string(item)?;
                                        let key = row_cache_key(&self.path);
                                        if tail_off == 0 || last_start_rel > 0 {
                                            let abs_last_start =
                                                tail_off + (bom_off + last_start_rel) as u64;
                                            let cached = cached_row_count(&key, len, mtime_ns);
                                            f.seek(SeekFrom::Start(abs_last_start))?;
                                            f.write_all(line.as_bytes())?;
                                            f.write_all(b"\n")?;
                                            let new_len = abs_last_start + line.len() as u64 + 1;
                                            f.set_len(new_len)?;
                                            let rows = if let Some(c) = cached {
                                                c.max(1)
                                            } else if tail_off == 0 {
                                                memchr::memchr_iter(
                                                    b'\n',
                                                    &trimmed[..last_start_rel],
                                                )
                                                .count()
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
                                                    invalidate_row_count(&key);
                                                }
                                            } else {
                                                invalidate_row_count(&key);
                                            }
                                            return Ok((rows, true));
                                        }
                                        drop(f);
                                        if let Ok(raw) = fs::read(&self.path) {
                                            let r_clean =
                                                raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
                                            let r_trimmed =
                                                r_clean.strip_suffix(b"\n").unwrap_or(r_clean);
                                            let last_start = memchr::memchr_iter(b'\n', r_trimmed)
                                                .next_back()
                                                .map_or(0, |idx| idx + 1);
                                            let prefix = &r_trimmed[..last_start];
                                            let mut out =
                                                Vec::with_capacity(prefix.len() + line.len() + 2);
                                            out.extend_from_slice(prefix);
                                            if !out.is_empty() && !out.ends_with(b"\n") {
                                                out.push(b'\n');
                                            }
                                            out.extend_from_slice(line.as_bytes());
                                            out.push(b'\n');
                                            let rows = memchr::memchr_iter(b'\n', &out).count();
                                            write_atomic_bytes(&self.path, &out)?;
                                            if let Ok(meta) = fs::metadata(&self.path) {
                                                store_row_count(
                                                    key,
                                                    meta.len(),
                                                    meta_mtime_ns(&meta),
                                                    rows,
                                                );
                                            } else {
                                                invalidate_row_count(&key);
                                            }
                                            return Ok((rows, true));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let rows = self.append_capped(item)?;
        Ok((rows, false))
    }

    /// Drop items older than `cutoff_utc` (returning count removed) and rewrite atomically if changed.
    pub fn prune_by_age<F>(&self, cutoff_utc: DateTime<Utc>, extract_ts: F) -> Result<usize>
    where
        F: Fn(&T) -> Option<DateTime<Utc>>,
    {
        if !self.path.is_file() {
            return Ok(0);
        }
        let items = self.read_all();
        let before = items.len();
        let kept: Vec<T> = items
            .into_iter()
            .filter(|it| extract_ts(it).is_none_or(|ts| ts >= cutoff_utc))
            .collect();
        let removed = before.saturating_sub(kept.len());
        if removed > 0 {
            let _ = self.write_capped(&kept)?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleRow {
        id: u32,
        ts: DateTime<Utc>,
    }

    #[test]
    fn rolling_store_append_tail_and_prune_work() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(td) = dir else { return };
        let path = td.path().join("rolling.jsonl");
        let store = RollingStore::<SampleRow>::new(&path, 3);
        let now = Utc::now();

        for id in 1..=5 {
            let ts = if id <= 2 {
                now - Duration::days(10)
            } else {
                now
            };
            assert!(store.append_capped(&SampleRow { id, ts }).is_ok());
        }
        let all = store.read_all();
        assert_eq!(all.iter().map(|r| r.id).collect::<Vec<_>>(), vec![3, 4, 5]);
        assert_eq!(
            store.read_tail(2).iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![4, 5]
        );

        let store2 = RollingStore::<SampleRow>::new(td.path().join("age.jsonl"), 10);
        assert!(store2
            .write_capped(&[
                SampleRow {
                    id: 1,
                    ts: now - Duration::days(5)
                },
                SampleRow { id: 2, ts: now },
            ])
            .is_ok());
        let removed = store2.prune_by_age(now - Duration::days(1), |r| Some(r.ts));
        assert_eq!(removed.ok(), Some(1));
        assert_eq!(
            store2.read_all().iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![2]
        );

        // Exercise slack append + single-read compaction + in-place tail replacement
        let slack_path = td.path().join("slack.jsonl");
        let store3 = RollingStore::<SampleRow>::new(&slack_path, 3).with_compaction_slack(2);
        for id in 1..=6 {
            assert!(store3.append_capped(&SampleRow { id, ts: now }).is_ok());
        }
        assert_eq!(
            store3.read_all().iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![4, 5, 6]
        );
        let rep =
            store3.append_or_replace_last_capped(&SampleRow { id: 60, ts: now }, |r| r.id == 6);
        assert!(matches!(rep, Ok((3, true))));
        assert_eq!(
            store3.read_tail(1).iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![60]
        );
        let rows: Vec<SampleRow> = (1..=10).map(|id| SampleRow { id, ts: now }).collect();
        assert!(store3.write_capped(&rows).is_ok());
        let stopped = store3.read_tail_until(10, |r| r.id <= 7);
        let ids: Vec<u32> = stopped.into_iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![8, 9, 10]);
    }
}
