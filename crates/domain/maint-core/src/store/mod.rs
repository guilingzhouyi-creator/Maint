mod cache;
mod hash_chain;
mod rolling;

use crate::error::Result;
use crate::sync::write_atomic_utf8;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub(crate) use cache::shrink_row_count_cache;
pub use hash_chain::append_hash_chained_batch_inner;
pub use rolling::{AuditHistoryRecord, RollingStore, append_raw_line_capped_inner};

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

pub(super) fn for_each_nonempty_jsonl_line(path: &Path, cb: &mut dyn FnMut(&[u8])) {
    let Ok(file) = File::open(path) else {
        return;
    };
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, file);
    let mut line_buf: Vec<u8> = Vec::with_capacity(512);
    let mut is_first = true;
    loop {
        line_buf.clear();
        let Ok(n) = std::io::BufRead::read_until(&mut reader, b'\n', &mut line_buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        let mut slice = line_buf.as_slice();
        if is_first {
            is_first = false;
            slice = slice.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(slice);
        }
        slice = slice.strip_suffix(b"\n").unwrap_or(slice);
        slice = slice.strip_suffix(b"\r").unwrap_or(slice);
        if !slice.iter().all(|b| b.is_ascii_whitespace()) {
            cb(slice);
        }
    }
}

pub fn scan_tail_jsonl_bytes_rev(path: &Path, on_line: &mut dyn FnMut(&[u8]) -> bool) {
    let Ok(mut file) = File::open(path) else {
        return;
    };
    let Ok(file_len) = file.metadata().map(|m| m.len()) else {
        return;
    };
    if file_len == 0 {
        return;
    }

    const CHUNK_BYTES: u64 = 64 * 1024;
    let mut pos = file_len;
    let mut carry: Vec<u8> = Vec::new();
    let mut chunk_buf = crate::pool::global_io_buffer_pool().acquire();
    let mut join_buf = Vec::new();

    'chunks: while pos > 0 {
        let start = pos.saturating_sub(CHUNK_BYTES);
        let len = (pos - start) as usize;
        chunk_buf.resize(len, 0);
        if file.seek(SeekFrom::Start(start)).is_err() || file.read_exact(&mut chunk_buf).is_err() {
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
            if !trimmed.iter().all(|b| b.is_ascii_whitespace()) && on_line(trimmed) {
                break 'chunks;
            }
        }
        if end > 0 {
            let raw = &slice[..end];
            let mut trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
            if pos == 0 {
                trimmed = trimmed.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(trimmed);
            }
            if !trimmed.iter().all(|b| b.is_ascii_whitespace()) && on_line(trimmed) {
                break 'chunks;
            }
        }
    }

    if !carry.is_empty() {
        let mut trimmed = carry.strip_suffix(b"\r").unwrap_or(&carry);
        trimmed = trimmed.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(trimmed);
        if !trimmed.iter().all(|b| b.is_ascii_whitespace()) {
            let _ = on_line(trimmed);
        }
    }
}

/// Pure zero-allocation tail-compaction slicer for JSONL buffers.
#[must_use]
pub fn compact_tail_slice(raw: &[u8], max_prev_rows: usize) -> (&[u8], usize) {
    let clean_bytes = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw);
    let trimmed_bytes = clean_bytes.strip_suffix(b"\n").unwrap_or(clean_bytes);
    if trimmed_bytes.is_empty() || max_prev_rows == 0 {
        return (&[], 0);
    }
    let mut keep_start = 0usize;
    let mut seen = 0usize;
    if trimmed_bytes.len() < 32 {
        for (idx, &b) in trimmed_bytes.iter().enumerate().rev() {
            if b == b'\n' {
                seen += 1;
                if seen == max_prev_rows {
                    keep_start = idx + 1;
                    break;
                }
            }
        }
    } else {
        for idx in memchr::memchr_iter(b'\n', trimmed_bytes).rev() {
            seen += 1;
            if seen == max_prev_rows {
                keep_start = idx + 1;
                break;
            }
        }
    }
    let tail = &trimmed_bytes[keep_start..];
    let existing_rows = if tail.is_empty() {
        0
    } else {
        seen.min(max_prev_rows) + usize::from(keep_start == 0)
    };
    (tail, existing_rows)
}
