//! Snapshot-bounded replay of the append-only telemetry journal.
use super::types::TelemetryCloudEventV1;
use maint_core::{
    OutPaths, config::catalog::MAX_MCP_RESOURCE_BYTES, open_bus::STREAM_PAGE_MAX_ITEMS,
    store::RollingStore,
};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Take},
    path::Path,
};

/// Read the latest monotonic sequence number recorded in `push-stream.jsonl` (pure read-only).
#[must_use]
pub fn read_latest_push_seq(out_dir: &Path) -> u64 {
    #[derive(serde::Deserialize, serde::Serialize)]
    struct PushSeqRow {
        maintseq: u64,
    }
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    RollingStore::<PushSeqRow>::new(&stream_p, 1)
        .read_tail(1)
        .first()
        .map_or(0, |r| r.maintseq)
}

/// Seek on one file handle and pin the end before reading. A concurrent append
/// is visible on the next poll and rotation cannot mix two journals.
pub struct PushReplay {
    input: Take<BufReader<File>>,
    line: Vec<u8>,
    cursor: u64,
    pending: Option<TelemetryCloudEventV1>,
}

fn decode(line: &[u8]) -> Option<TelemetryCloudEventV1> {
    let bytes = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line);
    maint_core::from_json_bytes::<TelemetryCloudEventV1>(bytes)
        .ok()
        .filter(|ev| {
            ev.specversion == "1.0" && maint_core::open_bus::valid_event_type(&ev.event_type)
        })
}

fn read_record(input: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<bool> {
    line.clear();
    if input
        .take(MAX_MCP_RESOURCE_BYTES as u64 + 1)
        .read_until(b'\n', line)?
        > MAX_MCP_RESOURCE_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized telemetry record",
        ));
    }
    Ok(!line.is_empty())
}

impl PushReplay {
    pub fn open(dir: &Path, after: u64) -> io::Result<Option<Self>> {
        let path = OutPaths::new(dir).telemetry_push_stream_jsonl();
        let file = match File::open(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            f => f?,
        };
        let end = file.metadata()?.len();
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        let (mut lo, mut hi) = (0, end);
        // Near-live subscribers typically need just the last record. Inspect
        // the last buffer once. Never interpret a partial first row as a probe.
        if after != 0 && end > reader.capacity() as u64 {
            let start = end - reader.capacity() as u64;
            reader.seek(SeekFrom::Start(start))?;
            let buf = reader.fill_buf()?;
            // Only a full read ending at the captured EOF can prove that
            // there is no further event after this one.
            if buf.len() as u64 == end - start {
                let mut right = buf.len();
                for lf in memchr::memrchr_iter(b'\n', buf) {
                    let row = &buf[lf + 1..right];
                    right = lf;
                    if row.is_empty() {
                        continue;
                    }
                    if let Some(ev) = decode(row) {
                        if ev.maintseq <= after.saturating_add(1) {
                            return Ok(Some(Self {
                                input: reader.take(0),
                                line,
                                cursor: after,
                                pending: (ev.maintseq > after).then_some(ev),
                            }));
                        }
                        break;
                    }
                }
            }
        }
        // A bad probe can only narrow the search to the left. Advance the
        // lower bound exclusively past a decoded, acknowledged record.
        while after != 0 && hi - lo > reader.capacity() as u64 {
            let mid = lo + (hi - lo) / 2;
            reader.seek(SeekFrom::Start(mid))?;
            let mut probe = reader.by_ref().take(end - mid);
            probe.skip_until(b'\n')?;
            if read_record(&mut probe, &mut line)?
                && decode(&line).is_some_and(|ev| ev.maintseq <= after)
            {
                lo = end - probe.limit();
                hi = hi.max(lo);
            } else {
                hi = mid;
            }
        }
        reader.seek(SeekFrom::Start(lo))?;
        Ok(Some(Self {
            input: reader.take(end - lo),
            line,
            cursor: after,
            pending: None,
        }))
    }

    pub fn next_event(&mut self) -> io::Result<Option<TelemetryCloudEventV1>> {
        if let Some(ev) = self.pending.take() {
            self.cursor = ev.maintseq;
            return Ok(Some(ev));
        }
        while read_record(&mut self.input, &mut self.line)? {
            if let Some(ev) = decode(&self.line)
                && ev.maintseq > self.cursor
            {
                self.cursor = ev.maintseq;
                return Ok(Some(ev));
            }
        }
        Ok(None)
    }
}

#[must_use]
pub fn read_push_stream_since(dir: &Path, after: u64, limit: usize) -> Vec<TelemetryCloudEventV1> {
    let Ok(Some(mut input)) = PushReplay::open(dir, after) else {
        return Vec::new();
    };
    std::iter::from_fn(|| input.next_event().ok().flatten())
        .take(limit.clamp(1, STREAM_PAGE_MAX_ITEMS))
        .collect()
}

pub fn read_push_resource(dir: &Path, after: u64, limit: usize) -> io::Result<String> {
    let Some(mut input) = PushReplay::open(dir, after)? else {
        return Ok(String::new());
    };
    let mut page = Vec::new();
    for _ in 0..limit {
        let Some(event) = input.next_event()? else {
            break;
        };
        let start = page.len();
        serde_json::to_writer(&mut page, &event)?;
        page.push(b'\n');
        if page.len() > MAX_MCP_RESOURCE_BYTES {
            if start == 0 {
                return Err(io::Error::other("event exceeds page bound"));
            }
            page.truncate(start);
            break;
        }
    }
    String::from_utf8(page).map_err(io::Error::other)
}
