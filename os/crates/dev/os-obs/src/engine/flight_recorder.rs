//! Cooldown-debounced SHA-256 hash-chained anomaly flight recorder (`2,048`-frame sliding ring ->
//! immutable `.gos1` anomaly tape + atomic `replay-index.json`).

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use os_abi::gos1::{GOS1_MAX_FRAME_BYTES, encode_gos1_frame};

use crate::codec::sha256_png::sha256_hex;
use crate::codec::stream_reader::DecodedGos1;
use crate::engine::audit::escape_json_str;

pub const DEFAULT_RING_CAPACITY: usize = 2048;
pub const DEFAULT_SAME_TRIGGER_COOLDOWN_SECS: u64 = 60;
pub const DEFAULT_GLOBAL_COOLDOWN_SECS: u64 = 180;
pub const DEFAULT_MAX_SNAPSHOTS_PER_RUN: usize = 3;

#[derive(Debug, Clone)]
pub struct FlightRecorderConfig {
    pub out_dir: PathBuf,
    pub ring_capacity: usize,
    pub same_trigger_cooldown_secs: u64,
    pub global_cooldown_secs: u64,
    pub max_snapshots: usize,
}

impl FlightRecorderConfig {
    #[must_use]
    pub fn new(out_dir: impl Into<PathBuf>) -> Self {
        Self {
            out_dir: out_dir.into(),
            ring_capacity: DEFAULT_RING_CAPACITY,
            same_trigger_cooldown_secs: DEFAULT_SAME_TRIGGER_COOLDOWN_SECS,
            global_cooldown_secs: DEFAULT_GLOBAL_COOLDOWN_SECS,
            max_snapshots: DEFAULT_MAX_SNAPSHOTS_PER_RUN,
        }
    }
}

/// One hash-chained anomaly flight-recorder bundle entry persisted in `replay-index.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlightSnapshotRecord {
    pub snapshot_id: u32,
    pub trigger_kind: String,
    pub triggered_at_secs: u64,
    pub frame_count: usize,
    pub tape_file: String,
    pub tape_sha256: String,
    pub prev_chain_sha256: String,
    pub chain_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerOutcome {
    Captured(u32),
    DebouncedSameTrigger,
    DebouncedGlobalCap,
    MaxSnapshotsReached,
}

/// Sliding-window anomaly flight recorder with strict cooldown debouncing & SHA-256 chain.
pub struct FlightRecorder {
    cfg: FlightRecorderConfig,
    ring: VecDeque<DecodedGos1>,
    last_trigger_by_kind: HashMap<String, u64>,
    last_global_trigger_secs: Option<u64>,
    chain_head: String,
    pub snapshots: Vec<FlightSnapshotRecord>,
    pub suppressed_count: u64,
}

impl FlightRecorder {
    #[must_use]
    pub fn new(mut cfg: FlightRecorderConfig) -> Self {
        let cap = cfg.ring_capacity.max(16);
        cfg.ring_capacity = cap;
        Self {
            cfg,
            ring: VecDeque::with_capacity(cap),
            last_trigger_by_kind: HashMap::new(),
            last_global_trigger_secs: None,
            chain_head: "0".repeat(64),
            snapshots: Vec::new(),
            suppressed_count: 0,
        }
    }

    pub fn push_frame(&mut self, rec: DecodedGos1) {
        if self.ring.len() >= self.cfg.ring_capacity {
            self.ring.pop_front();
        }
        self.ring.push_back(rec);
    }

    #[must_use]
    pub fn buffered_frames(&self) -> usize {
        self.ring.len()
    }

    #[must_use]
    pub fn chain_head(&self) -> &str {
        &self.chain_head
    }

    /// Evaluate cooldown gates and, if permitted, flush the sliding `GOS1` ring to a SHA-256
    /// hash-chained anomaly tape + atomic `replay-index.json`.
    pub fn maybe_trigger(
        &mut self,
        trigger_kind: &str,
        now_secs: u64,
    ) -> io::Result<TriggerOutcome> {
        if self.snapshots.len() >= self.cfg.max_snapshots {
            self.suppressed_count += 1;
            return Ok(TriggerOutcome::MaxSnapshotsReached);
        }
        if let Some(&prev) = self.last_trigger_by_kind.get(trigger_kind)
            && now_secs.saturating_sub(prev) < self.cfg.same_trigger_cooldown_secs
        {
            self.suppressed_count += 1;
            return Ok(TriggerOutcome::DebouncedSameTrigger);
        }
        if let Some(prev_global) = self.last_global_trigger_secs
            && self.snapshots.len() >= 2
            && now_secs.saturating_sub(prev_global) < self.cfg.global_cooldown_secs
        {
            self.suppressed_count += 1;
            return Ok(TriggerOutcome::DebouncedGlobalCap);
        }

        fs::create_dir_all(&self.cfg.out_dir)?;
        let snapshot_id = (self.snapshots.len() as u32) + 1;
        let tape_name = format!(
            "flight-{snapshot_id:03}-{}.gos1",
            sanitize_slug(trigger_kind)
        );
        let tape_path = self.cfg.out_dir.join(&tape_name);

        let mut tape_bytes = Vec::with_capacity(self.ring.len() * GOS1_MAX_FRAME_BYTES);
        let mut wire = [0u8; GOS1_MAX_FRAME_BYTES];
        let mut written = 0usize;
        for rec in &self.ring {
            if let Some(n) = encode_gos1_frame(&rec.frame, &mut wire) {
                tape_bytes.extend_from_slice(&wire[..n]);
                written += 1;
            }
        }
        write_file_atomic(&tape_path, &tape_bytes)?;
        let tape_sha = sha256_hex(&tape_bytes);
        let prev_chain = self.chain_head.clone();
        let chain_input =
            format!("{prev_chain}|{snapshot_id}|{trigger_kind}|{now_secs}|{tape_sha}");
        let chain_sha = sha256_hex(chain_input.as_bytes());
        self.chain_head = chain_sha.clone();

        self.last_trigger_by_kind
            .insert(trigger_kind.to_owned(), now_secs);
        self.last_global_trigger_secs = Some(now_secs);
        self.snapshots.push(FlightSnapshotRecord {
            snapshot_id,
            trigger_kind: trigger_kind.to_owned(),
            triggered_at_secs: now_secs,
            frame_count: written,
            tape_file: tape_name,
            tape_sha256: tape_sha,
            prev_chain_sha256: prev_chain,
            chain_sha256: chain_sha,
        });
        self.persist_index_atomic()?;
        Ok(TriggerOutcome::Captured(snapshot_id))
    }

    fn persist_index_atomic(&self) -> io::Result<()> {
        let mut json = String::with_capacity(512 + self.snapshots.len() * 256);
        json.push_str("{\n  \"schema\": \"gateos-flight-index-v1\",\n");
        json.push_str(&format!("  \"chain_head\": \"{}\",\n", self.chain_head));
        json.push_str(&format!(
            "  \"suppressed_count\": {},\n",
            self.suppressed_count
        ));
        json.push_str("  \"snapshots\": [");
        for (i, s) in self.snapshots.iter().enumerate() {
            if i > 0 {
                json.push(',');
            }
            json.push_str(&format!(
                "\n    {{\"id\":{},\"trigger\":\"{}\",\"ts_secs\":{},\"frames\":{},\"tape_file\":\"{}\",\"tape_sha256\":\"{}\",\"prev_chain\":\"{}\",\"chain_sha256\":\"{}\"}}",
                s.snapshot_id,
                escape_json_str(&s.trigger_kind),
                s.triggered_at_secs,
                s.frame_count,
                escape_json_str(&s.tape_file),
                s.tape_sha256,
                s.prev_chain_sha256,
                s.chain_sha256,
            ));
        }
        if !self.snapshots.is_empty() {
            json.push_str("\n  ");
        }
        json.push_str("]\n}\n");
        write_file_atomic(&self.cfg.out_dir.join("replay-index.json"), json.as_bytes())
    }
}

/// Verify hash-chain integrity across all recorded `FlightSnapshotRecord`s and their on-disk tapes.
pub fn verify_flight_chain(dir: &Path, snapshots: &[FlightSnapshotRecord]) -> io::Result<bool> {
    let mut prev = "0".repeat(64);
    for s in snapshots {
        if s.prev_chain_sha256 != prev {
            return Ok(false);
        }
        let raw = fs::read(dir.join(&s.tape_file))?;
        let tape_sha = sha256_hex(&raw);
        if tape_sha != s.tape_sha256 {
            return Ok(false);
        }
        let expected_chain = sha256_hex(
            format!(
                "{prev}|{}|{}|{}|{tape_sha}",
                s.snapshot_id, s.trigger_kind, s.triggered_at_secs
            )
            .as_bytes(),
        );
        if expected_chain != s.chain_sha256 {
            return Ok(false);
        }
        prev = expected_chain;
    }
    Ok(true)
}

fn sanitize_slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(32));
    for b in s.bytes().take(32) {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            out.push(b as char);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("anomaly");
    }
    out
}

pub(crate) fn write_file_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}
