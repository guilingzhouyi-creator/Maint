//! Default zero-heap streaming output ring & producer (`OutputStreamRing<SLOTS>`, `#![no_std]`).
//!
//! Backs every console query, Plan 9 pipeline, and background job with bounded SPSC streaming:
//! - `BlockBounded`: returns `BackpressureFull` so producer pauses without dropping exact rows.
//! - `DropOldestWithGapMarker`: evicts oldest unread chunk in O(1), increments `dropped_chunks_total`,
//!   and sets `STREAM_FLAG_BACKPRESSURE_DROPPED` so high-rate floods NEVER freeze the console.
//! - Supports Ring 1 governance watchdog `emit_rerender_epoch` recovery signals.

use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::operation_abi::{DataFreshness, ProcessRealm};
use os_abi::stream_abi::{
    STREAM_CHUNK_MAX_BYTES, STREAM_FLAG_BACKPRESSURE_DROPPED, STREAM_FLAG_RERENDER_EPOCH,
    STREAM_RING_DEFAULT_SLOTS, StreamBackpressureMode, StreamChunkHeader,
};

/// Single bounded streaming chunk slot (`StreamChunkHeader` + inline sanitized payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamChunkSlot {
    pub header: StreamChunkHeader,
    pub payload: [u8; STREAM_CHUNK_MAX_BYTES],
}

impl StreamChunkSlot {
    /// All-zero sentinel for `SHT_NOBITS` `.bss` placement (active slots stamp `render_epoch` on emit).
    pub const ZERO: Self = Self {
        header: StreamChunkHeader {
            magic: 0,
            abi_version: 0,
            flags: 0,
            stream_id: 0,
            job_id: 0,
            req_seq: 0,
            chunk_seq: 0,
            origin_domain_id: 0,
            origin_realm: 0,
            freshness: 0,
            backpressure_mode: 0,
            payload_len: 0,
            row_offset: 0,
            row_count: 0,
            reserved0: 0,
            dropped_chunks_total: 0,
            render_epoch: 0,
            reserved1: 0,
            produced_tick: 0,
            reserved2: 0,
            crc32c: 0,
        },
        payload: [0; STREAM_CHUNK_MAX_BYTES],
    };

    #[must_use]
    pub const fn empty() -> Self {
        Self {
            header: StreamChunkHeader {
                magic: 0,
                abi_version: 0,
                flags: 0,
                stream_id: 0,
                job_id: 0,
                req_seq: 0,
                chunk_seq: 0,
                origin_domain_id: 0,
                origin_realm: 0,
                freshness: 0,
                backpressure_mode: 0,
                payload_len: 0,
                row_offset: 0,
                row_count: 0,
                reserved0: 0,
                dropped_chunks_total: 0,
                render_epoch: 1,
                reserved1: 0,
                produced_tick: 0,
                reserved2: 0,
                crc32c: 0,
            },
            payload: [0; STREAM_CHUNK_MAX_BYTES],
        }
    }

    #[must_use]
    pub fn payload_bytes(&self) -> &[u8] {
        let n = usize::from(self.header.payload_len).min(STREAM_CHUNK_MAX_BYTES);
        &self.payload[..n]
    }
}

/// Input spec for producing one streaming chunk.
#[derive(Debug, Clone, Copy)]
pub struct StreamEmitSpec<'a> {
    pub stream_id: u32,
    pub job_id: u32,
    pub req_seq: u32,
    pub origin_domain_id: u16,
    pub origin_realm: ProcessRealm,
    pub freshness: DataFreshness,
    pub row_offset: u16,
    pub row_count: u16,
    pub flags: u16,
    pub now_tick: u64,
    pub payload: &'a [u8],
}

/// Bounded zero-heap SPSC streaming ring (`SLOTS` power-of-two, e.g. `32`).
#[derive(Debug, Clone)]
pub struct OutputStreamRing<const SLOTS: usize = STREAM_RING_DEFAULT_SLOTS> {
    next_chunk_seq: u32,
    dropped_chunks_total: u32,
    render_epoch: u32,
    mode: StreamBackpressureMode,
    ring: FixedRing<StreamChunkSlot, SLOTS>,
}

impl<const SLOTS: usize> Default for OutputStreamRing<SLOTS> {
    fn default() -> Self {
        Self::new(StreamBackpressureMode::BlockBounded)
    }
}

impl<const SLOTS: usize> OutputStreamRing<SLOTS> {
    pub const ZERO: Self = Self {
        next_chunk_seq: 0,
        dropped_chunks_total: 0,
        render_epoch: 0,
        mode: StreamBackpressureMode::BlockBounded,
        ring: FixedRing::new_filled(StreamChunkSlot::ZERO),
    };

    pub fn init_zeroed(&mut self, mode: StreamBackpressureMode) {
        self.next_chunk_seq = 1;
        self.render_epoch = 1;
        self.mode = mode;
    }

    #[must_use]
    pub const fn new(mode: StreamBackpressureMode) -> Self {
        Self {
            next_chunk_seq: 1,
            dropped_chunks_total: 0,
            render_epoch: 1,
            mode,
            ring: FixedRing::new_filled(StreamChunkSlot::empty()),
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.ring.len()
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    #[inline(always)]
    #[must_use]
    pub const fn dropped_chunks_total(&self) -> u32 {
        self.dropped_chunks_total
    }

    #[inline(always)]
    #[must_use]
    pub const fn render_epoch(&self) -> u32 {
        self.render_epoch
    }

    #[inline(always)]
    #[must_use]
    pub const fn mode(&self) -> StreamBackpressureMode {
        self.mode
    }

    pub fn set_backpressure_mode(&mut self, mode: StreamBackpressureMode) {
        self.mode = mode;
    }

    /// Push one streaming chunk. Under `DropOldestWithGapMarker`, never blocks or fails when full.
    pub fn push_chunk(&mut self, spec: &StreamEmitSpec<'_>) -> Result<u32, KernelErrorCode> {
        let mut flags = spec.flags;
        if self.ring.is_full() {
            match self.mode {
                StreamBackpressureMode::BlockBounded => {
                    return Err(KernelErrorCode::BackpressureFull);
                }
                StreamBackpressureMode::DropOldestWithGapMarker => {
                    let _ = self.ring.drop_oldest();
                    self.dropped_chunks_total = self.dropped_chunks_total.saturating_add(1);
                    flags |= STREAM_FLAG_BACKPRESSURE_DROPPED;
                }
            }
        }
        let seq = self.next_chunk_seq;
        self.next_chunk_seq = self.next_chunk_seq.saturating_add(1);
        let copy_len = spec.payload.len().min(STREAM_CHUNK_MAX_BYTES);
        let header = StreamChunkHeader {
            magic: 0,
            abi_version: 0,
            flags,
            stream_id: spec.stream_id,
            job_id: spec.job_id,
            req_seq: spec.req_seq,
            chunk_seq: seq,
            origin_domain_id: spec.origin_domain_id,
            origin_realm: spec.origin_realm as u8,
            freshness: spec.freshness as u8,
            backpressure_mode: self.mode as u8,
            payload_len: copy_len as u8,
            row_offset: spec.row_offset,
            row_count: spec.row_count,
            reserved0: 0,
            dropped_chunks_total: self.dropped_chunks_total,
            render_epoch: self.render_epoch,
            reserved1: 0,
            produced_tick: spec.now_tick,
            reserved2: 0,
            crc32c: 0,
        }
        .seal();

        if let Ok(slot) = self.ring.push_slot_mut() {
            let prev_len = usize::from(slot.header.payload_len).min(STREAM_CHUNK_MAX_BYTES);
            slot.header = header;
            slot.payload[..copy_len].copy_from_slice(&spec.payload[..copy_len]);
            if prev_len > copy_len {
                slot.payload[copy_len..prev_len].fill(0);
            }
        }
        Ok(seq)
    }

    /// Advance `render_epoch` and enforce non-blocking backpressure (optionally purging backlog)
    /// without sealing a legacy text stream chunk when Domain D typed tables carry all replies.
    pub fn bump_render_epoch(&mut self, purge_backlog: bool) -> u32 {
        self.mode = StreamBackpressureMode::DropOldestWithGapMarker;
        self.render_epoch = self.render_epoch.saturating_add(1);
        if purge_backlog {
            self.dropped_chunks_total = self
                .dropped_chunks_total
                .saturating_add(self.ring.len() as u32);
            self.ring.clear();
        }
        self.render_epoch
    }

    /// Governance watchdog L1/L2 action: switch to non-blocking backpressure, advance `render_epoch`,
    /// optionally purge stale backlog, and emit a `STREAM_FLAG_RERENDER_EPOCH` resync token.
    pub fn force_rerender_resync(
        &mut self,
        purge_backlog: bool,
        origin_domain_id: u16,
        now_tick: u64,
    ) -> u32 {
        let ep = self.bump_render_epoch(purge_backlog);
        let _ = self.push_chunk(&StreamEmitSpec {
            stream_id: 0,
            job_id: 0,
            req_seq: 0,
            origin_domain_id,
            origin_realm: ProcessRealm::GovernanceControl,
            freshness: DataFreshness::Live,
            row_offset: 0,
            row_count: 0,
            flags: STREAM_FLAG_RERENDER_EPOCH,
            now_tick,
            payload: b"WATCHDOG_RERENDER_RESYNC",
        });
        ep
    }

    /// Pop the next sealed chunk in FIFO order.
    pub fn pop_chunk(&mut self) -> Option<StreamChunkSlot> {
        self.ring.pop()
    }
}
