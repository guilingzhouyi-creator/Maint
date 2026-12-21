//! Default Ring 2 streaming output consumer with input-first frame pacing, stale `req_seq`
//! filtering, origin-badge formatting, and governance watchdog forced-rerender handling
//! (`StreamOutputConsumer`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::error::KernelErrorCode;
use os_abi::stream_abi::{
    RenderFrameBudget, STREAM_FLAG_BACKPRESSURE_DROPPED, STREAM_FLAG_RERENDER_EPOCH,
    StreamChunkHeaderV2, StreamRenderHeartbeatV2,
};

/// Result of consuming one sealed streaming chunk from Ring 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamConsumeOutcome {
    /// Chunk accepted for immediate L0 viewport rendering (`origin_badge_prefix` + sanitized line).
    Accepted {
        chunk_seq: u32,
        dropped_gap: u32,
        rerender_triggered: bool,
    },
    /// Chunk rejected because its `req_seq` belongs to a cancelled/superseded request.
    IgnoredStaleRequest,
    /// Frame budget reached (`max_chunks_per_tick` / `max_rows_per_tick`); yield back to input.
    BudgetYielded,
    /// Watchdog forced a full viewport rerender epoch bump.
    WatchdogRerenderRequested(u32),
}

/// Ring 2 zero-heap default streaming consumer & watchdog heartbeat tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamOutputConsumer {
    budget: RenderFrameBudget,
    active_req_seq: u32,
    last_chunk_seq: u32,
    local_render_epoch: u32,
    last_observed_drops: u32,
    chunks_consumed_total: u64,
    stale_chunks_ignored: u64,
    rerenders_executed: u64,
    tick_chunks: u16,
    tick_rows: u16,
}

impl Default for StreamOutputConsumer {
    fn default() -> Self {
        Self::new(RenderFrameBudget::DEFAULT_INTERACTIVE)
    }
}

impl StreamOutputConsumer {
    /// All-zero initializer for `.bss` (`SHT_NOBITS`) static placement.
    pub const ZERO: Self = Self {
        budget: RenderFrameBudget::ZERO,
        active_req_seq: 0,
        last_chunk_seq: 0,
        local_render_epoch: 0,
        last_observed_drops: 0,
        chunks_consumed_total: 0,
        stale_chunks_ignored: 0,
        rerenders_executed: 0,
        tick_chunks: 0,
        tick_rows: 0,
    };

    #[must_use]
    pub const fn new(budget: RenderFrameBudget) -> Self {
        Self {
            budget,
            active_req_seq: 0,
            last_chunk_seq: 0,
            local_render_epoch: 1,
            last_observed_drops: 0,
            chunks_consumed_total: 0,
            stale_chunks_ignored: 0,
            rerenders_executed: 0,
            tick_chunks: 0,
            tick_rows: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn local_render_epoch(&self) -> u32 {
        self.local_render_epoch
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_chunk_seq(&self) -> u32 {
        self.last_chunk_seq
    }

    #[inline(always)]
    #[must_use]
    pub const fn rerenders_executed(&self) -> u64 {
        self.rerenders_executed
    }

    #[inline(always)]
    #[must_use]
    pub const fn stale_chunks_ignored(&self) -> u64 {
        self.stale_chunks_ignored
    }

    pub fn bind_request(&mut self, req_seq: u32) {
        self.active_req_seq = req_seq;
        self.last_chunk_seq = 0;
    }

    pub fn reset_tick_budget(&mut self) {
        self.tick_chunks = 0;
        self.tick_rows = 0;
    }

    /// Zero-syscall check whether Ring 1 governance watchdog requested a full rerender epoch bump.
    pub fn check_watchdog_epoch(&mut self, hb: &StreamRenderHeartbeatV2) -> Option<u32> {
        let req = hb.requested_rerender_epoch();
        if req > self.local_render_epoch {
            self.local_render_epoch = req;
            self.rerenders_executed = self.rerenders_executed.saturating_add(1);
            Some(req)
        } else {
            None
        }
    }

    /// Validate and account for one incoming Ring 1 [`StreamChunkHeaderV2`] under frame budget.
    pub fn accept_chunk(
        &mut self,
        header: &StreamChunkHeaderV2,
        elapsed_ticks: u64,
        hb: Option<&StreamRenderHeartbeatV2>,
    ) -> Result<StreamConsumeOutcome, KernelErrorCode> {
        header.validate()?;
        if let Some(h) = hb
            && let Some(new_ep) = self.check_watchdog_epoch(h)
        {
            return Ok(StreamConsumeOutcome::WatchdogRerenderRequested(new_ep));
        }

        let is_rerender_token = (header.flags & STREAM_FLAG_RERENDER_EPOCH) != 0;
        if !is_rerender_token
            && self.active_req_seq != 0
            && header.req_seq != 0
            && header.req_seq != self.active_req_seq
        {
            self.stale_chunks_ignored = self.stale_chunks_ignored.saturating_add(1);
            return Ok(StreamConsumeOutcome::IgnoredStaleRequest);
        }

        if !is_rerender_token
            && !self
                .budget
                .allows_more(self.tick_chunks, self.tick_rows, elapsed_ticks)
        {
            return Ok(StreamConsumeOutcome::BudgetYielded);
        }

        let mut rerender_triggered = false;
        if is_rerender_token || header.render_epoch > self.local_render_epoch {
            self.local_render_epoch = header.render_epoch.max(self.local_render_epoch);
            self.rerenders_executed = self.rerenders_executed.saturating_add(1);
            rerender_triggered = true;
        }

        let dropped_gap = if (header.flags & STREAM_FLAG_BACKPRESSURE_DROPPED) != 0
            && header.dropped_chunks_total > self.last_observed_drops
        {
            let delta = header.dropped_chunks_total - self.last_observed_drops;
            self.last_observed_drops = header.dropped_chunks_total;
            delta
        } else {
            0
        };

        self.last_chunk_seq = header.chunk_seq;
        self.chunks_consumed_total = self.chunks_consumed_total.saturating_add(1);
        self.tick_chunks = self.tick_chunks.saturating_add(1);
        self.tick_rows = self.tick_rows.saturating_add(header.row_count.max(1));

        Ok(StreamConsumeOutcome::Accepted {
            chunk_seq: header.chunk_seq,
            dropped_gap,
            rerender_triggered,
        })
    }

    /// Synchronize local render epoch for a single-CRC32C typed table reply, honoring
    /// Ring 1 watchdog rerender requests identically to streamed chunks.
    pub fn accept_typed_table_epoch(
        &mut self,
        render_epoch: u32,
        flags: u32,
        hb: Option<&StreamRenderHeartbeatV2>,
    ) -> bool {
        let mut rerender = false;
        if let Some(h) = hb
            && self.check_watchdog_epoch(h).is_some()
        {
            rerender = true;
        }
        let is_token = (flags & u32::from(STREAM_FLAG_RERENDER_EPOCH)) != 0;
        if is_token || render_epoch > self.local_render_epoch {
            self.local_render_epoch = render_epoch.max(self.local_render_epoch);
            self.rerenders_executed = self.rerenders_executed.saturating_add(1);
            rerender = true;
        }
        self.last_chunk_seq = self.last_chunk_seq.saturating_add(1);
        self.chunks_consumed_total = self.chunks_consumed_total.saturating_add(1);
        rerender
    }

    /// Record a completed L0 framebuffer commit to shared [`StreamRenderHeartbeatV2`] (0 syscalls).
    pub fn record_frame_commit(&self, hb: &StreamRenderHeartbeatV2, now_tick: u64, frame_seq: u64) {
        hb.record_commit(
            now_tick,
            frame_seq,
            self.last_chunk_seq,
            self.local_render_epoch,
        );
    }
}
