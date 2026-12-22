//! Default zero-heap streaming output ABI, frame-pacing budgets, origin badges, and
//! governance render-liveness watchdog descriptors (`#![no_std]`, `#![forbid(unsafe_code)]`).

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};

use crate::codec::{Crc32cHasher, crc32c_words14_seeded};
use crate::constants::{ABI_STREAM_CHUNK_MAGIC, ABI_VERSION};
use crate::error::KernelErrorCode;
use crate::operation_abi::{DataFreshness, ProcessRealm};

const STREAM_MAGIC_CRC_SEED: u32 = Crc32cHasher::const_seed(&ABI_STREAM_CHUNK_MAGIC.to_le_bytes());

/// Stream chunk lifecycle and governance recovery flags (`StreamChunkHeader::flags`).
pub const STREAM_FLAG_FIRST: u16 = 1 << 0;
pub const STREAM_FLAG_EOF: u16 = 1 << 1;
pub const STREAM_FLAG_BACKPRESSURE_DROPPED: u16 = 1 << 2;
pub const STREAM_FLAG_RERENDER_EPOCH: u16 = 1 << 3;
pub const STREAM_FLAG_PAGE_SCOPED: u16 = 1 << 4;
pub const STREAM_FLAG_RECOVERED: u16 = 1 << 5;
pub const STREAM_FLAG_ALL: u16 = 0x003F;

/// Default bounded output stream ring capacity (power of two, zero heap).
pub const STREAM_RING_DEFAULT_SLOTS: usize = 32;
/// Maximum payload bytes inline inside one stream chunk slot (fits formatted row slices).
pub const STREAM_CHUNK_MAX_BYTES: usize = 256;

/// Explicit backpressure policy for default console streaming channels.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamBackpressureMode {
    /// Pause producer with hard deadline until consumer drains (exact tables / receipts).
    #[default]
    BlockBounded = 0,
    /// Evict oldest unread chunk and emit a visible gap counter (high-rate logs / telemetry).
    DropOldestWithGapMarker = 1,
}

impl StreamBackpressureMode {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::BlockBounded),
            1 => Some(Self::DropOldestWithGapMarker),
            _ => None,
        }
    }
}

/// Authenticated non-color-only stream provenance badge painted at the start of streamed blocks.
///
/// Prevents a lower-privilege or background process from impersonating another process or
/// Ring 1 governance output via colors alone.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamOriginBadge {
    pub origin_domain_id: u16,
    pub origin_realm: u8,
    pub freshness: u8,
    pub job_id: u32,
}

impl StreamOriginBadge {
    #[must_use]
    pub const fn new(
        origin_domain_id: u16,
        realm: ProcessRealm,
        freshness: DataFreshness,
        job_id: u32,
    ) -> Self {
        Self {
            origin_domain_id,
            origin_realm: realm as u8,
            freshness: freshness as u8,
            job_id,
        }
    }

    /// Format a compact, unforgeable ASCII origin tag (e.g. `[R1:proc]`, `[R1:mm]`, `[R2:j3]`).
    pub fn format_prefix(&self, out: &mut [u8]) -> usize {
        use crate::constants::{
            DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
            DOMAIN_IDL_REGISTRY, DOMAIN_MEMORY, DOMAIN_NS, DOMAIN_PROCMGR, DOMAIN_RESCUE,
            DOMAIN_SCHED, DOMAIN_STORAGE,
        };
        if matches!(
            ProcessRealm::from_u8(self.origin_realm),
            Some(ProcessRealm::GovernanceControl | ProcessRealm::SystemDaemon)
        ) {
            let named: Option<&[u8]> = match self.origin_domain_id {
                DOMAIN_NS => Some(b"[R1:ns]"),
                DOMAIN_GOV => Some(b"[R1:gov]"),
                DOMAIN_STORAGE => Some(b"[R1:stor]"),
                DOMAIN_PROCMGR => Some(b"[R1:proc]"),
                DOMAIN_DEVMGR => Some(b"[R1:dev]"),
                DOMAIN_RESCUE => Some(b"[R1:resc]"),
                DOMAIN_FIRMWARE => Some(b"[R1:fw]"),
                DOMAIN_CONSOLE => Some(b"[R1:sys]"),
                DOMAIN_IDL_REGISTRY => Some(b"[R1:idl]"),
                DOMAIN_COMPOSITOR => Some(b"[R1:comp]"),
                DOMAIN_MEMORY => Some(b"[R1:mm]"),
                DOMAIN_SCHED => Some(b"[R1:sched]"),
                _ => None,
            };
            if let Some(tag) = named {
                let n = tag.len().min(out.len());
                out[..n].copy_from_slice(&tag[..n]);
                return n;
            }
        }
        let tag: &[u8] = match ProcessRealm::from_u8(self.origin_realm) {
            Some(ProcessRealm::KernelCore) => b"[R0:d",
            Some(ProcessRealm::GovernanceControl | ProcessRealm::SystemDaemon) => b"[R1:d",
            Some(ProcessRealm::DriverHost) => b"[DR:d",
            Some(ProcessRealm::UserSession | ProcessRealm::UserApplication) => b"[R2:j",
            None => b"[??:d",
        };
        let mut pos = 0usize;
        let tn = tag.len().min(out.len());
        out[..tn].copy_from_slice(&tag[..tn]);
        pos += tn;
        let num = match ProcessRealm::from_u8(self.origin_realm) {
            Some(ProcessRealm::UserSession | ProcessRealm::UserApplication) => self.job_id,
            _ => u32::from(self.origin_domain_id),
        };
        pos += crate::ascii_fmt::write_u64_dec_slice(u64::from(num), &mut out[pos..]);
        if pos < out.len() {
            out[pos] = b']';
            pos += 1;
        }
        pos
    }
}

/// 64-byte cacheline-aligned CRC32C-sealed streaming output chunk header.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamChunkHeader {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub stream_id: u32,
    pub job_id: u32,
    pub req_seq: u32,
    pub chunk_seq: u32,
    pub origin_domain_id: u16,
    pub origin_realm: u8,
    pub freshness: u8,
    pub backpressure_mode: u8,
    pub payload_len: u8,
    pub row_offset: u16,
    pub row_count: u16,
    pub reserved0: u16,
    pub dropped_chunks_total: u32,
    pub render_epoch: u32,
    pub reserved1: u32,
    pub produced_tick: u64,
    pub reserved2: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<StreamChunkHeader>() == 64);
    assert!(core::mem::align_of::<StreamChunkHeader>() == 64);
    assert!(core::mem::offset_of!(StreamChunkHeader, crc32c) == 60);
};

impl StreamChunkHeader {
    #[inline(always)]
    const fn compute_crc_with_valid_magic(&self) -> u32 {
        crc32c_words14_seeded(
            STREAM_MAGIC_CRC_SEED,
            [
                (self.abi_version as u32) | ((self.flags as u32) << 16),
                self.stream_id,
                self.job_id,
                self.req_seq,
                self.chunk_seq,
                (self.origin_domain_id as u32)
                    | ((self.origin_realm as u32) << 16)
                    | ((self.freshness as u32) << 24),
                (self.backpressure_mode as u32)
                    | ((self.payload_len as u32) << 8)
                    | ((self.row_offset as u32) << 16),
                (self.row_count as u32) | ((self.reserved0 as u32) << 16),
                self.dropped_chunks_total,
                self.render_epoch,
                self.reserved1,
                self.produced_tick as u32,
                (self.produced_tick >> 32) as u32,
                self.reserved2,
            ],
        )
    }

    #[inline]
    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_STREAM_CHUNK_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
        self
    }

    #[inline]
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_STREAM_CHUNK_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !STREAM_FLAG_ALL) != 0
            || self.reserved0 != 0
            || self.reserved1 != 0
            || self.reserved2 != 0
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if ProcessRealm::from_u8(self.origin_realm).is_none()
            || DataFreshness::from_u8(self.freshness).is_none()
            || StreamBackpressureMode::from_u8(self.backpressure_mode).is_none()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    #[must_use]
    pub const fn origin_badge(&self) -> StreamOriginBadge {
        StreamOriginBadge {
            origin_domain_id: self.origin_domain_id,
            origin_realm: self.origin_realm,
            freshness: self.freshness,
            job_id: self.job_id,
        }
    }
}

/// Bounded per-frame streaming consumption & coalesced render budget (input-first preemption).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderFrameBudget {
    pub max_chunks_per_tick: u16,
    pub max_rows_per_tick: u16,
    pub max_ticks_per_frame: u64,
    pub input_first_preempt: bool,
}

impl Default for RenderFrameBudget {
    fn default() -> Self {
        Self::DEFAULT_INTERACTIVE
    }
}

impl RenderFrameBudget {
    /// All-zero initializer for `.bss` (`SHT_NOBITS`) static placement.
    pub const ZERO: Self = Self {
        max_chunks_per_tick: 0,
        max_rows_per_tick: 0,
        max_ticks_per_frame: 0,
        input_first_preempt: false,
    };

    pub const DEFAULT_INTERACTIVE: Self = Self {
        max_chunks_per_tick: 8,
        max_rows_per_tick: 24,
        max_ticks_per_frame: 16,
        input_first_preempt: true,
    };

    #[inline(always)]
    #[must_use]
    pub const fn allows_more(
        self,
        chunks_drained: u16,
        rows_written: u16,
        elapsed_ticks: u64,
    ) -> bool {
        chunks_drained < self.max_chunks_per_tick
            && rows_written < self.max_rows_per_tick
            && elapsed_ticks < self.max_ticks_per_frame
    }
}

/// 64-byte cacheline-aligned zero-syscall atomic heartbeat written by Ring 2 and inspected by
/// Ring 1 `RenderLivenessWatchdog` on Ring 0 timer interrupts.
#[repr(C, align(64))]
pub struct StreamRenderHeartbeat {
    pub loop_heartbeat_tick: AtomicU64,
    pub last_commit_tick: AtomicU64,
    pub last_committed_frame_seq: AtomicU64,
    pub last_rendered_chunk_seq: AtomicU32,
    pub render_epoch: AtomicU32,
    pub watchdog_requested_epoch: AtomicU32,
    pub pending_stream_depth: AtomicU16,
    pub stall_flags: AtomicU16,
    /// Active Ring 2 client theme preset ID (`0` = boot header default) synced atomically to Ring 0/1.
    pub active_theme_preset: AtomicU32,
    /// `1` while Ring 2 is voluntarily blocked inside `sys_wait_notify` (idle, not frozen).
    pub idle_sleep_state: AtomicU32,
    pub reserved: [u32; 4],
}

const _: () = {
    assert!(core::mem::size_of::<StreamRenderHeartbeat>() == 64);
    assert!(core::mem::align_of::<StreamRenderHeartbeat>() == 64);
};

impl Default for StreamRenderHeartbeat {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamRenderHeartbeat {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            loop_heartbeat_tick: AtomicU64::new(0),
            last_commit_tick: AtomicU64::new(0),
            last_committed_frame_seq: AtomicU64::new(0),
            last_rendered_chunk_seq: AtomicU32::new(0),
            render_epoch: AtomicU32::new(1),
            watchdog_requested_epoch: AtomicU32::new(1),
            pending_stream_depth: AtomicU16::new(0),
            stall_flags: AtomicU16::new(0),
            active_theme_preset: AtomicU32::new(0),
            idle_sleep_state: AtomicU32::new(0),
            reserved: [0; 4],
        }
    }

    #[inline(always)]
    pub fn set_idle_sleeping(&self, sleeping: bool) {
        self.idle_sleep_state
            .store(u32::from(sleeping), Ordering::Release);
    }

    #[inline(always)]
    #[must_use]
    pub fn is_idle_sleeping(&self) -> bool {
        self.idle_sleep_state.load(Ordering::Acquire) != 0
    }

    #[inline(always)]
    pub fn set_active_theme(&self, preset_id: u16) {
        self.active_theme_preset
            .store(u32::from(preset_id), Ordering::Release);
    }

    #[inline(always)]
    #[must_use]
    pub fn active_theme(&self, fallback: u16) -> u16 {
        let raw = self.active_theme_preset.load(Ordering::Acquire);
        if raw == 0 { fallback } else { raw as u16 }
    }

    #[inline(always)]
    pub fn pulse_loop(&self, now_tick: u64, pending_depth: u16) {
        self.pending_stream_depth
            .store(pending_depth, Ordering::Relaxed);
        self.loop_heartbeat_tick.store(now_tick, Ordering::Release);
    }

    #[inline(always)]
    pub fn record_commit(&self, now_tick: u64, frame_seq: u64, chunk_seq: u32, epoch: u32) {
        self.last_rendered_chunk_seq
            .store(chunk_seq, Ordering::Relaxed);
        self.render_epoch.store(epoch, Ordering::Relaxed);
        self.last_committed_frame_seq
            .store(frame_seq, Ordering::Relaxed);
        self.last_commit_tick.store(now_tick, Ordering::Release);
    }

    #[inline(always)]
    #[must_use]
    pub fn requested_rerender_epoch(&self) -> u32 {
        self.watchdog_requested_epoch.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn request_rerender_epoch(&self, next_epoch: u32) {
        self.watchdog_requested_epoch
            .store(next_epoch, Ordering::Release);
    }
}

/// Escalation state of Ring 1 governance render watchdog.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RenderWatchdogState {
    #[default]
    Healthy = 0,
    L1Throttled = 1,
    L2RerenderForced = 2,
    L3RestartRequired = 3,
}

/// Deterministic remediation directive emitted by Ring 1 governance render watchdog.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RenderWatchdogAction {
    #[default]
    None = 0,
    ThrottleAndResync = 1,
    ForceFullRerender = 2,
    RestartTerminalAndRerender = 3,
}
