//! Honest diagnostic chart truth validators & integer bar geometry (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).
//!
//! Enforces all 4 `RING2_VISUAL_COMPONENTS.md §4` invariants:
//! 1. `mem.stats` pool bar: denominator MUST be `pool_total_bytes` (never `total_managed_bytes`),
//!    validating `used + free == total` with `u128` overflow-safe `floor(cum * width / total)`.
//! 2. `proc.list` bars: `committed_bytes()` only on a shared zero baseline (never `vtime_ticks` as
//!    CPU%); selection identity tracks `(pid, instance_gen, req_seq)` to drop stale replies.
//! 3. `compositor.stats`: cumulative vs instantaneous split; refuses FPS/hit-rate without a valid
//!    same-epoch time window and confirmed `frames_presented > 0`.
//! 4. `OpDagRing (0x1003)` vs `PlanDag` explicit source tagging (handled in `dag_lane.rs`).

#[cfg_attr(target_os = "none", inline(never))]
const fn scale_u64_bar(val: u64, total: u64, width_px: u16) -> u16 {
    if total == 0 || val == 0 || width_px == 0 {
        return 0;
    }
    if val >= total {
        return width_px;
    }
    let w = width_px as u64;
    if let Some(prod) = val.checked_mul(w) {
        return (prod / total) as u16;
    }
    // Exact 16-step restoring division of `(val * w)` by `total` (zero `__udivti3` libcall).
    // Since `0 < val < total` and `w <= 65535 < 2^16`, `P = val * w < total * 2^16`, so
    // `P >> 16 < total` holds identically and only the low 16 bits of `P` need restoring steps.
    let v_hi = val >> 32;
    let v_lo = val & 0xFFFF_FFFF;
    let p_lo = v_lo * w;
    let p_hi = v_hi * w + (p_lo >> 32);
    let hi = p_hi >> 32;
    let lo = (p_hi << 32) | (p_lo & 0xFFFF_FFFF);
    let mut rem = (hi << 48) | (lo >> 16);
    let mut rem_lo = lo << 48;
    let mut q = 0u16;
    let mut i = 0u8;
    while i < 16 {
        let carry = (rem >> 63) != 0;
        rem = (rem << 1) | (rem_lo >> 63);
        rem_lo <<= 1;
        q = q.wrapping_shl(1);
        if carry || rem >= total {
            rem = rem.wrapping_sub(total);
            q |= 1;
        }
        i += 1;
    }
    q
}

/// Typed rejection reason when a pool bar sample violates conservation or bounds.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolBarError {
    ZeroTotal = 1,
    ZeroWidth = 2,
    Overflow = 3,
    ConservationMismatch = 4,
}

/// Verified `mem.stats` pool bar segment layout over `[0, width_px)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolBarLayout {
    pub pool_total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub width_px: u16,
    /// Pixel boundary separating `[0, used_edge_px)` from `[used_edge_px, width_px)`.
    pub used_edge_px: u16,
    /// True iff `used_bytes > 0` yet `floor(used * width / total) == 0` (must render text/callout
    /// instead of inflating a sub-pixel sliver to `1px`).
    pub used_sub_pixel_text_only: bool,
    /// True iff `free_bytes > 0` yet `width - used_edge_px == 0`.
    pub free_sub_pixel_text_only: bool,
}

impl PoolBarLayout {
    /// Validate conservation (`used + free == pool_total_bytes`) and compute exact `floor` edge.
    pub const fn compute(
        pool_total_bytes: u64,
        used_bytes: u64,
        free_bytes: u64,
        width_px: u16,
    ) -> Result<Self, PoolBarError> {
        if pool_total_bytes == 0 {
            return Err(PoolBarError::ZeroTotal);
        }
        if width_px == 0 {
            return Err(PoolBarError::ZeroWidth);
        }
        let Some(sum) = used_bytes.checked_add(free_bytes) else {
            return Err(PoolBarError::Overflow);
        };
        if sum != pool_total_bytes {
            return Err(PoolBarError::ConservationMismatch);
        }
        let used_edge_px = scale_u64_bar(used_bytes, pool_total_bytes, width_px);
        let used_sub_px = used_bytes > 0 && used_edge_px == 0;
        let free_sub_px = free_bytes > 0 && used_edge_px == width_px;
        Ok(Self {
            pool_total_bytes,
            used_bytes,
            free_bytes,
            width_px,
            used_edge_px,
            used_sub_pixel_text_only: used_sub_px,
            free_sub_pixel_text_only: free_sub_px,
        })
    }
}

/// Allowed `proc.list` bar metric (explicitly forbids deriving fake CPU% from `vtime_ticks`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcBarMetric {
    CommittedBytes = 0,
}

/// Verified single-process committed-memory bar width over a shared zero baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcCommitBar {
    pub metric: ProcBarMetric,
    pub committed_bytes: u64,
    pub max_bytes: u64,
    pub bar_px: u16,
    pub sub_pixel_text_only: bool,
}

impl ProcCommitBar {
    #[must_use]
    pub const fn compute(committed_bytes: u64, max_bytes: u64, width_px: u16) -> Self {
        if max_bytes == 0 || width_px == 0 || committed_bytes == 0 {
            return Self {
                metric: ProcBarMetric::CommittedBytes,
                committed_bytes,
                max_bytes,
                bar_px: 0,
                sub_pixel_text_only: false,
            };
        }
        let clamped = if committed_bytes > max_bytes {
            max_bytes
        } else {
            committed_bytes
        };
        let px = scale_u64_bar(clamped, max_bytes, width_px);
        Self {
            metric: ProcBarMetric::CommittedBytes,
            committed_bytes,
            max_bytes,
            bar_px: px,
            sub_pixel_text_only: px == 0,
        }
    }
}

/// Generation-bound selection key protecting `proc.list` against PID reuse & out-of-order replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcSelectionGuard {
    pub selected_pid: u16,
    pub selected_gen: u32,
    pub latest_req_seq: u32,
}

impl ProcSelectionGuard {
    pub const ZERO: Self = Self {
        selected_pid: 0,
        selected_gen: 0,
        latest_req_seq: 0,
    };

    #[inline]
    pub fn select(&mut self, pid: u16, instance_gen: u32) {
        self.selected_pid = pid;
        self.selected_gen = instance_gen;
    }

    /// True iff selection carries a verified non-zero `(pid, instance_gen)` pair
    /// (blocks view-only `gen == 0` snapshots from being escalated into mutating targets).
    #[inline]
    #[must_use]
    pub const fn actionable(&self) -> bool {
        self.selected_pid != 0 && self.selected_gen != 0
    }

    /// Accept a snapshot batch iff `req_seq >= latest_req_seq`.
    /// Clears selection when the selected `(pid, instance_gen)` is absent or respawned.
    pub fn apply_snapshot(&mut self, req_seq: u32, live_entries: &[(u16, u32)]) -> bool {
        if req_seq < self.latest_req_seq {
            return false;
        }
        self.latest_req_seq = req_seq;
        if self.selected_pid != 0 {
            let still_same = live_entries
                .iter()
                .any(|&(p, g)| p == self.selected_pid && g == self.selected_gen);
            if !still_same {
                self.selected_pid = 0;
                self.selected_gen = 0;
            }
        }
        true
    }
}

/// Separated cumulative vs instantaneous compositor stats (never computes fake FPS/hit-rate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompositorStatsTruth {
    pub epoch: u32,
    pub window_ms: u64,
    // Cumulative monotonic counters
    pub frames_submitted_total: u64,
    pub frames_presented_total: u64,
    pub occluded_pixels_saved_total: u64,
    pub raw_damage_pixels_total: u64,
    // Instantaneous gauges
    pub pending_commits_now: u32,
    pub active_surfaces_now: u16,
}

impl CompositorStatsTruth {
    /// Compute confirmed presented FPS (`milli-fps` integer) ONLY when `window_ms > 0` and
    /// `frames_presented_total > 0` belong to a valid non-zero epoch.
    #[must_use]
    pub const fn confirmed_fps_x100(&self, epoch_matches: bool) -> Option<u64> {
        if !epoch_matches
            || self.epoch == 0
            || self.window_ms == 0
            || self.frames_presented_total == 0
        {
            return None;
        }
        let num = (self.frames_presented_total as u128).saturating_mul(100_000);
        Some((num / (self.window_ms as u128)) as u64)
    }

    /// Compute occlusion-cull ratio in permille ONLY when total damage > 0 and same epoch.
    #[must_use]
    pub const fn cull_ratio_permille(&self, epoch_matches: bool) -> Option<u16> {
        if !epoch_matches || self.epoch == 0 || self.raw_damage_pixels_total == 0 {
            return None;
        }
        let saved = if self.occluded_pixels_saved_total > self.raw_damage_pixels_total {
            self.raw_damage_pixels_total
        } else {
            self.occluded_pixels_saved_total
        };
        let pm = ((saved as u128) * 1000) / (self.raw_damage_pixels_total as u128);
        Some(pm as u16)
    }
}
