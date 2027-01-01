//! Ring 2 caller/approver session handles and typed interactive interface (`#![no_std]`, zero alloc).
//!
//! Data-Oriented Hot/Cold SoA layout:
//! - Hot handle array: `HandleHotSlot` (`24 B`, compact generation/cap/subscription metadata).
//! - O(1) `u64` bitsets (`live_mask_lo`, `retired_mask_lo`) accelerate `live_handle_count()`
//!   (`count_ones`) and `on_cap_revoked()` (`trailing_zeros`) without striding cold `258 B` URIs.
//! - Cold bindings (`HandleBinding` incl. `CanonicalUri`) live in `cold_bindings` and are
//!   fetched only on `resolve_handle`.

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{FrontendKind, LocalHandle, NativePrincipalRole, ObjectId, ObjectVersion};
use os_abi::uri::CanonicalUri;

/// Handle binding inside a Ring 2 session (object or event subscription).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleBinding {
    pub domain_id: u16,
    pub service_generation: u64,
    pub object_id: ObjectId,
    pub version: ObjectVersion,
    pub uri: CanonicalUri,
    pub rights: u32,
    pub cap_slot: u32,
    pub cap_generation: u32,
    pub is_subscription: bool,
    pub pending_events: u16,
    pub max_backlog: u16,
    pub dropped_events: u32,
}

const HOT_FLAG_LIVE: u16 = 1 << 0;
const HOT_FLAG_RETIRED: u16 = 1 << 1;
const HOT_FLAG_SUBSCRIPTION: u16 = 1 << 2;

/// Compact `24 B` hot handle metadata (`<= 24 B` cache-dense slot without `CanonicalUri`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleHotSlot {
    pub generation: u32,
    pub cap_slot: u32,
    pub cap_generation: u32,
    pub rights: u32,
    pub service_domain: u16,
    pub pending_events: u16,
    pub max_backlog: u16,
    pub flags: u16,
}

const _: () = {
    assert!(core::mem::size_of::<HandleHotSlot>() <= 24);
};

impl HandleHotSlot {
    const fn empty() -> Self {
        Self {
            generation: 0,
            cap_slot: 0,
            cap_generation: 0,
            rights: 0,
            service_domain: 0,
            pending_events: 0,
            max_backlog: 0,
            flags: 0,
        }
    }

    #[inline]
    const fn is_live(&self) -> bool {
        (self.flags & HOT_FLAG_LIVE) != 0
    }

    #[inline]
    const fn is_retired(&self) -> bool {
        (self.flags & HOT_FLAG_RETIRED) != 0
    }

    #[inline]
    const fn is_subscription(&self) -> bool {
        (self.flags & HOT_FLAG_SUBSCRIPTION) != 0
    }
}

/// Interactive Ring 2 session owning local handles and frontend UI role (GUI/TUI/CLI/Voice/Headless).
/// Strictly unprivileged: Ring 2 sessions NEVER hold supervisor approval authority.
#[derive(Debug, Clone)]
pub struct Ring2Session<const H: usize = 16> {
    pub session_badge: u64,
    pub owner_domain_id: u32,
    pub principal_role: NativePrincipalRole,
    pub frontend: FrontendKind,
    hot_slots: [HandleHotSlot; H],
    cold_bindings: [Option<HandleBinding>; H],
    live_mask_lo: u64,
    retired_mask_lo: u64,
}

impl<const H: usize> Ring2Session<H> {
    pub fn new_caller(
        session_badge: u64,
        owner_domain_id: u32,
        principal_role: NativePrincipalRole,
        frontend: FrontendKind,
    ) -> Result<Self, KernelErrorCode> {
        if session_badge == 0 || owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            session_badge,
            owner_domain_id,
            principal_role,
            frontend,
            hot_slots: [const { HandleHotSlot::empty() }; H],
            cold_bindings: [const { None }; H],
            live_mask_lo: 0,
            retired_mask_lo: 0,
        })
    }

    /// Ring 2 interactive sessions NEVER hold supervisor approval authority (strict Ring 1 boundary).
    #[must_use]
    pub const fn can_approve(&self) -> bool {
        false
    }

    #[must_use]
    pub const fn hot_slots(&self) -> &[HandleHotSlot; H] {
        &self.hot_slots
    }

    #[must_use]
    pub const fn live_bitset_lo(&self) -> u64 {
        self.live_mask_lo
    }

    #[must_use]
    pub fn live_handle_count(&self) -> usize {
        if H <= 64 {
            self.live_mask_lo.count_ones() as usize
        } else {
            self.hot_slots.iter().filter(|h| h.is_live()).count()
        }
    }

    #[inline]
    fn set_live(&mut self, idx: usize, live: bool) {
        if live {
            self.hot_slots[idx].flags |= HOT_FLAG_LIVE;
            if idx < 64 {
                self.live_mask_lo |= 1u64 << idx;
            }
        } else {
            self.hot_slots[idx].flags &= !HOT_FLAG_LIVE;
            if idx < 64 {
                self.live_mask_lo &= !(1u64 << idx);
            }
        }
    }

    #[inline]
    fn set_retired(&mut self, idx: usize) {
        self.hot_slots[idx].flags |= HOT_FLAG_RETIRED;
        if idx < 64 {
            self.retired_mask_lo |= 1u64 << idx;
        }
    }

    /// Open a session-scoped handle (object or subscription) with monotonic generation.
    pub fn open_handle(&mut self, binding: HandleBinding) -> Result<LocalHandle, KernelErrorCode> {
        if binding.domain_id == 0 || binding.cap_slot == 0 || binding.cap_generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        for idx in 0..H {
            if self.hot_slots[idx].is_live() || self.hot_slots[idx].is_retired() {
                continue;
            }
            let Some(next_gen) = self.hot_slots[idx].generation.checked_add(1) else {
                self.set_retired(idx);
                continue;
            };
            let Ok(slot_u32) = u32::try_from(idx + 1) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let sub_flag = if binding.is_subscription {
                HOT_FLAG_SUBSCRIPTION
            } else {
                0
            };
            self.hot_slots[idx] = HandleHotSlot {
                generation: next_gen,
                cap_slot: binding.cap_slot,
                cap_generation: binding.cap_generation,
                rights: binding.rights,
                service_domain: binding.domain_id,
                pending_events: binding.pending_events,
                max_backlog: binding.max_backlog,
                flags: HOT_FLAG_LIVE | sub_flag,
            };
            if idx < 64 {
                self.live_mask_lo |= 1u64 << idx;
            }
            self.cold_bindings[idx] = Some(binding);
            return Ok(LocalHandle {
                slot: slot_u32,
                generation: next_gen,
            });
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Resolve a handle strictly checking slot, generation, live flag, and service generation.
    pub fn resolve_handle(
        &self,
        handle: LocalHandle,
        current_service_generation: u64,
    ) -> Result<&HandleBinding, KernelErrorCode> {
        if !handle.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = (handle.slot - 1) as usize;
        let Some(hot) = self.hot_slots.get(idx) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if hot.is_retired() {
            return Err(KernelErrorCode::CapRetired);
        }
        if !hot.is_live() || hot.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let Some(ref binding) = self.cold_bindings[idx] else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if binding.service_generation != current_service_generation {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        Ok(binding)
    }

    /// Explicit Plan 9 `clunk`: immediately invalidates the local handle.
    pub fn clunk_handle(&mut self, handle: LocalHandle) -> Result<(), KernelErrorCode> {
        if !handle.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = (handle.slot - 1) as usize;
        let Some(hot) = self.hot_slots.get(idx).copied() else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if !hot.is_live() || hot.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.set_live(idx, false);
        if hot.generation == u32::MAX {
            self.set_retired(idx);
        }
        Ok(())
    }

    /// Revoke all open handles bound to a revoked capability slot+generation via hot bitmask scan.
    pub fn on_cap_revoked(&mut self, cap_slot: u32, cap_generation: u32) -> usize {
        let mut closed = 0usize;
        if H <= 64 {
            let mut bits = self.live_mask_lo;
            while bits != 0 {
                let idx = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                if idx < H {
                    let hot = self.hot_slots[idx];
                    if hot.cap_slot == cap_slot && hot.cap_generation == cap_generation {
                        self.set_live(idx, false);
                        self.cold_bindings[idx] = None;
                        if hot.generation == u32::MAX {
                            self.set_retired(idx);
                        }
                        closed += 1;
                    }
                }
            }
            return closed;
        }
        for idx in 0..H {
            let hot = self.hot_slots[idx];
            if hot.is_live() && hot.cap_slot == cap_slot && hot.cap_generation == cap_generation {
                self.set_live(idx, false);
                self.cold_bindings[idx] = None;
                if hot.generation == u32::MAX {
                    self.set_retired(idx);
                }
                closed += 1;
            }
        }
        closed
    }

    /// Deliver a backpressure-bounded event onto an open subscription handle (`24 B` hot fast check).
    pub fn notify_subscription(&mut self, handle: LocalHandle) -> Result<bool, KernelErrorCode> {
        if !handle.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = (handle.slot - 1) as usize;
        let Some(hot) = self.hot_slots.get(idx).copied() else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if !hot.is_live() || hot.generation != handle.generation || !hot.is_subscription() {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let Some(ref mut binding) = self.cold_bindings[idx] else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if !binding.is_subscription {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if hot.pending_events >= hot.max_backlog {
            binding.dropped_events = binding.dropped_events.saturating_add(1);
            return Ok(false);
        }
        self.hot_slots[idx].pending_events += 1;
        binding.pending_events = self.hot_slots[idx].pending_events;
        Ok(true)
    }
}

// ── Consolidated Submodule: `status_bar` ─────────────────────────────────────
/// Refactored fullscreen-only bottom telemetry status bar with `Q16.16` staggered modular
/// assembly reveal animation (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).
pub mod status_bar {
    use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
    use os_abi::color_abi::{
        PAL_BG, PAL_FG, PAL_PATH_FG, PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED,
    };
    use os_abi::constants::ABI_PAGE_BYTES;
    use os_abi::display::render_partition::ANIM_Q16_ONE;
    use os_abi::locale_abi::{EnglishDefaultLocale, LocaleCatalogPort};
    use os_abi::utf8::str_from_fixed;

    use crate::session::interactive_console::InteractiveConsole;

    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    fn reveal_len(full_len: usize, progress_q16: i32) -> usize {
        if progress_q16 <= 0 {
            0
        } else if progress_q16 >= ANIM_Q16_ONE {
            full_len
        } else {
            (((full_len as i32) * (progress_q16 >> 8) + 128) >> 8).min(full_len as i32) as usize
        }
    }

    #[inline(never)]
    // ALLOW_REASON: bare-metal status module helper packs scalar row/col/reveal parameters without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    fn write_labeled_revealed<const C: usize, const R: usize, const N: usize>(
        grid: &mut crate::render::terminal_grid::TerminalGridSoA<C, R, N>,
        row: usize,
        mut col: usize,
        vc: usize,
        label: &str,
        val_buf: &[u8],
        val_len: usize,
        prog_q16: i32,
    ) -> usize {
        let full_len = label.len() + val_len;
        let shown = reveal_len(full_len, prog_q16);
        if shown == 0 {
            return col;
        }
        if col > 0 && col + 2 < vc {
            col = grid.write_str_at(row, col, " |", PAL_TOK_MUTED, PAL_BG);
        }
        let lbl_shown = shown.min(label.len());
        col = grid.write_str_at(row, col, &label[..lbl_shown], PAL_TOK_MUTED, PAL_BG);
        let rem = shown.saturating_sub(lbl_shown);
        if rem > 0 {
            col = grid.write_str_at(row, col, str_from_fixed(val_buf, rem), PAL_FG, PAL_BG);
        }
        col
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn fmt_tag_u64(buf: &mut [u8], pos: usize, tag: &str, val: u64) -> usize {
        let p = copy_ascii_at(buf, pos, tag);
        write_u64_dec(buf, p, val)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn write_zone<const C: usize, const R: usize, const N: usize>(
        grid: &mut crate::render::terminal_grid::TerminalGridSoA<C, R, N>,
        row: usize,
        from_col: usize,
        target_col: usize,
        text: &str,
        fg: u8,
    ) -> usize {
        grid.fill_span(row, from_col, target_col, 0x20, PAL_FG, PAL_BG);
        grid.write_str_at(row, target_col, text, fg, PAL_BG)
    }

    impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
        InteractiveConsole<COLS, ROWS, CELLS>
    {
        pub fn paint_pinned_status_bar(&mut self) {
            self.paint_pinned_status_bar_with(&EnglishDefaultLocale);
        }

        /// Paint fullscreen-only refactored telemetry bar (strictly no-op when `is_windowed == true`).
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn paint_pinned_status_bar_with(&mut self, _locale: &dyn LocaleCatalogPort) {
            if self.is_windowed {
                return;
            }
            let vr = self.grid.visible_rows();
            let vc = self.grid.visible_cols();
            if vr < 4 || self.grid.scroll_rows() >= vr {
                return;
            }
            let bar_row = vr - 1;
            let snap = self.last_fast_status;
            let mut buf = [0u8; 64];
            let mut col = 0usize;

            let used = snap
                .mem_committed_pages
                .saturating_mul(ABI_PAGE_BYTES as u64);
            let total = snap.mem_total_pages.saturating_mul(ABI_PAGE_BYTES as u64);
            let mut p = os_abi::units::format_bytes_iec_compact(used, &mut buf, 0);
            if total > 0 && p < buf.len() {
                buf[p] = b'/';
                p = os_abi::units::format_bytes_iec_compact(total, &mut buf, p + 1);
            }
            col = write_labeled_revealed(
                &mut self.grid,
                bar_row,
                col,
                vc,
                " MEM ",
                &buf,
                p,
                self.status_bar_anim.module_progress_q16(0),
            );

            const MOD_LBLS: [&str; 3] = [" PROCS ", " CPU ", " DSK "];
            let vals = [
                u64::from(snap.active_procs),
                u64::from(snap.online_cpus.max(1)),
                u64::from(snap.disks_online),
            ];
            for i in 0..3usize {
                if i == 2 && vals[2] == 0 {
                    continue;
                }
                let n = write_u64_dec(&mut buf, 0, vals[i]);
                col = write_labeled_revealed(
                    &mut self.grid,
                    bar_row,
                    col,
                    vc,
                    MOD_LBLS[i],
                    &buf,
                    n,
                    self.status_bar_anim.module_progress_q16(i + 1),
                );
            }

            let (rbuf, cbuf) = buf.split_at_mut(32);
            let mut wn = fmt_tag_u64(rbuf, 0, "s", u64::from(self.active_session_id.max(1)));
            if wn < rbuf.len() {
                rbuf[wn] = b'/';
                wn += 1;
            }
            wn = copy_ascii_at(rbuf, wn, self.active_workspace_str());
            if wn < rbuf.len() {
                rbuf[wn] = b' ';
                wn += 1;
            }
            let ws_shown = reveal_len(wn, self.status_bar_anim.module_progress_q16(3));
            let right_start = if ws_shown > 0 && vc > col + ws_shown + 1 {
                vc - ws_shown
            } else {
                vc
            };

            let (center_len, center_fg) = if self.scroll_offset > 0 {
                let s = fmt_tag_u64(cbuf, 0, "SCROLL -", self.scroll_offset as u64);
                let mut end = fmt_tag_u64(cbuf, s, "/", self.scrollback_len() as u64);
                if self.unread_live_lines > 0 && end + 4 < cbuf.len() {
                    end = fmt_tag_u64(cbuf, end, " (+", u64::from(self.unread_live_lines));
                    if end < cbuf.len() {
                        cbuf[end] = b')';
                        end += 1;
                    }
                }
                (end, PAL_TOK_COMMAND)
            } else if let Some(jid) = self.active_job_id {
                (
                    fmt_tag_u64(cbuf, 0, "JOB #", u64::from(jid)),
                    PAL_TOK_COMMAND,
                )
            } else if !self.last_cmd_ok {
                (copy_ascii_at(cbuf, 0, "ERR"), PAL_TOK_ERROR)
            } else {
                (0, PAL_TOK_MUTED)
            };
            if center_len > 0 && right_start > col + center_len + 2 {
                let c_start = (vc.saturating_sub(center_len) / 2)
                    .max(col + 2)
                    .min(right_start - center_len - 2);
                col = write_zone(
                    &mut self.grid,
                    bar_row,
                    col,
                    c_start,
                    str_from_fixed(cbuf, center_len),
                    center_fg,
                );
            }

            if right_start < vc {
                col = write_zone(
                    &mut self.grid,
                    bar_row,
                    col,
                    right_start,
                    str_from_fixed(rbuf, ws_shown),
                    PAL_PATH_FG,
                );
            }
            self.grid.clear_row_tail(bar_row, col, PAL_BG);
        }
    }
}

// ── Consolidated Submodule: `history` ─────────────────────────────────────
/// Redacted bounded Ring 2 console command-head history and ANSI control-character escaper.
pub mod history {
    use os_abi::error::KernelErrorCode;
    use os_abi::fixed_ring::FixedRing;

    /// Escape ASCII control / ESC sequences so Ring 2 UI rendering never suffers ANSI terminal injection.
    pub fn escape_control_chars(input: &[u8], out: &mut [u8]) -> Result<usize, KernelErrorCode> {
        let mut pos = 0usize;
        for &b in input {
            if b < 0x20 || b == 0x7F {
                if pos + 4 > out.len() {
                    return Err(KernelErrorCode::BufferTooSmall);
                }
                out[pos] = b'\\';
                out[pos + 1] = b'x';
                pos = os_abi::ascii_fmt::write_hex_byte_upper(out, pos + 2, b);
            } else {
                if pos >= out.len() {
                    return Err(KernelErrorCode::BufferTooSmall);
                }
                out[pos] = b;
                pos += 1;
            }
        }
        Ok(pos)
    }

    #[derive(Debug, Clone, Copy)]
    struct HistorySlot {
        head: [u8; 48],
        len: u8,
    }

    impl HistorySlot {
        const fn empty() -> Self {
            Self {
                head: [0u8; 48],
                len: 0,
            }
        }
    }

    /// Bounded redacted command-head history cleared automatically on session/catalog epoch transitions.
    #[derive(Debug, Clone)]
    pub struct ConsoleHistory<const N: usize = 16> {
        ring: FixedRing<HistorySlot, N>,
        bound_session_badge: u64,
        bound_catalog_epoch: u64,
    }

    impl<const N: usize> Default for ConsoleHistory<N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const N: usize> ConsoleHistory<N> {
        #[inline(always)]
        #[must_use]
        pub const fn new() -> Self {
            Self {
                ring: FixedRing::new_filled(HistorySlot::empty()),
                bound_session_badge: 0,
                bound_catalog_epoch: 0,
            }
        }

        pub fn clear(&mut self) {
            self.ring.clear_scrub(HistorySlot::empty());
        }

        /// Reconcile history against active `(session_badge, catalog_epoch)` and wipe on switch.
        pub fn sync_context(&mut self, session_badge: u64, catalog_epoch: u64) -> bool {
            if self.bound_session_badge != session_badge
                || self.bound_catalog_epoch != catalog_epoch
            {
                self.clear();
                self.bound_session_badge = session_badge;
                self.bound_catalog_epoch = catalog_epoch;
                return true;
            }
            false
        }

        #[must_use]
        pub const fn len(&self) -> usize {
            self.ring.len()
        }

        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.ring.is_empty()
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub fn record_redacted_head(&mut self, command_head: &str) {
            let bytes = command_head.as_bytes();
            let copy_len = bytes.len().min(48);
            let mut slot = HistorySlot::empty();
            slot.head[..copy_len].copy_from_slice(&bytes[..copy_len]);
            slot.len = copy_len as u8;
            let _ = self.ring.push_overwrite(slot);
        }

        #[must_use]
        pub fn get(&self, index: usize) -> Option<&str> {
            let slot = self.ring.get(index)?;
            let n = usize::from(slot.len).min(48);
            core::str::from_utf8(&slot.head[..n]).ok()
        }
    }
}
