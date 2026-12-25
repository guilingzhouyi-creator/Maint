//! Context-aware IDL catalog visibility filtering (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Ensures Ring 2 Tab completion, syntax highlighting, and Ring 1 dispatch enforce identical
//! desktop-session context predicates (`IDL_CONTRACT_DESKTOP_ABSENT_ONLY` /
//! `IDL_CONTRACT_DESKTOP_PRESENT_ONLY`) driven by Domain A `SESSION_FLAG_DESKTOP_ALIVE`.

use crate::constants::{
    IDL_CONTRACT_DESKTOP_ABSENT_ONLY, IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
    IDL_CONTRACT_DEV_DIAG_ONLY, IDL_CONTRACT_WINDOWED_CONSOLE_ONLY,
};
use crate::idl::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};

/// True iff `contract_flags` permits exposure/execution under `(desktop_alive, is_windowed, dev_profile)`.
#[inline(always)]
#[must_use]
pub const fn is_contract_visible_in_session_profile(
    contract_flags: u16,
    desktop_alive: bool,
    is_windowed: bool,
    dev_profile_active: bool,
) -> bool {
    if (contract_flags & IDL_CONTRACT_DESKTOP_ABSENT_ONLY) != 0 && desktop_alive {
        return false;
    }
    if (contract_flags & IDL_CONTRACT_DESKTOP_PRESENT_ONLY) != 0 && !desktop_alive {
        return false;
    }
    if (contract_flags & IDL_CONTRACT_WINDOWED_CONSOLE_ONLY) != 0 && !(desktop_alive && is_windowed)
    {
        return false;
    }
    if (contract_flags & IDL_CONTRACT_DEV_DIAG_ONLY) != 0 && !dev_profile_active {
        return false;
    }
    true
}

/// True iff `contract_flags` permits exposure/execution under `desktop_alive` (dev profile enabled).
#[inline(always)]
#[must_use]
pub const fn is_contract_visible_in_session(contract_flags: u16, desktop_alive: bool) -> bool {
    is_contract_visible_in_session_profile(contract_flags, desktop_alive, desktop_alive, true)
}

/// True iff `entry` should be exposed in completion & highlighting under full session + profile state.
#[inline(always)]
#[must_use]
pub const fn is_entry_visible_in_session_profile(
    entry: &CatalogProjectionEntry,
    desktop_alive: bool,
    is_windowed: bool,
    dev_profile_active: bool,
) -> bool {
    is_contract_visible_in_session_profile(
        entry.contract_flags,
        desktop_alive,
        is_windowed,
        dev_profile_active,
    )
}

/// True iff `entry` should be exposed in completion & highlighting under `desktop_alive`.
#[inline(always)]
#[must_use]
pub const fn is_entry_visible_in_session(
    entry: &CatalogProjectionEntry,
    desktop_alive: bool,
) -> bool {
    is_contract_visible_in_session(entry.contract_flags, desktop_alive)
}

/// Capability-, session-, and profile-scoped prefix completion with LCP calculation.
// ALLOW_REASON: zero-heap bare-metal completion API takes explicit session/profile predicates.
#[allow(clippy::too_many_arguments)]
pub fn complete_with_lcp_in_session_profile<
    const CAP: usize,
    const PARAMS: usize,
    const HINTS: usize,
>(
    catalog: &CatalogProjectionView<CAP, PARAMS, HINTS>,
    prefix: &str,
    max_tier: u8,
    held_rights: u32,
    desktop_alive: bool,
    is_windowed: bool,
    dev_profile_active: bool,
    out_indices: &mut [u8],
    lcp_out: &mut [u8],
) -> (usize, usize) {
    let mut matched = 0usize;
    let mut lcp_len = 0usize;
    catalog.for_each_scoped_indexed(max_tier, held_rights, prefix, |idx, e| {
        if !is_entry_visible_in_session_profile(e, desktop_alive, is_windowed, dev_profile_active) {
            return true;
        }
        let nb = e.name_bytes();
        if matched == 0 {
            let n = nb.len().min(lcp_out.len());
            lcp_out[..n].copy_from_slice(&nb[..n]);
            lcp_len = n;
        } else {
            let lim = lcp_len.min(nb.len());
            let mut k = 0usize;
            while k < lim && lcp_out[k] == nb[k] {
                k += 1;
            }
            lcp_len = k;
        }
        if matched < out_indices.len() {
            out_indices[matched] = idx as u8;
        }
        matched += 1;
        true
    });
    (matched, lcp_len)
}

/// Capability- and session-context-scoped prefix completion with LCP calculation.
pub fn complete_with_lcp_in_session<const CAP: usize, const PARAMS: usize, const HINTS: usize>(
    catalog: &CatalogProjectionView<CAP, PARAMS, HINTS>,
    prefix: &str,
    max_tier: u8,
    held_rights: u32,
    desktop_alive: bool,
    out_indices: &mut [u8],
    lcp_out: &mut [u8],
) -> (usize, usize) {
    complete_with_lcp_in_session_profile(
        catalog,
        prefix,
        max_tier,
        held_rights,
        desktop_alive,
        desktop_alive,
        true,
        out_indices,
        lcp_out,
    )
}
