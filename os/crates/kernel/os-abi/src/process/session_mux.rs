//! Ring 1 authoritative terminal session multiplexing & tab reservation contracts (`os-abi`).
//!
//! Governs single-window mutex/replace behavior today while reserving fixed-layout, zero-heap
//! tab descriptors for future Ring 1-controlled multi-tab terminal multiplexing without breaking
//! existing ABI footprints (`#![no_std]`, `#![forbid(unsafe_code)]`, `0 B .data`).

use crate::error::KernelErrorCode;
use crate::utf8::str_from_fixed;

/// Maximum tab descriptors held by a fixed [`TerminalTabMuxState`] snapshot.
pub const TERMINAL_TAB_MUX_DEFAULT_CAP: usize = 4;

/// Tab descriptor flag: tab is currently active and holds window input/render lease.
pub const TERMINAL_TAB_FLAG_ACTIVE: u16 = 1 << 0;
/// Tab descriptor flag: tab is a windowed child under the resident Desktop Shell.
pub const TERMINAL_TAB_FLAG_WINDOWED: u16 = 1 << 1;
/// Tab descriptor flag: tab is backed by a live CPL3 process slot.
pub const TERMINAL_TAB_FLAG_ALIVE: u16 = 1 << 2;

/// Ring 1 authoritative policy governing concurrent windowed console launches.
/// `ReplaceInPlace = 0` so all-zero `.bss` (`0 B .data`) defaults directly to seamless replace.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TerminalSessionMuxMode {
    /// Atomic seamless replace (default, all-zero `.bss` safe): reclaim existing terminal and reuse slot/rect.
    #[default]
    ReplaceInPlace = 0,
    /// Strict single-instance lock: secondary launches focus the existing terminal.
    SingleExclusive = 1,
    /// Reserved Ring 1 multi-tab multiplexer mode (future tab-strip UI without ABI redesign).
    MultiTabMux = 2,
}

impl TerminalSessionMuxMode {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::ReplaceInPlace),
            1 => Some(Self::SingleExclusive),
            2 => Some(Self::MultiTabMux),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SingleExclusive => "single-exclusive",
            Self::ReplaceInPlace => "replace-in-place",
            Self::MultiTabMux => "multi-tab-mux",
        }
    }
}

/// Requested launch semantics passed to `session.launch-console [--mode replace|focus|tab]`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConsoleLaunchMode {
    /// Reclaim existing windowed terminal (if any) and seamlessly replace it in-place.
    #[default]
    Replace = 0,
    /// Focus existing windowed terminal if alive (0 process churn); launch only if none exists.
    FocusOrLaunch = 1,
    /// Open an additional multiplexed tab when `TerminalSessionMuxMode::MultiTabMux` is enabled.
    NewTab = 2,
}

impl ConsoleLaunchMode {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Replace),
            1 => Some(Self::FocusOrLaunch),
            2 => Some(Self::NewTab),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::FocusOrLaunch => "focus",
            Self::NewTab => "tab",
        }
    }
}

/// Fixed 32-byte Ring 1-authored descriptor for one terminal instance / future tab entry.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalTabDescriptor {
    pub tab_id: u16,
    pub owner_pid: u16,
    pub slot_idx: u16,
    pub flags: u16,
    pub instance_gen: u32,
    pub surface_id: u32,
    pub title_len: u8,
    pub reserved: [u8; 3],
    pub title: [u8; 12],
}

const _: () = assert!(core::mem::size_of::<TerminalTabDescriptor>() == 32);

impl TerminalTabDescriptor {
    pub const EMPTY: Self = Self {
        tab_id: 0,
        owner_pid: 0,
        slot_idx: 0,
        flags: 0,
        instance_gen: 0,
        surface_id: 0,
        title_len: 0,
        reserved: [0; 3],
        title: [0; 12],
    };

    #[inline]
    #[must_use]
    pub const fn is_alive(&self) -> bool {
        (self.flags & TERMINAL_TAB_FLAG_ALIVE) != 0 && self.owner_pid != 0
    }

    #[inline]
    #[must_use]
    pub fn title_str(&self) -> &str {
        str_from_fixed(
            &self.title,
            usize::from(self.title_len).min(self.title.len()),
        )
    }

    pub fn set_title(&mut self, txt: &str) {
        let bytes = txt.as_bytes();
        let n = bytes.len().min(self.title.len());
        self.title = [0; 12];
        self.title[..n].copy_from_slice(&bytes[..n]);
        self.title_len = n as u8;
    }
}

/// Ring 1 authoritative snapshot of single-window or multi-tab terminal multiplexing state.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalTabMuxState<const MAX_TABS: usize = TERMINAL_TAB_MUX_DEFAULT_CAP> {
    pub mode: u8,
    pub active_idx: u8,
    pub tab_count: u8,
    pub reserved0: u8,
    pub mux_epoch: u32,
    pub tabs: [TerminalTabDescriptor; MAX_TABS],
}

impl<const MAX_TABS: usize> TerminalTabMuxState<MAX_TABS> {
    pub const ZERO: Self = Self {
        mode: TerminalSessionMuxMode::ReplaceInPlace as u8,
        active_idx: 0,
        tab_count: 0,
        reserved0: 0,
        mux_epoch: 0,
        tabs: [TerminalTabDescriptor::EMPTY; MAX_TABS],
    };

    #[inline]
    #[must_use]
    pub const fn mode_enum(&self) -> TerminalSessionMuxMode {
        match TerminalSessionMuxMode::from_u8(self.mode) {
            Some(m) => m,
            None => TerminalSessionMuxMode::ReplaceInPlace,
        }
    }

    #[must_use]
    pub fn active_tab(&self) -> Option<&TerminalTabDescriptor> {
        let idx = usize::from(self.active_idx);
        if idx < MAX_TABS && self.tabs[idx].is_alive() {
            return Some(&self.tabs[idx]);
        }
        self.tabs.iter().find(|t| t.is_alive())
    }

    /// Upsert a tab descriptor at `idx` and advance `mux_epoch`.
    pub fn set_tab(
        &mut self,
        idx: usize,
        desc: TerminalTabDescriptor,
    ) -> Result<(), KernelErrorCode> {
        if idx >= MAX_TABS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.tabs[idx] = desc;
        self.recount();
        self.mux_epoch = self.mux_epoch.saturating_add(1).max(1);
        Ok(())
    }

    fn recount(&mut self) {
        let mut n = 0u8;
        let mut i = 0usize;
        while i < MAX_TABS {
            if self.tabs[i].is_alive() {
                n = n.saturating_add(1);
            }
            i += 1;
        }
        self.tab_count = n;
    }
}
