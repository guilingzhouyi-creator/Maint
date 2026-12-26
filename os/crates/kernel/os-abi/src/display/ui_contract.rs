//! Layer 0 versioned Ring 2 UI node identity, component state flags, data-freshness
//! degradation states, and immutable action intents (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Strictly dependency-free POD contracts shared between `os-gfx-raster`, `os-user-rt`,
//! `os-console`, and `os-desktop-bin` per `RING2_UI_CONTRACTS.md` & `GUI_DESIGN_SYSTEM.md`.

/// Stable instance-local UI node identifier (never reused as a transient list index).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct UiNodeId(pub u32);

impl UiNodeId {
    pub const NONE: Self = Self(0);

    #[inline]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

/// Monotonic layout revision shared across measurement, drawing, hit-testing, and semantics.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct UiLayoutEpoch(pub u32);

impl UiLayoutEpoch {
    pub const ZERO: Self = Self(0);

    #[inline]
    #[must_use]
    pub const fn next(self) -> Self {
        let n = self.0.wrapping_add(1);
        if n == 0 { Self(1) } else { Self(n) }
    }
}

/// Bitmask encoding interactive visual/accessibility states (`GUI_DESIGN_SYSTEM.md §5`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UiComponentState(pub u16);

impl UiComponentState {
    pub const NORMAL: Self = Self(0);
    pub const FOCUSED: Self = Self(1 << 0);
    pub const HOVERED: Self = Self(1 << 1);
    pub const PRESSED: Self = Self(1 << 2);
    pub const SELECTED: Self = Self(1 << 3);
    pub const DISABLED: Self = Self(1 << 4);
    pub const BUSY: Self = Self(1 << 5);
    pub const ERROR: Self = Self(1 << 6);
    pub const READ_ONLY: Self = Self(1 << 7);
    pub const MIXED: Self = Self(1 << 8);
    pub const HIGH_CONTRAST: Self = Self(1 << 9);

    #[inline]
    #[must_use]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }

    #[inline]
    #[must_use]
    pub const fn with(self, flag: Self) -> Self {
        Self(self.0 | flag.0)
    }

    #[inline]
    #[must_use]
    pub const fn is_interactive(self) -> bool {
        !self.contains(Self::DISABLED) && !self.contains(Self::BUSY)
    }
}

/// Explicit Ring 2 projection freshness / degradation state (`RING2_UI_CONTRACTS.md §2/§3`).
/// Distinguishes unchanged ticks from seqlock contention, stale caches, and revoked scopes.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UiFreshnessState {
    #[default]
    Unchanged = 0,
    Live = 1,
    Stale = 2,
    Contended = 3,
    Revoked = 4,
    Unavailable = 5,
}

impl UiFreshnessState {
    #[inline]
    #[must_use]
    pub const fn is_computable(self) -> bool {
        matches!(self, Self::Unchanged | Self::Live)
    }
}

/// Input channel that originated a [`UiActionIntent`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UiActionSource {
    #[default]
    None = 0,
    Keyboard = 1,
    Pointer = 2,
    SystemMailbox = 3,
    Assistive = 4,
}

/// Immutable UI action intent produced by stateless widgets and dispatched solely by the
/// owning instance runtime (`RING2_UI_CONTRACTS.md §1`: widgets NEVER perform syscalls/IPC).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UiActionIntent {
    pub node_id: UiNodeId,
    pub layout_epoch: UiLayoutEpoch,
    pub action_code: u16,
    pub source: UiActionSource,
    pub reserved0: u8,
    pub trigger_seq: u32,
}

impl UiActionIntent {
    pub const ZERO: Self = Self {
        node_id: UiNodeId::NONE,
        layout_epoch: UiLayoutEpoch::ZERO,
        action_code: 0,
        source: UiActionSource::None,
        reserved0: 0,
        trigger_seq: 0,
    };

    #[inline]
    #[must_use]
    pub const fn new(
        node_id: UiNodeId,
        layout_epoch: UiLayoutEpoch,
        action_code: u16,
        source: UiActionSource,
        trigger_seq: u32,
    ) -> Self {
        Self {
            node_id,
            layout_epoch,
            action_code,
            source,
            reserved0: 0,
            trigger_seq,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.node_id.is_valid() || self.action_code == 0
    }

    /// Reject stale intents produced against a superseded layout generation.
    #[inline]
    #[must_use]
    pub const fn matches_layout(self, current_epoch: UiLayoutEpoch) -> bool {
        !self.is_empty() && self.layout_epoch.0 == current_epoch.0 && current_epoch.0 != 0
    }
}

const _: () = {
    assert!(core::mem::size_of::<UiActionIntent>() == 16);
    assert!(core::mem::align_of::<UiActionIntent>() == 4);
};
