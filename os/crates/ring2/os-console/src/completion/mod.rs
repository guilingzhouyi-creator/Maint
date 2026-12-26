//! Schema-driven 5-state completion, inline prediction, prompt formatting, and draft/drawer state.

pub mod draft_drawer;
pub mod pipe_complete;
pub mod prompt_fmt;
pub mod schema_complete;
pub mod syntax_predict;

/// Unified Ring 2 capability, session-mode, and profile visibility context for completion,
/// semantic syntax highlighting, and prediction (eliminates stacked compat wrapper chains).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleAccessContext {
    pub max_tier: u8,
    pub held_rights: u32,
    pub desktop_alive: bool,
    pub is_windowed: bool,
    pub dev_profile_active: bool,
}

impl ConsoleAccessContext {
    /// Standalone fullscreen system console context (`desktop_alive = false`, `is_windowed = false`,
    /// `dev_profile_active = true`).
    #[inline]
    #[must_use]
    pub const fn standalone(max_tier: u8, held_rights: u32) -> Self {
        Self {
            max_tier,
            held_rights,
            desktop_alive: false,
            is_windowed: false,
            dev_profile_active: true,
        }
    }

    /// Session-scoped context (desktop child terminal when `desktop_alive = true`).
    #[inline]
    #[must_use]
    pub const fn session(
        max_tier: u8,
        held_rights: u32,
        desktop_alive: bool,
        is_windowed: bool,
        dev_profile_active: bool,
    ) -> Self {
        Self {
            max_tier,
            held_rights,
            desktop_alive,
            is_windowed,
            dev_profile_active,
        }
    }
}
