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

    /// Single SSOT capability + session-profile visibility check shared across completion,
    /// highlighting, command palette, and grouped help.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn allows_entry(self, e: &os_abi::catalog_view::CatalogProjectionEntry) -> bool {
        e.required_tier <= self.max_tier
            && (self.held_rights & e.required_cap_rights) == e.required_cap_rights
            && os_abi::idl::is_entry_visible_in_session_profile(
                e,
                self.desktop_alive,
                self.is_windowed,
                self.dev_profile_active,
            )
    }

    /// Product-level Ring 2 GUI recommendation filter (separate from `allows_entry`
    /// capability checks and explicit typed-command execution).
    /// Excludes deferred Filesystem (`DOMAIN_STORAGE`) and Settings (`OP_GOV_SETTINGS_*`)
    /// operations by exact `(domain_id, operation_id)` identity per `RING2_UI_CONTRACTS.md §2.2`.
    #[inline]
    #[must_use]
    pub const fn is_gui_recommendable_entry(
        e: &os_abi::catalog_view::CatalogProjectionEntry,
    ) -> bool {
        use os_abi::constants::{
            DOMAIN_GOV, DOMAIN_STORAGE, OP_GOV_SETTINGS_APPEARANCE, OP_GOV_SETTINGS_GET,
            OP_GOV_SETTINGS_RESET, OP_GOV_SETTINGS_SET, OP_GOV_SETTINGS_UX,
        };
        if e.domain_id == DOMAIN_STORAGE {
            return false;
        }
        if e.domain_id == DOMAIN_GOV {
            return !matches!(
                e.operation_id,
                OP_GOV_SETTINGS_GET
                    | OP_GOV_SETTINGS_SET
                    | OP_GOV_SETTINGS_APPEARANCE
                    | OP_GOV_SETTINGS_UX
                    | OP_GOV_SETTINGS_RESET
            );
        }
        true
    }
}
