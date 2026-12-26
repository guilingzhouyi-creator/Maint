//! Centralized Ring 1 configuration & appearance authority (`os-sysd-bin`).
//!
//! Single authoritative owner of `OSCFG1` (platform config), `SET1` (user settings),
//! persistence dirty state, and one-way publication into Domain C2 `ClientControlMailbox`.
//! Eliminates scattered `reserved1[0]` checks, redundant `active_theme_id` mirrors, and
//! Ring 2 -> Ring 1 reverse-read theme clobbering.

use os_abi::appearance_abi::ConfigProvenance;
use os_abi::client_mailbox::ClientControlMailbox;
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::sys_config::OsSystemConfigBlob;
use os_abi::system_settings::SystemSettingsBlob;

/// Single authoritative Ring 1 configuration store (`0` unsafe, `0` heap, `.bss`-safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysdConfigAuthority {
    pub platform: OsSystemConfigBlob,
    pub settings: SystemSettingsBlob,
    pub dirty_persist: bool,
    pub hydrated_from_disk: bool,
    pub persisted_epoch: u16,
    pub persist_failed: bool,
}

impl SysdConfigAuthority {
    /// All-zero `.bss` sentinel (`0 B` `.data`).
    pub const ZERO: Self = Self {
        platform: OsSystemConfigBlob::ZERO,
        settings: SystemSettingsBlob::ZERO,
        dirty_persist: false,
        hydrated_from_disk: false,
        persisted_epoch: 0,
        persist_failed: false,
    };

    /// Compiled production defaults (sealed `OSCFG1` + sealed `SET1`).
    pub const DEFAULT_SEALED: Self = Self {
        platform: OsSystemConfigBlob::BUILTIN_PROD_SEALED,
        settings: SystemSettingsBlob::DEFAULT_SEALED,
        dirty_persist: false,
        hydrated_from_disk: false,
        persisted_epoch: 0,
        persist_failed: false,
    };

    /// Reset to compiled sealed defaults in-place (zero stack copy, zero `.rodata` blob).
    pub fn init_defaults(&mut self) {
        self.platform = OsSystemConfigBlob::BUILTIN_PROD_SEALED;
        self.settings = SystemSettingsBlob::DEFAULT_SEALED;
        self.dirty_persist = false;
        self.hydrated_from_disk = false;
        self.persisted_epoch = 0;
        self.persist_failed = false;
    }

    /// Authoritative active [`ConsoleThemePreset`] derived strictly from `SET1`.
    #[inline]
    #[must_use]
    pub const fn active_theme_preset(&self) -> ConsoleThemePreset {
        match ConsoleThemePreset::from_u16(self.settings.theme_preset_id as u16) {
            Some(p) => p,
            None => ConsoleThemePreset::SlateDark,
        }
    }

    /// Seed initial theme from UEFI boot header before persistent `SET1` hydration.
    pub fn seed_boot_theme(&mut self, theme_id: u16) -> ConsoleThemePreset {
        if let Some(p) = ConsoleThemePreset::from_u16(theme_id) {
            self.settings.theme_preset_id = p as u8;
            self.settings.seal_in_place();
            p
        } else {
            self.active_theme_preset()
        }
    }

    /// Replace `SET1` with a freshly loaded durable blob (does not mark dirty for re-persist).
    pub fn hydrate_persisted(&mut self, blob: SystemSettingsBlob) -> ConsoleThemePreset {
        self.settings = blob;
        self.settings.seal_in_place();
        self.dirty_persist = false;
        self.hydrated_from_disk = true;
        self.persisted_epoch = self.settings.settings_epoch;
        self.persist_failed = false;
        self.active_theme_preset()
    }

    /// Commit a validated user mutation to `SET1`, incrementing `settings_epoch` monotonically.
    pub fn commit_mutation(
        &mut self,
        next: &SystemSettingsBlob,
        persist: bool,
    ) -> &SystemSettingsBlob {
        let ep = self.settings.settings_epoch.saturating_add(1).max(1);
        self.settings = *next;
        self.settings.settings_epoch = ep;
        self.settings.seal_in_place();
        if persist {
            self.dirty_persist = true;
            self.persist_failed = false;
        }
        &self.settings
    }

    /// Record durable `BLKDRV.ELF` writeback acknowledgment for `epoch`.
    pub fn mark_persisted(&mut self, epoch: u16) {
        if epoch >= self.persisted_epoch {
            self.hydrated_from_disk = true;
            self.persisted_epoch = epoch;
            self.persist_failed = false;
        }
        if self.settings.settings_epoch == epoch {
            self.dirty_persist = false;
        }
    }

    /// Record a failed durable `BLKDRV.ELF` writeback attempt (never fabricates `Persisted`).
    pub fn mark_persist_failed(&mut self) {
        self.persist_failed = true;
    }

    /// Honest configuration provenance derived solely from disk hydration/writeback ACK state.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn provenance(&self, modal_exclusive: bool) -> ConfigProvenance {
        if modal_exclusive {
            return ConfigProvenance::PolicyLocked;
        }
        let eq_ep =
            self.persisted_epoch > 0 && self.persisted_epoch == self.settings.settings_epoch;
        let min_ep = if self.persisted_epoch > 1 {
            self.persisted_epoch
        } else {
            1
        };
        if self.hydrated_from_disk && !self.dirty_persist && !self.persist_failed && eq_ep {
            ConfigProvenance::Persisted
        } else if self.dirty_persist
            || self.persist_failed
            || self.settings.settings_epoch > min_ep
            || self.settings.appearance_word()
                != os_abi::appearance_abi::SurfaceAppearanceSpec::DEFAULT_MAILBOX_WORD
        {
            ConfigProvenance::EphemeralPreview
        } else {
            ConfigProvenance::CompiledDefault
        }
    }

    /// Take pending persistence flag atomically for `BLKDRV.ELF` writeback.
    #[inline]
    pub fn take_dirty_persist(&mut self) -> bool {
        core::mem::take(&mut self.dirty_persist)
    }

    /// Combined monotonic configuration epoch (`OSCFG1` + `SET1`).
    #[inline]
    #[must_use]
    pub const fn effective_epoch(&self) -> u32 {
        self.platform
            .config_epoch
            .saturating_add(self.settings.settings_epoch as u32)
    }

    /// One-way zero-copy publication of authoritative appearance & theme to Domain C2 Mailbox.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn publish_to_mailbox(
        &self,
        mb: &ClientControlMailbox,
        compositor_caps: u32,
        modal_exclusive: bool,
    ) {
        let prov = self.provenance(modal_exclusive);
        mb.publish_appearance_raw(
            self.settings.appearance_word(),
            compositor_caps,
            self.settings.settings_epoch,
            self.settings.theme_preset_id,
            prov,
        );
    }
}
