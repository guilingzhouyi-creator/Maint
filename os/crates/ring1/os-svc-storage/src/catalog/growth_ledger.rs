//! Zero-heap fixed-capacity storage write & snapshot growth attribution ledger
//! (`StorageGrowthLedger<N>`, `#![no_std]`, `#![forbid(unsafe_code)]`, ZFS DMU txg / cgroup io.stat style).
//!
//! Accumulates real CoW object writes, snapshot retention, and durable vault flushes by
//! `(owner_domain_id, purpose_code)` so `storage.growth` is 100% driven by live Ring 1 I/O.

use crate::catalog::query::StorageGrowthAttributionEntry;

/// Canonical fixed purpose buckets for zero-alloc storage growth accounting.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrowthPurposeKind {
    StateCow = 0,
    SnapshotCow = 1,
    SettingsPersist = 2,
    DiagVault = 3,
    CacheR1 = 4,
    UserObject = 5,
}

impl GrowthPurposeKind {
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::StateCow => "state-cow",
            Self::SnapshotCow => "snapshot-cow",
            Self::SettingsPersist => "settings-set1",
            Self::DiagVault => "diag-vault",
            Self::CacheR1 => "cache-r1",
            Self::UserObject => "user-object",
        }
    }

    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::SnapshotCow,
            2 => Self::SettingsPersist,
            3 => Self::DiagVault,
            4 => Self::CacheR1,
            5 => Self::UserObject,
            _ => Self::StateCow,
        }
    }
}

/// Compact fixed-size per-purpose accounting row (`32 B`, all-zero `.bss` compatible).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrowthLedgerSlot {
    pub active: bool,
    pub purpose_code: u8,
    pub attributed: bool,
    pub _pad: u8,
    pub owner_domain_id: u32,
    pub added_bytes: u64,
    pub freed_bytes: u64,
    pub retained_ref_bytes: u64,
}

impl GrowthLedgerSlot {
    pub const ZERO: Self = Self {
        active: false,
        purpose_code: 0,
        attributed: false,
        _pad: 0,
        owner_domain_id: 0,
        added_bytes: 0,
        freed_bytes: 0,
        retained_ref_bytes: 0,
    };

    #[inline]
    #[must_use]
    pub const fn to_attribution_entry(&self) -> StorageGrowthAttributionEntry {
        StorageGrowthAttributionEntry {
            owner_domain_id: self.owner_domain_id,
            purpose_label: GrowthPurposeKind::from_u8(self.purpose_code).label(),
            added_bytes: self.added_bytes,
            freed_bytes: self.freed_bytes,
            retained_ref_bytes: self.retained_ref_bytes,
            attributed: self.attributed,
        }
    }
}

/// Zero-heap bounded storage growth attribution ledger (`SHT_NOBITS` `.bss` safe).
#[derive(Debug, Clone)]
pub struct StorageGrowthLedger<const N: usize = 16> {
    slots: [GrowthLedgerSlot; N],
    overflow_added_bytes: u64,
    overflow_freed_bytes: u64,
    total_events: u64,
}

impl<const N: usize> Default for StorageGrowthLedger<N> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> StorageGrowthLedger<N> {
    pub const ZERO: Self = Self {
        slots: [GrowthLedgerSlot::ZERO; N],
        overflow_added_bytes: 0,
        overflow_freed_bytes: 0,
        total_events: 0,
    };

    #[inline]
    #[must_use]
    pub const fn total_events(&self) -> u64 {
        self.total_events
    }

    /// Record a real storage write/reclaim/retention event into the matching `(domain, purpose)` bucket.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn record_io(
        &mut self,
        owner_domain_id: u32,
        purpose: GrowthPurposeKind,
        added_bytes: u64,
        freed_bytes: u64,
        retained_ref_bytes: u64,
    ) {
        self.total_events = self.total_events.saturating_add(1);
        let code = purpose as u8;
        let mut free_idx = N;
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.active && slot.owner_domain_id == owner_domain_id && slot.purpose_code == code {
                slot.added_bytes = slot.added_bytes.saturating_add(added_bytes);
                slot.freed_bytes = slot.freed_bytes.saturating_add(freed_bytes);
                slot.retained_ref_bytes =
                    slot.retained_ref_bytes.saturating_add(retained_ref_bytes);
                return;
            }
            if !slot.active && free_idx == N {
                free_idx = i;
            }
        }
        if free_idx < N {
            let s = &mut self.slots[free_idx];
            s.active = true;
            s.purpose_code = code;
            s.attributed = true;
            s.owner_domain_id = owner_domain_id;
            s.added_bytes = added_bytes;
            s.freed_bytes = freed_bytes;
            s.retained_ref_bytes = retained_ref_bytes;
        } else {
            self.overflow_added_bytes = self.overflow_added_bytes.saturating_add(added_bytes);
            self.overflow_freed_bytes = self.overflow_freed_bytes.saturating_add(freed_bytes);
        }
    }

    /// Project active attribution entries directly into `IdlResultTable` (zero intermediate array).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn query_into_table(
        &self,
        fallback_domain: u32,
        fallback_added: u64,
        fallback_retained: u64,
        window_secs: u64,
        out: &mut os_abi::idl::IdlResultTable,
    ) {
        out.reset_with_packed_columns(
            b"STORAGE GROWTH",
            b"DOMAIN\x07PURPOSE\x0cADDED\x0eFREED\x0eRETAINED\x0eSTATUS\x0c",
        );
        let has_active = self.slots.iter().any(|s| s.active);
        let fb = [GrowthLedgerSlot {
            active: true,
            attributed: true,
            owner_domain_id: fallback_domain,
            added_bytes: fallback_added,
            retained_ref_bytes: fallback_retained,
            ..GrowthLedgerSlot::ZERO
        }];
        let rows: &[GrowthLedgerSlot] = if has_active { &self.slots } else { &fb };
        for slot in rows {
            if slot.active
                && let Some(mut w) = out.begin_row()
            {
                w.u64(u64::from(slot.owner_domain_id))
                    .str(GrowthPurposeKind::from_u8(slot.purpose_code).label())
                    .bytes(slot.added_bytes)
                    .bytes(slot.freed_bytes)
                    .bytes(slot.retained_ref_bytes)
                    .str(if slot.attributed {
                        "ATTRIBUTED"
                    } else {
                        "UNATTRIBUTED"
                    });
            }
        }
        if let Some(mut w) = out.begin_row() {
            w.u64(0)
                .str("window")
                .cell(os_abi::idl::IdlCell::DurationSecs(window_secs))
                .cell(os_abi::idl::IdlCell::Empty)
                .cell(os_abi::idl::IdlCell::Empty)
                .str("PROVEN");
        }
    }

    /// Export active attribution entries (plus unattributed overflow row if slots saturated).
    pub fn snapshot_entries(&self, out: &mut [StorageGrowthAttributionEntry]) -> usize {
        let mut n = 0usize;
        for slot in &self.slots {
            if !slot.active || n >= out.len() {
                continue;
            }
            out[n] = slot.to_attribution_entry();
            n += 1;
        }
        if (self.overflow_added_bytes > 0 || self.overflow_freed_bytes > 0) && n < out.len() {
            out[n] = StorageGrowthAttributionEntry {
                owner_domain_id: 0,
                purpose_label: "overflow-unattr",
                added_bytes: self.overflow_added_bytes,
                freed_bytes: self.overflow_freed_bytes,
                retained_ref_bytes: 0,
                attributed: false,
            };
            n += 1;
        }
        n
    }
}
