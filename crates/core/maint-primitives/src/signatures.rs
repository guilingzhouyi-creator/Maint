//! OS-agnostic offline Authenticode/Catalog signature verification models and cache policy.

use alloc::string::String;
use serde::{Deserialize, Serialize};

/// Normalized offline file signature state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    /// Verified embedded Authenticode signature.
    Embedded,
    /// Verified via Windows system catalog (`.cat`).
    Catalog,
    /// Confirmed no embedded signature and absent from system catalogs.
    Unsigned,
    /// Embedded or catalog signature present, but file digest mismatch.
    Modified,
    /// Verified through MSIX/AppX package manifest identity.
    Package,
    /// Root/CA untrusted, revoked in offline cache, or explicitly distrusted.
    Untrusted,
    /// Certificate expired relative to local clock.
    Expired,
    /// Malformed or invalid signature.
    Invalid,
    /// Verification could not be confirmed offline (missing chain, etc.).
    Unconfirmed,
    /// Skipped (UNC/cloud placeholder/size cap) or catalog query failed (never mislabeled `Unsigned`).
    Unknown,
}

impl SignatureState {
    /// True when the signature verified cleanly offline.
    #[inline]
    #[must_use]
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Embedded | Self::Catalog | Self::Package)
    }

    /// True only for deterministic outcomes safe to persist in the local disk cache.
    ///
    /// Time/trust-store-dependent states (`Untrusted`, `Expired`, `Invalid`, `Unconfirmed`,
    /// `Unknown`, `Package`) are excluded so trust/clock changes take effect immediately.
    #[inline]
    #[must_use]
    pub const fn is_deterministic_cacheable(self) -> bool {
        matches!(
            self,
            Self::Embedded | Self::Catalog | Self::Unsigned | Self::Modified
        )
    }
}

/// Cache invalidation fingerprint combining file size, `LastWriteTime`, and `ChangeTime`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileStamp {
    pub size: u64,
    pub last_write_100ns: i64,
    pub change_time_100ns: i64,
}

/// Single offline signature verification record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureAuditResult {
    pub state: SignatureState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_cn: Option<String>,
    pub stamp: FileStamp,
    pub checked_unix_ms: i64,
}

/// Config-driven policy governing offline signature scanning and disk caching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SignatureAuditPolicy {
    pub quick_hash_max_bytes: u64,
    pub cache_max_entries: usize,
    pub cache_ttl_days: u32,
    pub cache_max_bytes: usize,
    pub startup_delay_sec: u32,
    pub cpu_busy_backoff_pct: u32,
}

impl Default for SignatureAuditPolicy {
    fn default() -> Self {
        Self {
            quick_hash_max_bytes: 16 * 1024 * 1024, // 16 MiB
            cache_max_entries: 4_096,
            cache_ttl_days: 30,
            cache_max_bytes: 8 * 1024 * 1024, // 8 MiB
            startup_delay_sec: 15,
            cpu_busy_backoff_pct: 75,
        }
    }
}

impl SignatureAuditPolicy {
    /// Cache TTL expressed in milliseconds.
    #[inline]
    #[must_use]
    pub const fn cache_ttl_ms(&self) -> i64 {
        (self.cache_ttl_days as i64).saturating_mul(86_400_000)
    }

    /// True when `checked_unix_ms` is not in the future and strictly within `cache_ttl_ms`.
    #[inline]
    #[must_use]
    pub const fn is_fresh(&self, checked_unix_ms: i64, now_unix_ms: i64) -> bool {
        if checked_unix_ms > now_unix_ms {
            return false;
        }
        now_unix_ms.saturating_sub(checked_unix_ms) < self.cache_ttl_ms()
    }
}
