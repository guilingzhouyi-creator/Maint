//! Neutral config-driven settings for offline Authenticode/Catalog signature auditing.

use super::super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SignatureAuditCfg {
    pub enabled: bool,
    pub quick_hash_max_bytes: u64,
    pub cache_max_entries: usize,
    pub cache_ttl_days: u32,
    pub cache_max_bytes: usize,
    pub startup_delay_sec: u32,
    pub cpu_busy_backoff_pct: u32,
}

impl Default for SignatureAuditCfg {
    fn default() -> Self {
        let p = maint_primitives::SignatureAuditPolicy::default();
        Self {
            enabled: false,
            quick_hash_max_bytes: p.quick_hash_max_bytes,
            cache_max_entries: p.cache_max_entries,
            cache_ttl_days: p.cache_ttl_days,
            cache_max_bytes: p.cache_max_bytes,
            startup_delay_sec: p.startup_delay_sec,
            cpu_busy_backoff_pct: p.cpu_busy_backoff_pct,
        }
    }
}

impl SignatureAuditCfg {
    #[must_use]
    pub const fn to_primitives_policy(&self) -> maint_primitives::SignatureAuditPolicy {
        maint_primitives::SignatureAuditPolicy {
            quick_hash_max_bytes: self.quick_hash_max_bytes,
            cache_max_entries: self.cache_max_entries,
            cache_ttl_days: self.cache_ttl_days,
            cache_max_bytes: self.cache_max_bytes,
            startup_delay_sec: self.startup_delay_sec,
            cpu_busy_backoff_pct: self.cpu_busy_backoff_pct,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.quick_hash_max_bytes < 64 * 1024 {
            return Err(MaintError::InvalidConfig(format!(
                "signature_audit.quick_hash_max_bytes must be >= 65536 (got {})",
                self.quick_hash_max_bytes
            )));
        }
        if !(1..=32_768).contains(&self.cache_max_entries) {
            return Err(MaintError::InvalidConfig(format!(
                "signature_audit.cache_max_entries must be in 1..=32768 (got {})",
                self.cache_max_entries
            )));
        }
        if !(1..=365).contains(&self.cache_ttl_days) {
            return Err(MaintError::InvalidConfig(format!(
                "signature_audit.cache_ttl_days must be in 1..=365 (got {})",
                self.cache_ttl_days
            )));
        }
        if !(64 * 1024..=64 * 1024 * 1024).contains(&self.cache_max_bytes) {
            return Err(MaintError::InvalidConfig(format!(
                "signature_audit.cache_max_bytes must be in 64KiB..=64MiB (got {})",
                self.cache_max_bytes
            )));
        }
        if !(1..=100).contains(&self.cpu_busy_backoff_pct) {
            return Err(MaintError::InvalidConfig(format!(
                "signature_audit.cpu_busy_backoff_pct must be in 1..=100 (got {})",
                self.cpu_busy_backoff_pct
            )));
        }
        Ok(())
    }
}
