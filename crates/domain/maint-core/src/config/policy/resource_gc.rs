//! Opt-in thresholds. These never grant authority to execute cleanup.
use crate::{
    error::{MaintError, Result},
    probes::PhysicalMemory,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResourceGc {
    pub memory_low_pct: u8,
    pub pressure_trim_secs: u64,
    pub snapshot_budget_kib: usize,
    pub snapshot_slots: usize,
    pub snapshot_ttl_secs: u64,
    pub forecast_hours: u32,
    pub min_growth_gib_day: u32,
}
impl Default for ResourceGc {
    fn default() -> Self {
        Self {
            memory_low_pct: 10,
            pressure_trim_secs: 90,
            snapshot_budget_kib: 16384,
            snapshot_slots: 8,
            snapshot_ttl_secs: 60,
            forecast_hours: 12,
            min_growth_gib_day: 12,
        }
    }
}
impl ResourceGc {
    pub fn validate(&self) -> Result<()> {
        if !(1..=50).contains(&self.memory_low_pct)
            || !(30..=600).contains(&self.pressure_trim_secs)
            || !(64..=65536).contains(&self.snapshot_budget_kib)
            || !(1..=8).contains(&self.snapshot_slots)
            || !(1..=60).contains(&self.snapshot_ttl_secs)
            || !(1..=24).contains(&self.forecast_hours)
            || !(1..=1024).contains(&self.min_growth_gib_day)
        {
            return Err(MaintError::InvalidConfig(
                "invalid resource_gc thresholds".into(),
            ));
        }
        Ok(())
    }
    pub fn memory_low(&self, sample: &PhysicalMemory) -> bool {
        sample.total_bytes > 0
            && u128::from(sample.available_bytes) * 100
                <= u128::from(self.memory_low_pct) * u128::from(sample.total_bytes)
    }
    pub fn projects_low(&self, free: f64, floor: f64, growth: f64) -> bool {
        free.is_finite()
            && floor.is_finite()
            && growth.is_finite()
            && floor > 0.0
            && free > floor
            && growth >= f64::from(self.min_growth_gib_day)
            && (free - floor) / growth <= f64::from(self.forecast_hours) / 24.0
    }
}
