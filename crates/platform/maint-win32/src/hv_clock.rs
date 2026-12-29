//! Unprivileged Hyper-V logical-processor hardware cycle clock sampler.
//!
//! On Windows 11 root partitions (including VBS / Memory Integrity hosts without the Hyper-V
//! management role), `HvHostSvc` exposes unscaled `IA32_APERF`/`IA32_MPERF`/`TSC` deltas under
//! `\Hyper-V Hypervisor Logical Processor(*)`. Unlike nominal-frequency-scaled Processor
//! Information counters, these reflect true active clocks on hybrid P/E CPUs.
//!
//! All samples are strictly on-demand (zero background threads) and validate elapsed intervals
//! against `MAX_TELEMETRY_SAMPLE_GAP_100NS` (65 s), `HV_MIN_REF_CYCLES`, and cross-LP TSC
//! agreement, returning `None` across sleep/suspend gaps rather than fabricating `0 MHz`.

use crate::handles::OwnedPdhQuery;
use crate::memory_pdh::pdh_sampler::{decode_wide_ptr_ascii_or_string, fetch_pdh_array_into};
use crate::nt_constants::{
    HV_MAX_VALID_TSC_MHZ, HV_MIN_REF_CYCLES, HV_MIN_TSC_CAL_100NS, HV_MIN_VALID_TSC_MHZ,
    MAX_TELEMETRY_SAMPLE_GAP_100NS,
};
use crate::os_env::with_wide_nul;
use maint_core::FastHashMap;
use windows_sys::Win32::System::Performance::{
    PDH_HCOUNTER, PDH_HQUERY, PdhAddEnglishCounterW, PdhCollectQueryData, PdhOpenQueryW,
};

const CTR_ROOT_VP: &str = r"\Hyper-V Hypervisor Logical Processor(*)\Root Vp Index";
const CTR_GLOBAL_TSC: &str = r"\Hyper-V Hypervisor Logical Processor(*)\Global TSC Count";
const CTR_REFERENCE: &str = r"\Hyper-V Hypervisor Logical Processor(*)\Reference Cycle Count 0";
const CTR_ACTUAL: &str = r"\Hyper-V Hypervisor Logical Processor(*)\Actual Cycle Count 0";
const CTR_REFRESH: &str =
    r"\Hyper-V Hypervisor Logical Processor(*)\Counter Refresh Reference Time";

/// Raw per-LP Hyper-V cycle counter sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvLpRawCounter {
    pub global_tsc: u64,
    pub reference: u64,
    pub actual: u64,
    pub refresh_100ns: u64,
}

/// Validated active clock reading derived from consecutive Hyper-V LP counter snapshots.
#[derive(Clone, Debug, PartialEq)]
pub struct HvClockReading {
    pub overall_mhz: u32,
    pub per_lp_mhz: Vec<u32>,
    pub tsc_mhz: f64,
}

#[derive(Clone, Copy, Debug, Default)]
struct PartialLpInstance {
    root_vp: Option<u32>,
    global_tsc: Option<u64>,
    reference: Option<u64>,
    actual: Option<u64>,
    refresh_100ns: Option<u64>,
}

#[inline]
fn valid_mhz(raw: f64) -> Option<u32> {
    if !raw.is_finite() || raw < HV_MIN_VALID_TSC_MHZ || raw > HV_MAX_VALID_TSC_MHZ {
        return None;
    }
    Some(raw.round() as u32)
}

/// Derive TSC frequency (MHz) from per-LP `d_tsc / dt_100ns * 10.0` estimates using the median,
/// requiring at least majority agreement within +/-2% when multiple LPs report.
#[must_use]
pub fn derive_tsc_mhz(samples: &[f64]) -> Option<f64> {
    let mut valid: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|&v| v.is_finite() && (HV_MIN_VALID_TSC_MHZ..=HV_MAX_VALID_TSC_MHZ).contains(&v))
        .collect();
    if valid.is_empty() {
        return None;
    }
    valid.sort_by(f64::total_cmp);
    let mid = valid.len() / 2;
    let median = if valid.len() % 2 == 1 {
        valid[mid]
    } else {
        (valid[mid - 1] + valid[mid]) * 0.5
    };
    if valid.len() >= 2 {
        let agreeing = valid
            .iter()
            .filter(|&&v| (0.98..=1.02).contains(&(v / median)))
            .count();
        if agreeing < valid.len().div_ceil(2) {
            return None;
        }
    }
    Some(median)
}

/// Compute active-cycle-weighted overall and per-LP effective clocks from consecutive LP snapshots.
#[must_use]
pub fn compute_hv_clocks(
    previous: &[Option<HvLpRawCounter>],
    current: &[Option<HvLpRawCounter>],
    known_tsc_mhz: Option<f64>,
) -> Option<HvClockReading> {
    if previous.len() != current.len() || current.is_empty() {
        return None;
    }
    struct Delta {
        slot: usize,
        dt_100ns: u64,
        d_tsc: u64,
        d_ref: u64,
        d_act: u64,
        measured_tsc: f64,
    }
    let mut deltas = Vec::with_capacity(current.len());
    for (slot, (prev, curr)) in previous.iter().zip(current).enumerate() {
        let (Some(p), Some(c)) = (prev, curr) else {
            continue;
        };
        let Some(dt_100ns) = c.refresh_100ns.checked_sub(p.refresh_100ns) else {
            continue;
        };
        if dt_100ns == 0 || dt_100ns > MAX_TELEMETRY_SAMPLE_GAP_100NS {
            continue;
        }
        let (Some(d_tsc), Some(d_ref), Some(d_act)) = (
            c.global_tsc.checked_sub(p.global_tsc),
            c.reference.checked_sub(p.reference),
            c.actual.checked_sub(p.actual),
        ) else {
            continue;
        };
        if d_tsc == 0 {
            continue;
        }
        let measured_tsc = (d_tsc as f64 / dt_100ns as f64) * 10.0;
        if !measured_tsc.is_finite()
            || !(HV_MIN_VALID_TSC_MHZ..=HV_MAX_VALID_TSC_MHZ).contains(&measured_tsc)
        {
            continue;
        }
        deltas.push(Delta {
            slot,
            dt_100ns,
            d_tsc,
            d_ref,
            d_act,
            measured_tsc,
        });
    }
    if deltas.is_empty() {
        return None;
    }
    let tsc_mhz = if let Some(mhz) = known_tsc_mhz
        .filter(|&v| v.is_finite() && (HV_MIN_VALID_TSC_MHZ..=HV_MAX_VALID_TSC_MHZ).contains(&v))
    {
        mhz
    } else {
        let long: Vec<f64> = deltas
            .iter()
            .filter(|d| d.dt_100ns >= HV_MIN_TSC_CAL_100NS)
            .map(|d| d.measured_tsc)
            .collect();
        if !long.is_empty() {
            derive_tsc_mhz(&long)?
        } else {
            let all: Vec<f64> = deltas.iter().map(|d| d.measured_tsc).collect();
            derive_tsc_mhz(&all)?
        }
    };

    let mut per_lp_mhz = vec![0u32; current.len()];
    let mut total_actual = 0u128;
    let mut total_reference = 0u128;
    for d in deltas {
        if !(0.90..=1.10).contains(&(d.measured_tsc / tsc_mhz)) {
            continue;
        }
        if (d.d_ref as f64) > (d.d_tsc as f64) * 1.10 {
            continue;
        }
        if d.d_ref < HV_MIN_REF_CYCLES || d.d_act == 0 {
            continue;
        }
        let Some(mhz) = valid_mhz(tsc_mhz * (d.d_act as f64) / (d.d_ref as f64)) else {
            continue;
        };
        per_lp_mhz[d.slot] = mhz;
        total_actual += u128::from(d.d_act);
        total_reference += u128::from(d.d_ref);
    }
    if total_reference == 0 {
        return None;
    }
    let overall_mhz = valid_mhz(tsc_mhz * (total_actual as f64) / (total_reference as f64))?;
    Some(HvClockReading {
        overall_mhz,
        per_lp_mhz,
        tsc_mhz,
    })
}

/// On-demand unprivileged Hyper-V logical-processor cycle clock sampler (zero background threads).
pub struct HvClockSampler {
    query: OwnedPdhQuery,
    root_vp: PDH_HCOUNTER,
    global_tsc: PDH_HCOUNTER,
    reference: PDH_HCOUNTER,
    actual: PDH_HCOUNTER,
    refresh: PDH_HCOUNTER,
    buf_u64: Vec<u64>,
    instances: FastHashMap<String, PartialLpInstance>,
    previous: Vec<Option<HvLpRawCounter>>,
    known_tsc_mhz: Option<f64>,
}

// SAFETY: `OwnedPdhQuery` and its counter handles are exclusively accessed through `&mut self`.
unsafe impl Send for HvClockSampler {}

impl HvClockSampler {
    /// Attempt to open the Hyper-V LP English PDH counters. Returns `None` cleanly when unavailable
    /// (e.g., Hyper-V root partition or `HvHostSvc` disabled).
    #[must_use]
    pub fn open() -> Option<Self> {
        let mut raw_q: PDH_HQUERY = std::ptr::null_mut();
        // SAFETY: output pointer is valid stack storage; null datasource selects live host.
        if unsafe { PdhOpenQueryW(std::ptr::null(), 0, &mut raw_q) } != 0 {
            return None;
        }
        let query = OwnedPdhQuery::from_raw(raw_q)?;
        let add = |path: &str| -> Option<PDH_HCOUNTER> {
            let mut ch: PDH_HCOUNTER = std::ptr::null_mut();
            let rc = with_wide_nul(path, |wp| {
                // SAFETY: valid query handle and NUL-terminated English counter path.
                unsafe { PdhAddEnglishCounterW(query.as_raw(), wp, 0, &mut ch) }
            });
            (rc == 0 && !ch.is_null()).then_some(ch)
        };
        let mut sampler = Self {
            root_vp: add(CTR_ROOT_VP)?,
            global_tsc: add(CTR_GLOBAL_TSC)?,
            reference: add(CTR_REFERENCE)?,
            actual: add(CTR_ACTUAL)?,
            refresh: add(CTR_REFRESH)?,
            query,
            buf_u64: Vec::with_capacity(8 * 1024),
            instances: FastHashMap::default(),
            previous: Vec::new(),
            known_tsc_mhz: None,
        };
        // Prime initial baseline so the first caller `sample()` yields a delta immediately after warm-up.
        if let Some(baseline) = sampler.read_frame() {
            sampler.previous = baseline;
        }
        Some(sampler)
    }

    fn read_counter_into(
        ch: PDH_HCOUNTER,
        buf_u64: &mut Vec<u64>,
        instances: &mut FastHashMap<String, PartialLpInstance>,
        apply: fn(&mut PartialLpInstance, i64),
    ) {
        let mut ascii_buf = [0u8; 256];
        for it in fetch_pdh_array_into(ch, buf_u64) {
            if it.szName.is_null() {
                continue;
            }
            let owned_name;
            let name = match decode_wide_ptr_ascii_or_string(it.szName, &mut ascii_buf) {
                Ok(s) => s,
                Err(s) => {
                    owned_name = s;
                    &owned_name
                }
            };
            if name.is_empty() || name == "_Total" {
                continue;
            }
            if let Some(entry) = instances.get_mut(name) {
                apply(entry, it.RawValue.FirstValue);
            } else {
                let mut entry = PartialLpInstance::default();
                apply(&mut entry, it.RawValue.FirstValue);
                instances.insert(name.to_owned(), entry);
            }
        }
    }

    fn read_frame(&mut self) -> Option<Vec<Option<HvLpRawCounter>>> {
        // SAFETY: `self.query` is a live owned PDH query handle.
        if unsafe { PdhCollectQueryData(self.query.as_raw()) } != 0 {
            return None;
        }
        for inst in self.instances.values_mut() {
            *inst = PartialLpInstance::default();
        }
        Self::read_counter_into(
            self.root_vp,
            &mut self.buf_u64,
            &mut self.instances,
            |i, v| {
                i.root_vp = u32::try_from(v).ok();
            },
        );
        Self::read_counter_into(
            self.global_tsc,
            &mut self.buf_u64,
            &mut self.instances,
            |i, v| i.global_tsc = Some(v as u64),
        );
        Self::read_counter_into(
            self.reference,
            &mut self.buf_u64,
            &mut self.instances,
            |i, v| i.reference = Some(v as u64),
        );
        Self::read_counter_into(
            self.actual,
            &mut self.buf_u64,
            &mut self.instances,
            |i, v| {
                i.actual = Some(v as u64);
            },
        );
        Self::read_counter_into(
            self.refresh,
            &mut self.buf_u64,
            &mut self.instances,
            |i, v| {
                i.refresh_100ns = u64::try_from(v).ok();
            },
        );

        let max_vp = self.instances.values().filter_map(|i| i.root_vp).max()?;
        let count = (max_vp as usize).checked_add(1)?;
        if count > 4096 {
            return None;
        }
        let mut slots = vec![None; count];
        for inst in self.instances.values() {
            let (Some(vp), Some(tsc), Some(reference), Some(actual), Some(refresh)) = (
                inst.root_vp,
                inst.global_tsc,
                inst.reference,
                inst.actual,
                inst.refresh_100ns,
            ) else {
                continue;
            };
            let idx = vp as usize;
            if slots[idx].is_some() {
                // Reject duplicate LP mapping rather than mixing counters.
                return None;
            }
            slots[idx] = Some(HvLpRawCounter {
                global_tsc: tsc,
                reference,
                actual,
                refresh_100ns: refresh,
            });
        }
        Some(slots)
    }

    /// Collect a new snapshot and return validated active clocks since the previous sample.
    /// Returns `None` on initial warm-up, suspend gaps (`> 65 s`), or insufficient active cycles.
    pub fn sample(&mut self) -> Option<HvClockReading> {
        let current = self.read_frame()?;
        let reading = if self.previous.len() == current.len() {
            compute_hv_clocks(&self.previous, &current, self.known_tsc_mhz)
        } else {
            None
        };
        if let Some(ref r) = reading
            && self.known_tsc_mhz.is_none()
        {
            self.known_tsc_mhz = Some(r.tsc_mhz);
        }
        self.previous = current;
        reading
    }

    /// Convenience wrapper returning only the active-cycle-weighted overall frequency in MHz.
    pub fn sample_total_mhz(&mut self) -> Option<u32> {
        self.sample().map(|r| r.overall_mhz)
    }
}
