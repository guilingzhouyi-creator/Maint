use super::tail_reader::{compile_opt_regex, load_spike_rows, read_tail_lines};
use super::types::{
    CorrelatedSpikeSummary, ExtAnomaly, IncidentMeta, IncidentsIndex, LogFilterOpts,
};
use maint_core::config::{LoggingPolicy, expand_env_vars};
use maint_core::logging::get_line_utc;
use maint_core::redaction::{anomaly_domain, anomaly_signature, redact_text_cow};
use maint_core::{FastHashMap, FastHashSet, OptF32, UtcTimestamp};
use serde::Deserialize;
use std::borrow::Cow;
use std::path::{Path, PathBuf};

pub(super) fn collect_correlated_spikes(
    log_dir: &Path,
    cutoff_utc: UtcTimestamp,
    dm_filters: &FastHashSet<String>,
) -> Vec<CorrelatedSpikeSummary> {
    let sp_rows = load_spike_rows(log_dir);
    let mut corr_spikes: Vec<CorrelatedSpikeSummary> = sp_rows
        .into_iter()
        .filter(|sp| sp.utc >= cutoff_utc)
        .filter_map(|sp| {
            let trigs = sp.data.triggers;
            if !dm_filters.is_empty()
                && !trigs
                    .iter()
                    .any(|t| dm_filters.contains(&t.to_ascii_uppercase()))
            {
                return None;
            }
            let mem = sp.data.mem.as_ref();
            let cpu = sp.data.cpu.as_ref();
            let gpu = sp.data.gpu.as_ref();
            let disk = sp.data.disk.as_ref();
            Some(CorrelatedSpikeSummary {
                ts: sp.ts_iso.into_boxed_str(),
                triggers: trigs.into_iter().map(String::into_boxed_str).collect(),
                mem_used_gb: OptF32::from_opt(mem.map(|m| m.used_gb)),
                commit_pct: OptF32::from_opt(mem.map(|m| m.commit_pct)),
                standby_gb: OptF32::from_opt(mem.map(|m| m.standby_gb)),
                rt_ok: mem.and_then(|m| m.rt_ok),
                cpu_pct: OptF32::from_opt(cpu.map(|c| c.load_pct)),
                gpu_temp_c: OptF32::from_opt(gpu.map(|g| g.temp_c)),
                disk_lat_ms: OptF32::from_opt(disk.map(|d| d.max_lat_ms)),
            })
        })
        .collect();
    if corr_spikes.len() > 6 {
        corr_spikes = corr_spikes.split_off(corr_spikes.len() - 6);
    }
    corr_spikes.reverse();
    corr_spikes
}

pub(super) fn collect_external_anomalies(
    cfg: &LoggingPolicy,
    opts: &LogFilterOpts,
    cutoff_utc: UtcTimestamp,
    dm_filters: &FastHashSet<String>,
) -> Vec<ExtAnomaly> {
    if !opts.include_external {
        return Vec::new();
    }
    let Some(anom_rx) = compile_opt_regex(&cfg.distill.anomaly_regex) else {
        return Vec::new();
    };
    let ign_rx = compile_opt_regex(&cfg.distill.ignore_line_regex);
    let ext_noise = compile_opt_regex(&cfg.distill.external_noise_regex);
    let ext_tail = cfg.distill.external_tail_lines.max(1);
    let mut ext_map: FastHashMap<String, ExtAnomaly> = Default::default();
    for ext_raw in &cfg.distill.external_read_only_sources {
        let ep = PathBuf::from(expand_env_vars(ext_raw.path()));
        let Ok(meta) = std::fs::metadata(&ep) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let mt_utc = meta
            .modified()
            .map(UtcTimestamp::from)
            .unwrap_or_else(|_| UtcTimestamp::now());
        if mt_utc < cutoff_utc {
            continue;
        }
        let orig = ext_raw.origin().map(str::to_owned).unwrap_or_else(|| {
            ep.parent()
                .and_then(|d| d.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("external")
                .to_owned()
        });
        let ef_name = ep
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        for el in read_tail_lines(&ep, ext_tail) {
            if el.len() < 4 {
                continue;
            }
            if ext_noise.as_ref().is_some_and(|r| r.is_match(&el)) {
                continue;
            }
            if ign_rx.as_ref().is_some_and(|r| r.is_match(&el)) {
                continue;
            }
            if !anom_rx.is_match(&el) {
                continue;
            }
            let eu = get_line_utc(&el, mt_utc);
            if eu < cutoff_utc {
                continue;
            }
            let dom_e = anomaly_domain(&orig, &el).to_owned();
            if !dm_filters.is_empty() && !dm_filters.contains(&dom_e) {
                continue;
            }
            let sig_e = format!("{orig}|{}", anomaly_signature(&el));
            let eu_iso = eu.to_iso_z();
            let mut sample_raw = el.clone();
            if el.trim_start().starts_with('{') {
                #[derive(Deserialize)]
                struct ExtMsg<'a> {
                    #[serde(borrow)]
                    message: Option<Cow<'a, str>>,
                }
                if let Ok(je) =
                    maint_core::from_json_bytes::<ExtMsg<'_>>(el.trim_start().as_bytes())
                    && let Some(m) = je.message
                {
                    sample_raw = m.into_owned();
                }
            }
            let red_sample = redact_text_cow(&sample_raw).into_owned();
            let entry = ext_map.entry(sig_e).or_insert_with(|| ExtAnomaly {
                origin: orig.clone(),
                file: ef_name.clone(),
                domain: dom_e,
                count: 0,
                first_ts: eu_iso.clone(),
                last_ts: eu_iso.clone(),
                sample: red_sample.clone(),
            });
            entry.count += 1;
            if eu_iso < entry.first_ts {
                entry.first_ts = eu_iso.clone();
            }
            if eu_iso >= entry.last_ts {
                entry.last_ts = eu_iso;
                entry.sample = red_sample;
            }
        }
    }
    maint_core::select_top_k_unstable_by(ext_map.into_values(), 8, |a, b| b.last_ts.cmp(&a.last_ts))
}

pub(super) fn read_recent_incidents(s_idx_path: &Path) -> Vec<IncidentMeta> {
    if let Ok(io) = maint_core::sync::read_json_no_bom::<IncidentsIndex>(s_idx_path) {
        io.incidents.into_iter().take(8).collect()
    } else {
        Vec::new()
    }
}
