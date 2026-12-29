use super::analytics;
use super::types::{
    DomainCount, LastByComponentEntry, LogAnalyticsReport, LogCluster, LogFilterOpts, RecentWarnErr,
};
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::redaction::redact_text_cow;
use maint_core::{StringInterner, SymId, UtcTimestamp};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::BTreeMap;

#[derive(Deserialize, Default)]
#[serde(default)]
pub(crate) struct MaintLogRow<'a> {
    pub ts: Option<&'a str>,
    pub level: Option<&'a str>,
    pub sev: Option<u64>,
    pub domain: Option<&'a str>,
    pub component: Option<&'a str>,
    pub event: Option<&'a str>,
    pub message: Option<&'a str>,
    #[serde(rename = "traceId")]
    pub trace_id: Option<&'a str>,
    #[serde(rename = "spanId")]
    pub span_id: Option<&'a str>,
    #[serde(rename = "sigId")]
    pub sig_id: Option<&'a str>,
    #[serde(rename = "hintCmd")]
    pub hint_cmd: Option<&'a str>,
    #[serde(rename = "suppressedCount")]
    pub suppressed_count: Option<u64>,
    #[serde(rename = "sourceScope")]
    pub source_scope: Option<&'a str>,
    #[serde(rename = "opId")]
    pub op_id: Option<&'a str>,
    #[serde(rename = "parentOpId")]
    pub parent_op_id: Option<&'a str>,
    pub outcome: Option<&'a str>,
    #[serde(rename = "durationMs")]
    pub duration_ms: Option<u64>,
}

pub(super) struct LastCompSlot {
    pub ts_ms: i64,
    pub event: SymId,
    pub level: SymId,
    pub domain: SymId,
    pub op_id: String,
    pub source_scope: SymId,
    pub msg: String,
}

pub(super) struct WarnErrSlot {
    pub ts_ms: i64,
    pub level: SymId,
    pub domain: SymId,
    pub component: SymId,
    pub event: SymId,
    pub op_id: String,
    pub suppressed_count: Option<u64>,
    pub source_scope: SymId,
    pub message: Box<str>,
}

pub(super) struct ClusterAccum {
    pub sig_id: Box<str>,
    pub domain: SymId,
    pub level: SymId,
    pub component: SymId,
    pub event: SymId,
    pub source_scope: SymId,
    pub level_rank: u8,
    pub count: usize,
    pub suppressed_total: u64,
    pub first_ts_ms: i64,
    pub last_ts_ms: i64,
    pub latest_op_id: String,
    pub op_ids: maint_core::FastHashSet<String>,
    pub sample_msg: String,
    pub hint_cmd: String,
}

pub(super) struct LogIngestAcc<'a> {
    pub arena: StringInterner,
    pub by_level_id: maint_core::FastHashMap<SymId, usize>,
    pub by_comp_id: maint_core::FastHashMap<SymId, usize>,
    pub by_dom_id: maint_core::FastHashMap<SymId, DomainCount>,
    pub by_scope_id: maint_core::FastHashMap<SymId, usize>,
    pub last_by_comp_id: maint_core::FastHashMap<SymId, LastCompSlot>,
    pub cluster_map: maint_core::FastHashMap<String, ClusterAccum>,
    pub warn_err: maint_core::BoundedRing<WarnErrSlot, 25>,
    pub op_trace_list: Vec<super::types::OpTraceEntry>,
    pub matched_lines: usize,
    pub opts: &'a LogFilterOpts,
    pub cutoff_utc: UtcTimestamp,
    pub scope_filter: Option<String>,
    pub lv_filters: maint_core::FastHashSet<String>,
    pub cp_filters: maint_core::FastHashSet<String>,
    pub dm_filters: maint_core::FastHashSet<String>,
}

impl<'a> LogIngestAcc<'a> {
    pub(super) fn ingest_line(&mut self, ln: &str, src_name: &str) {
        if ln.trim().is_empty() {
            return;
        }
        let Ok(row) = maint_core::from_json_bytes::<MaintLogRow<'_>>(ln.as_bytes()) else {
            return;
        };
        let oid = row.op_id.unwrap_or("");
        let tid = row.trace_id.unwrap_or("");
        if (!self.opts.op_id.is_empty() && oid != self.opts.op_id)
            || (!self.opts.trace_id.is_empty() && tid != self.opts.trace_id)
        {
            return;
        }
        let lu = row
            .ts
            .and_then(parse_utc_flex)
            .unwrap_or_else(|| analytics::get_line_utc(ln, UtcTimestamp::now()));
        let explicit_corr = (!self.opts.op_id.is_empty() && oid == self.opts.op_id)
            || (!self.opts.trace_id.is_empty() && tid == self.opts.trace_id);
        if lu < self.cutoff_utc && !explicit_corr {
            return;
        }
        let lv = row.level.unwrap_or("");
        let cp = row.component.unwrap_or("");
        let ev = row.event.unwrap_or("");
        let msg_raw = row.message.unwrap_or("");
        if (!self.lv_filters.is_empty()
            && !self.lv_filters.iter().any(|f| f.eq_ignore_ascii_case(lv)))
            || (!self.cp_filters.is_empty() && !self.cp_filters.contains(cp))
        {
            return;
        }
        let red_msg_cow = redact_text_cow(msg_raw);
        let dom: Cow<'_, str> = match row.domain.filter(|s| !s.is_empty()) {
            Some(d) => Cow::Borrowed(d),
            None => Cow::Borrowed(analytics::anomaly_domain(cp, red_msg_cow.as_ref())),
        };
        if !self.dm_filters.is_empty()
            && !self
                .dm_filters
                .iter()
                .any(|f| f.eq_ignore_ascii_case(dom.as_ref()))
        {
            return;
        }
        let src_scope = row
            .source_scope
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| maint_core::logging::component_source_scope(cp, Some(&dom)));
        if let Some(ref sf) = self.scope_filter
            && !src_scope.eq_ignore_ascii_case(sf)
        {
            return;
        }

        self.matched_lines += 1;
        let lv_id = self.arena.intern(lv);
        let cp_id = self.arena.intern(cp);
        let ev_id = self.arena.intern(ev);
        let dom_id = self.arena.intern(dom.as_ref());
        let sc_id = self.arena.intern(src_scope);
        *self.by_level_id.entry(lv_id).or_insert(0) += 1;
        *self.by_comp_id.entry(cp_id).or_insert(0) += 1;
        *self.by_scope_id.entry(sc_id).or_insert(0) += 1;
        let dc = self.by_dom_id.entry(dom_id).or_insert(DomainCount {
            total: 0,
            warn_error: 0,
        });
        dc.total += 1;
        let need_warn = matches!(lv, "WARN" | "ERROR" | "FATAL");
        let need_trace = !self.opts.op_id.is_empty() || !self.opts.trace_id.is_empty();
        let lu_ms = lu.timestamp_millis();

        if let Some(slot) = self.last_by_comp_id.get_mut(&cp_id) {
            slot.ts_ms = lu_ms;
            slot.event = ev_id;
            slot.level = lv_id;
            slot.domain = dom_id;
            slot.source_scope = sc_id;
            slot.op_id.clear();
            slot.op_id.push_str(oid);
            slot.msg.clear();
            slot.msg.push_str(red_msg_cow.as_ref());
        } else {
            self.last_by_comp_id.insert(
                cp_id,
                LastCompSlot {
                    ts_ms: lu_ms,
                    event: ev_id,
                    level: lv_id,
                    domain: dom_id,
                    op_id: oid.to_owned(),
                    source_scope: sc_id,
                    msg: red_msg_cow.as_ref().to_owned(),
                },
            );
        }
        if !need_warn && !need_trace {
            return;
        }
        let sup_cnt = row.suppressed_count;
        let red_msg = red_msg_cow.into_owned();
        if need_trace && self.op_trace_list.len() < 40 {
            self.op_trace_list.push(super::types::OpTraceEntry {
                ts: lu.to_iso_millis_z().into_boxed_str(),
                source: src_name.to_owned().into_boxed_str(),
                level: lv.to_owned().into_boxed_str(),
                domain: dom.as_ref().to_owned().into_boxed_str(),
                component: cp.to_owned().into_boxed_str(),
                event: ev.to_owned().into_boxed_str(),
                op_id: oid.to_owned().into_boxed_str(),
                trace_id: (!tid.is_empty()).then(|| tid.to_owned().into_boxed_str()),
                parent_op_id: row
                    .parent_op_id
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_owned().into_boxed_str()),
                outcome: row
                    .outcome
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_owned().into_boxed_str()),
                duration_ms: row.duration_ms,
                suppressed_count: sup_cnt,
                source_scope: src_scope.to_owned().into_boxed_str(),
                message: analytics::truncate_chars(&red_msg, 240).into_boxed_str(),
            });
        }
        if need_warn {
            dc.warn_error += 1;
            let extra_sup = sup_cnt.unwrap_or(0);
            let msg_w = analytics::truncate_chars(&red_msg, 260).into_boxed_str();
            self.warn_err.push(WarnErrSlot {
                ts_ms: lu_ms,
                level: lv_id,
                domain: dom_id,
                component: cp_id,
                event: ev_id,
                op_id: oid.to_owned(),
                suppressed_count: sup_cnt,
                source_scope: sc_id,
                message: msg_w,
            });
            let lv_rank = match lv {
                "FATAL" => 4,
                "ERROR" => 3,
                "WARN" => 2,
                _ => 1,
            };
            let pre_sig_id = row.sig_id.filter(|s| !s.is_empty());
            let cluster_key = pre_sig_id
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| analytics::event_signature(cp, ev, &red_msg));
            let sig_id_val = pre_sig_id.map(Into::into).unwrap_or_else(|| {
                format!("{dom}-{}", analytics::sha1_hex8(&cluster_key)).into_boxed_str()
            });
            let cl = self
                .cluster_map
                .entry(cluster_key)
                .or_insert_with(|| ClusterAccum {
                    sig_id: sig_id_val,
                    domain: dom_id,
                    level: lv_id,
                    component: cp_id,
                    event: ev_id,
                    source_scope: sc_id,
                    level_rank: lv_rank,
                    count: 0,
                    suppressed_total: 0,
                    first_ts_ms: lu_ms,
                    last_ts_ms: lu_ms,
                    latest_op_id: oid.to_owned(),
                    op_ids: maint_core::FastHashSet::default(),
                    sample_msg: red_msg.clone(),
                    hint_cmd: row
                        .hint_cmd
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| analytics::domain_hint_cmd(&dom)),
                });
            cl.count += 1;
            cl.suppressed_total = cl.suppressed_total.saturating_add(extra_sup);
            if lv_rank >= cl.level_rank && matches!(lv, "ERROR" | "FATAL") {
                cl.level = lv_id;
                cl.level_rank = lv_rank;
            }
            if lu_ms < cl.first_ts_ms {
                cl.first_ts_ms = lu_ms;
            }
            if lu_ms >= cl.last_ts_ms {
                cl.last_ts_ms = lu_ms;
                cl.latest_op_id.clear();
                cl.latest_op_id.push_str(oid);
                cl.sample_msg = red_msg;
            }
            if !oid.is_empty() && !cl.op_ids.contains(oid) {
                cl.op_ids.insert(oid.to_owned());
            }
        }
    }

    // ALLOW_REASON: internal aggregator handoff summarizing ingested log tables into LogAnalyticsReport.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn finalize(
        self,
        _cfg: &maint_core::config::LoggingPolicy,
        _opts: &LogFilterOpts,
        _cutoff_utc: UtcTimestamp,
        _dm_filters: &maint_core::FastHashSet<String>,
        _log_dir: &std::path::Path,
        _s_idx_path: &std::path::Path,
        out_dir: &std::path::Path,
        main_dir: &std::path::Path,
        hours: i64,
    ) -> LogAnalyticsReport {
        let arena = &self.arena;
        let by_level: BTreeMap<String, usize> = self
            .by_level_id
            .into_iter()
            .map(|(id, c)| (arena.resolve(id).to_owned(), c))
            .collect();
        let by_comp: BTreeMap<String, usize> = self
            .by_comp_id
            .into_iter()
            .map(|(id, c)| (arena.resolve(id).to_owned(), c))
            .collect();
        let by_dom: BTreeMap<String, DomainCount> = self
            .by_dom_id
            .into_iter()
            .map(|(id, c)| (arena.resolve(id).to_owned(), c))
            .collect();
        let by_source_scope: BTreeMap<String, usize> = self
            .by_scope_id
            .into_iter()
            .map(|(id, c)| (arena.resolve(id).to_owned(), c))
            .collect();
        let last_by_comp: BTreeMap<String, LastByComponentEntry> = self
            .last_by_comp_id
            .into_iter()
            .map(|(id, s)| {
                let ts = UtcTimestamp::from_timestamp_millis(s.ts_ms)
                    .map(|dt| dt.to_iso_millis_z())
                    .unwrap_or_default();
                (
                    arena.resolve(id).to_owned(),
                    LastByComponentEntry {
                        ts,
                        event: arena.resolve(s.event).to_owned(),
                        level: arena.resolve(s.level).to_owned(),
                        domain: arena.resolve(s.domain).to_owned(),
                        op_id: s.op_id,
                        source_scope: arena.resolve(s.source_scope).to_owned(),
                        msg: s.msg,
                    },
                )
            })
            .collect();
        let fmt_ts_ms = |ms: i64| -> Box<str> {
            UtcTimestamp::from_timestamp_millis(ms)
                .map(|dt| dt.to_iso_millis_z().into_boxed_str())
                .unwrap_or_default()
        };
        let latest_warn_errs: Vec<RecentWarnErr> = self
            .warn_err
            .into_vec_rev()
            .into_iter()
            .map(|w| RecentWarnErr {
                ts: fmt_ts_ms(w.ts_ms),
                level: arena.resolve(w.level).into(),
                domain: arena.resolve(w.domain).into(),
                component: arena.resolve(w.component).into(),
                event: arena.resolve(w.event).into(),
                op_id: w.op_id.into_boxed_str(),
                suppressed_count: w.suppressed_count,
                source_scope: arena.resolve(w.source_scope).into(),
                message: w.message,
            })
            .collect();
        let uniq_clusters_count = self.cluster_map.len();
        let mut sorted_clusters: Vec<_> = self.cluster_map.into_values().collect();
        sorted_clusters.sort_unstable_by(|a, b| {
            b.level_rank
                .cmp(&a.level_rank)
                .then_with(|| b.last_ts_ms.cmp(&a.last_ts_ms))
        });
        let clusters: Vec<LogCluster> = sorted_clusters
            .into_iter()
            .take(15)
            .map(|c| LogCluster {
                sig_id: c.sig_id,
                domain: arena.resolve(c.domain).into(),
                level: arena.resolve(c.level).into(),
                component: arena.resolve(c.component).into(),
                event: arena.resolve(c.event).into(),
                count: c.count,
                suppressed_total: c.suppressed_total,
                first_ts: fmt_ts_ms(c.first_ts_ms),
                last_ts: fmt_ts_ms(c.last_ts_ms),
                latest_op_id: c.latest_op_id.into_boxed_str(),
                op_count: c.op_ids.len(),
                sample_msg: c.sample_msg.into_boxed_str(),
                hint_cmd: c.hint_cmd.into_boxed_str(),
                source_scope: arena.resolve(c.source_scope).into(),
            })
            .collect();

        let err_cnt = by_level.get("ERROR").copied().unwrap_or(0)
            + by_level.get("FATAL").copied().unwrap_or(0);
        let wrn_cnt = *by_level.get("WARN").unwrap_or(&0);
        let log_health = analytics::build_log_health_snapshot(Some(out_dir), main_dir);
        let (verdict, triage_reason) = if err_cnt > 0 {
            ("ERROR_ACTIVE", "core_error")
        } else if wrn_cnt > 0 {
            ("WARN_ACTIVE", "core_warn")
        } else {
            ("CLEAN", "clean")
        };
        let top_next = clusters
            .first()
            .map(|c| c.hint_cmd.to_string())
            .unwrap_or_else(|| {
                format!(
                    "{} audit --scope Quick --no-wsl --agent-summary",
                    maint_core::discovery::maint_exe_display()
                )
            });

        LogAnalyticsReport {
            schema: 4,
            schema_version: env!("CARGO_PKG_VERSION").to_owned(),
            contract: "tz=UTC-ISO8601; units=GiB/MiB/ms/%/C; warnErrorClusters=signature-deduped; correlations=traceId+opId+15mWindow".to_owned(),
            window_hours: hours,
            triage_verdict: verdict.to_owned(),
            triage_reason: triage_reason.to_owned(),
            total_matched_events: self.matched_lines,
            by_level,
            by_component: by_comp,
            by_domain: by_dom,
            by_source_scope,
            warn_error_count: wrn_cnt + err_cnt,
            unique_clusters_count: uniq_clusters_count,
            warn_error_clusters: clusters,
            recent_warn_errors: latest_warn_errs,
            correlated_spikes: Vec::new(),
            external_anomalies: Vec::new(),
            op_trace: self.op_trace_list,
            last_by_component: last_by_comp,
            recent_incidents: Vec::new(),
            log_health,
            top_next_cmd: top_next,
        }
    }
}
