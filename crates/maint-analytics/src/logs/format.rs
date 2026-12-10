use super::types::LogAnalyticsReport;
use maint_core::truncate_chars_ellipsis;
use serde_json::{json, Map, Value};

pub fn format_logs_agent_summary_value(an: &LogAnalyticsReport, op_id: &str) -> Value {
    let mut dom_summary = Map::new();
    for (k, v) in &an.by_domain {
        if v.warn_error > 0 {
            dom_summary.insert(
                k.clone(),
                Value::String(format!("{}/{}", v.warn_error, v.total)),
            );
        }
    }
    let mut clusters: Vec<Value> = an
        .warn_error_clusters
        .iter()
        .take(6)
        .map(|c| {
            let f_hms = c.first_ts.get(11..19).unwrap_or(&c.first_ts);
            let l_hms = c.last_ts.get(11..19).unwrap_or(&c.last_ts);
            let span = if f_hms == l_hms {
                f_hms.to_owned()
            } else {
                format!("{f_hms}..{l_hms}")
            };
            let mut m = Map::new();
            m.insert("id".to_owned(), json!(c.sig_id));
            m.insert("dom".to_owned(), json!(c.domain));
            m.insert("lvl".to_owned(), json!(c.level));
            m.insert("cnt".to_owned(), json!(c.count));
            if c.suppressed_total > 0 {
                m.insert("sup".to_owned(), json!(c.suppressed_total));
            }
            m.insert("span".to_owned(), json!(span));
            if !c.latest_op_id.is_empty() {
                m.insert("op".to_owned(), json!(c.latest_op_id));
            }
            m.insert(
                "msg".to_owned(),
                json!(truncate_chars_ellipsis(&c.sample_msg, 180)),
            );
            if !c.hint_cmd.is_empty() && c.hint_cmd != an.top_next_cmd {
                m.insert("next".to_owned(), json!(c.hint_cmd));
            }
            Value::Object(m)
        })
        .collect();
    let mut ext_anoms: Vec<Value> = an
        .external_anomalies
        .iter()
        .take(4)
        .map(|ea| {
            json!({
                "orig": ea.origin,
                "dom": ea.domain,
                "cnt": ea.count,
                "ts": ea.last_ts,
                "msg": truncate_chars_ellipsis(&ea.sample, 160),
            })
        })
        .collect();
    let mut spikes: Vec<Value> = an
        .correlated_spikes
        .iter()
        .take(4)
        .map(|sp| {
            json!({
                "ts": sp.ts,
                "trig": sp.triggers.join(","),
                "memGb": sp.mem_used_gb,
                "comP": sp.commit_pct,
                "rtOk": sp.rt_ok,
                "cpuP": sp.cpu_pct,
                "gpuC": sp.gpu_temp_c,
                "dLat": sp.disk_lat_ms,
            })
        })
        .collect();
    let mut incidents: Vec<Value> = an
        .recent_incidents
        .iter()
        .take(4)
        .map(|inc| {
            json!({
                "day": inc.day,
                "orig": inc.origin,
                "raw": inc.hits_raw,
                "uniq": inc.hits_unique,
                "file": inc.bundle_file,
            })
        })
        .collect();

    let build_val = |cl: &[Value], ea: &[Value], sp: &[Value], inc: &[Value]| -> Value {
        let mut root = Map::new();
        root.insert("v".to_owned(), json!(an.schema_version));
        root.insert("hours".to_owned(), json!(an.window_hours));
        root.insert("verdict".to_owned(), json!(an.triage_verdict));
        root.insert("events".to_owned(), json!(an.total_matched_events));
        root.insert("warnErr".to_owned(), json!(an.warn_error_count));
        root.insert("uniqClust".to_owned(), json!(an.unique_clusters_count));
        if !dom_summary.is_empty() {
            root.insert("byDomWarn".to_owned(), Value::Object(dom_summary.clone()));
        }
        if an.by_source_scope.values().any(|&v| v > 0) {
            root.insert("byScope".to_owned(), json!(an.by_source_scope));
        }
        if !cl.is_empty() {
            root.insert("clusters".to_owned(), Value::Array(cl.to_vec()));
        }
        if !ea.is_empty() {
            root.insert("extAnoms".to_owned(), Value::Array(ea.to_vec()));
        }
        if !sp.is_empty() {
            root.insert("spikes".to_owned(), Value::Array(sp.to_vec()));
        }
        if !inc.is_empty() {
            root.insert("incidents".to_owned(), Value::Array(inc.to_vec()));
        }
        if an.log_health.budget_used_pct >= 80.0 || an.log_health.pending_compress_files > 0 {
            root.insert(
                "logHealth".to_owned(),
                json!({
                    "mb": an.log_health.total_storage_mb,
                    "pct": an.log_health.budget_used_pct,
                    "pending": an.log_health.pending_compress_files,
                }),
            );
        }
        root.insert("nextCmd".to_owned(), json!(an.top_next_cmd));
        if !op_id.is_empty() || !an.op_trace.is_empty() {
            if !op_id.is_empty() {
                root.insert("opId".to_owned(), json!(op_id));
            }
            let tr: Vec<String> = an
                .op_trace
                .iter()
                .take(25)
                .map(|t| {
                    let hms = t.ts.get(11..19).unwrap_or(&t.ts);
                    let dur_part = t.duration_ms.map(|d| format!(" {d}ms")).unwrap_or_default();
                    let sup_part = t
                        .suppressed_count
                        .filter(|&s| s > 0)
                        .map(|s| format!(" sup={s}"))
                        .unwrap_or_default();
                    format!(
                        "{hms} [{}|{}]{dur_part}{sup_part} {}",
                        t.level,
                        t.component,
                        truncate_chars_ellipsis(&t.message, 150)
                    )
                })
                .collect();
            root.insert("opTrace".to_owned(), json!(tr));
        }
        Value::Object(root)
    };

    let mut out_val = build_val(&clusters, &ext_anoms, &spikes, &incidents);
    if op_id.is_empty() && serde_json::to_string(&out_val).is_ok_and(|s| s.chars().count() > 4300) {
        ext_anoms.truncate(2);
        spikes.truncate(3);
        incidents.truncate(3);
        clusters.truncate(5);
        out_val = build_val(&clusters, &ext_anoms, &spikes, &incidents);
    }
    out_val
}

/// Compact JSON summary matching `Get-MaintLogs.ps1 -AgentSummary` (under 4300 chars when unfiltered by OpId).
#[must_use]
pub fn format_logs_agent_summary(an: &LogAnalyticsReport, op_id: &str) -> String {
    serde_json::to_string(&format_logs_agent_summary_value(an, op_id)).unwrap_or_default()
}

/// Human-readable Markdown report matching `Get-MaintLogs.ps1` default output.
#[must_use]
pub fn format_logs_markdown(an: &LogAnalyticsReport, op_id: &str) -> String {
    let mut lines = Vec::new();
    let warn_c = an.by_level.get("WARN").copied().unwrap_or(0);
    let err_c = an.by_level.get("ERROR").copied().unwrap_or(0);
    lines.push(format!(
        "# Maint 结构化日志排查报告 (v{} · 最近 {}h · UTC)",
        an.schema_version, an.window_hours
    ));
    lines.push(format!(
        "- **状态裁决**：**{}** ｜ 匹配事件：{} ｜ WARN={} ｜ ERROR={} ｜ 去重告警簇=**{}** ｜ 外部异常={}",
        an.triage_verdict,
        an.total_matched_events,
        warn_c,
        err_c,
        an.unique_clusters_count,
        an.external_anomalies.len()
    ));
    if !an.by_domain.is_empty() {
        let d_txt: Vec<String> = an
            .by_domain
            .iter()
            .map(|(k, v)| format!("{k}:{}/{}", v.warn_error, v.total))
            .collect();
        lines.push(format!(
            "- **领域分布 (warnErr/total)**：{}",
            d_txt.join(", ")
        ));
    }
    if !an.warn_error_clusters.is_empty() {
        lines.push(format!(
            "## 去重告警簇 Top {}",
            an.warn_error_clusters.len()
        ));
        for cl in &an.warn_error_clusters {
            lines.push(format!(
                "- **[{}|{}|{}]** x{} ({} .. {}, op={}): {}",
                cl.level,
                cl.domain,
                cl.sig_id,
                cl.count,
                cl.first_ts,
                cl.last_ts,
                cl.latest_op_id,
                cl.sample_msg
            ));
            lines.push(format!("  - 下一步：`{}`", cl.hint_cmd));
        }
    }
    if !an.external_anomalies.is_empty() {
        lines.push(format!(
            "## 外部只读源异常 ({})",
            an.external_anomalies.len()
        ));
        for ea in &an.external_anomalies {
            lines.push(format!(
                "- [{}|{}] x{} ({}): {}",
                ea.origin, ea.domain, ea.count, ea.last_ts, ea.sample
            ));
        }
    }
    if !an.correlated_spikes.is_empty() {
        lines.push(format!(
            "## 关联硬件突刺现场 (Top {})",
            an.correlated_spikes.len()
        ));
        for sp in &an.correlated_spikes {
            lines.push(format!(
                "- [{} | {}] MEM={}GB(Commit={}%,rtOk={}) CPU={}% GPU={}C DiskLat={}ms",
                sp.ts,
                sp.triggers.join(","),
                sp.mem_used_gb.unwrap_or(0.0),
                sp.commit_pct.unwrap_or(0.0),
                sp.rt_ok.unwrap_or(false),
                sp.cpu_pct.unwrap_or(0.0),
                sp.gpu_temp_c.unwrap_or(0.0),
                sp.disk_lat_ms.unwrap_or(0.0)
            ));
        }
    }
    if !op_id.is_empty() && !an.op_trace.is_empty() {
        lines.push(format!("## OpId 全链路追踪 ({op_id})"));
        for tr in &an.op_trace {
            lines.push(format!(
                "- {} [{}|{}|{}] {}",
                tr.ts, tr.level, tr.component, tr.event, tr.message
            ));
        }
    }
    if !an.recent_incidents.is_empty() {
        lines.push("## 事故提纯包索引".to_owned());
        for inc in &an.recent_incidents {
            lines.push(format!(
                "- [{}|{}] raw={} -> unique={} | `{}` :: {}",
                inc.day,
                inc.origin,
                inc.hits_raw,
                inc.hits_unique,
                inc.bundle_file,
                inc.top_signature
            ));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::types::{DomainCount, LogCluster};
    use std::collections::BTreeMap;

    #[test]
    fn agent_summary_omits_empty_sections_and_dedups_equal_hms_span() {
        let mut by_dom = BTreeMap::new();
        by_dom.insert(
            "NET".to_owned(),
            DomainCount {
                total: 10,
                warn_error: 2,
            },
        );
        by_dom.insert(
            "OTHER".to_owned(),
            DomainCount {
                total: 5,
                warn_error: 0,
            },
        );
        let rep = LogAnalyticsReport {
            schema: 2,
            schema_version: "4.0".to_owned(),
            contract: "utc".to_owned(),
            window_hours: 24,
            triage_verdict: "WARN_ACTIVE".to_owned(),
            total_matched_events: 15,
            by_level: BTreeMap::new(),
            by_component: BTreeMap::new(),
            by_domain: by_dom,
            warn_error_count: 2,
            unique_clusters_count: 1,
            warn_error_clusters: vec![LogCluster {
                sig_id: "NET-1234abcd".to_owned(),
                domain: "NET".to_owned(),
                level: "WARN".to_owned(),
                component: "maintd-user".to_owned(),
                event: "tz_flap_circuit_open".to_owned(),
                count: 2,
                suppressed_total: 0,
                first_ts: "2026-12-05T10:00:01.000Z".to_owned(),
                last_ts: "2026-12-05T10:00:01.500Z".to_owned(),
                latest_op_id: "usr-1".to_owned(),
                op_count: 1,
                sample_msg: "circuit breaker open".to_owned(),
                hint_cmd: "maint audit --scope Network".to_owned(),
                source_scope: "core".to_owned(),
            }],
            recent_warn_errors: Vec::new(),
            correlated_spikes: Vec::new(),
            external_anomalies: Vec::new(),
            op_trace: Vec::new(),
            last_by_component: BTreeMap::new(),
            recent_incidents: Vec::new(),
            by_source_scope: BTreeMap::new(),
            log_health: Default::default(),
            top_next_cmd: "maint audit --scope Network".to_owned(),
        };
        let v = format_logs_agent_summary_value(&rep, "");
        assert!(v.get("extAnoms").is_none());
        assert!(v.get("spikes").is_none());
        assert!(v.get("incidents").is_none());
        assert_eq!(
            v.pointer("/clusters/0/span").and_then(Value::as_str),
            Some("10:00:01")
        );
        assert!(v.pointer("/byDomWarn/OTHER").is_none());
        assert_eq!(
            v.pointer("/byDomWarn/NET").and_then(Value::as_str),
            Some("2/10")
        );
    }
}
