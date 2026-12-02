use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
pub use maint_core::math::round_n;
use serde_json::Value;

/// Linear-interpolated quantile matching `Get-MaintQuantile` using O(N) Quickselect.
#[must_use]
pub fn quantile(values: &[f64], q: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut buf = values.to_vec();
    if buf.len() == 1 {
        return Some(round_n(buf[0], 2));
    }
    let clamped = q.clamp(0.0, 1.0);
    let pos = (buf.len() - 1) as f64 * clamped;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    let (_, lo_ref, right) = buf.select_nth_unstable_by(lo, f64::total_cmp);
    let lo_val = *lo_ref;
    if lo == hi {
        return Some(round_n(lo_val, 2));
    }
    let hi_val = right
        .iter()
        .copied()
        .min_by(f64::total_cmp)
        .unwrap_or(lo_val);
    let frac = pos - lo as f64;
    let interp = lo_val + frac * (hi_val - lo_val);
    Some(round_n(interp, 2))
}

/// Fixed-width block bar chart matching `Format-MaintAsciiBar`.
#[must_use]
pub fn ascii_bar(value: f64, max_value: f64, width: usize) -> String {
    if max_value <= 0.0 || value <= 0.0 {
        return "·".repeat(width);
    }
    let mut fill = ((value / max_value) * width as f64).round() as usize;
    if fill < 1 {
        fill = 1;
    }
    if fill > width {
        fill = width;
    }
    format!("{}{}", "█".repeat(fill), "·".repeat(width - fill))
}

pub struct AsciiLineChartOpts<'a> {
    pub title: &'a str,
    pub labels: &'a [String],
    pub values: &'a [f64],
    pub unit: &'a str,
    pub min_val: f64,
    pub threshold_val: Option<f64>,
    pub threshold_label: &'a str,
    pub height: usize,
}

fn pad_center_mark(ch: char, width: usize) -> String {
    let left = width.div_ceil(2);
    let pad_left = left.saturating_sub(1);
    let pad_right = width.saturating_sub(pad_left + 1);
    let mut out = String::with_capacity(width + 3);
    for _ in 0..pad_left {
        out.push(' ');
    }
    out.push(ch);
    for _ in 0..pad_right {
        out.push(' ');
    }
    out
}

/// Render fixed-height monospace ASCII line chart matching `Format-MaintAsciiLineChart`.
#[must_use]
pub fn ascii_line_chart(opts: &AsciiLineChartOpts<'_>) -> Vec<String> {
    let mut lines = Vec::new();
    let n = opts.values.len().min(opts.labels.len());
    if n == 0 {
        lines.push(format!("{} : (暂无数据)", opts.title));
        return lines;
    }
    let mut max_v = opts.values[..n]
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);
    if let Some(tv) = opts.threshold_val {
        if tv >= 0.0 && tv > max_v {
            max_v = tv;
        }
    }
    if max_v <= opts.min_val {
        max_v = opts.min_val + 1.0;
    }
    let span = max_v - opts.min_val;
    let col_w = if n <= 12 {
        6
    } else if n <= 18 {
        4
    } else {
        3
    };
    let h = opts.height.max(2);
    lines.push(opts.title.to_owned());

    let thresh_row: Option<usize> = opts.threshold_val.and_then(|tv| {
        if tv >= opts.min_val {
            Some((((tv - opts.min_val) / span) * (h - 1) as f64).round() as usize)
        } else {
            None
        }
    });

    for r in (0..h).rev() {
        let tick_v = opts.min_val + (span * r as f64 / (h - 1).max(1) as f64);
        let mut row_s = format!("{tick_v:6.1} {} │", opts.unit);
        for &raw_v in &opts.values[..n] {
            let clamped = raw_v.clamp(opts.min_val, max_v);
            let v_row = (((clamped - opts.min_val) / span) * (h - 1) as f64).round() as usize;
            if v_row == r {
                row_s.push_str(&pad_center_mark('●', col_w));
            } else if v_row > r {
                row_s.push_str(&pad_center_mark('│', col_w));
            } else if thresh_row == Some(r) {
                row_s.push_str(&"─".repeat(col_w));
            } else {
                row_s.push_str(&" ".repeat(col_w));
            }
        }
        if thresh_row == Some(r) && !opts.threshold_label.is_empty() {
            if let Some(tv) = opts.threshold_val {
                row_s.push_str(&format!(
                    "  <-- {} ({tv}{})",
                    opts.threshold_label, opts.unit
                ));
            }
        }
        lines.push(row_s);
    }

    let pad_len = 6 + 1 + opts.unit.len() + 1;
    lines.push(format!("{}└{}", " ".repeat(pad_len), "─".repeat(n * col_w)));
    let mut x_line = " ".repeat(pad_len + 1);
    for lbl in &opts.labels[..n] {
        let mut slice: String = if lbl.chars().count() >= 5 {
            lbl.chars()
                .rev()
                .take(5)
                .collect::<String>()
                .chars()
                .rev()
                .collect()
        } else {
            lbl.clone()
        };
        if col_w < 5 && slice.chars().count() > col_w {
            let skip = slice.chars().count() - col_w;
            slice = slice.chars().skip(skip).collect();
        }
        let s_len = slice.chars().count();
        x_line.push_str(&slice);
        if s_len < col_w {
            x_line.push_str(&" ".repeat(col_w - s_len));
        }
    }
    lines.push(x_line);
    lines
}

/// Format integer with ASCII thousands separators (`1,234,567`).
#[must_use]
pub fn fmt_commas_u64(n: u64) -> String {
    let s = n.to_string();
    let len = s.len();
    if len <= 3 {
        return s;
    }
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Format signed currency `$1,234.56` without external locale crate.
#[must_use]
pub fn fmt_commas_usd(val: f64) -> String {
    let neg = val < 0.0;
    let abs_s = format!("{:.2}", val.abs());
    let (int_p, frac_p) = abs_s.split_once('.').unwrap_or((&abs_s, "00"));
    let int_val = int_p.parse::<u64>().unwrap_or(0);
    let prefix = if neg { "-" } else { "" };
    format!("{prefix}{}.{frac_p}", fmt_commas_u64(int_val))
}

#[must_use]
pub fn val_f64(v: &Value, key: &str) -> Option<f64> {
    v.get(key).and_then(|x| match x {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    })
}

#[must_use]
pub fn val_i64(v: &Value, key: &str) -> Option<i64> {
    v.get(key).and_then(|x| match x {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    })
}

#[must_use]
pub fn val_bool(v: &Value, key: &str) -> Option<bool> {
    v.get(key).and_then(Value::as_bool)
}

#[must_use]
pub fn val_str(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(ToOwned::to_owned)
}

#[must_use]
pub fn val_str_arr(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Flexible UTC timestamp parser handling `.NET DateTime` quirks and plain ISO dates.
#[must_use]
pub fn parse_utc_flex(raw: &str) -> Option<DateTime<Utc>> {
    if let Some(dt) = maint_core::logging::parse_utc_datetime(raw) {
        return Some(dt);
    }
    let s = raw.trim();
    if let Some(stripped) = s.strip_suffix('Z') {
        if let Some((head, frac)) = stripped.split_once('.') {
            let truncated: String = frac.chars().take(9).collect();
            let cand = format!("{head}.{truncated}");
            if let Ok(naive) = NaiveDateTime::parse_from_str(&cand, "%Y-%m-%dT%H:%M:%S%.f") {
                return Some(Utc.from_utc_datetime(&naive));
            }
        }
    }
    None
}

#[must_use]
pub fn filetime_to_utc(ft: u64) -> DateTime<Utc> {
    // Windows FILETIME epoch: 1601-01-01; Unix epoch delta: 11644473600s
    const WINDOWS_UNIX_DELTA_SECS: i64 = 11_644_473_600;
    let total_secs = (ft / 10_000_000) as i64;
    let sub_nanos = ((ft % 10_000_000) * 100) as u32;
    let unix_secs = total_secs.saturating_sub(WINDOWS_UNIX_DELTA_SECS);
    Utc.timestamp_opt(unix_secs, sub_nanos)
        .single()
        .unwrap_or_else(Utc::now)
}

#[cfg(test)]
mod tests {
    use super::quantile;

    #[test]
    fn quickselect_quantile_handles_empty_singleton_even_odd_and_clamping() {
        assert_eq!(quantile(&[], 0.5), None);
        assert_eq!(quantile(&[42.0], 0.95), Some(42.0));
        let pair = [10.0, 20.0];
        assert!(quantile(&pair, 0.0).is_some_and(|v| (v - 10.0).abs() < 1e-9));
        assert!(quantile(&pair, 1.0).is_some_and(|v| (v - 20.0).abs() < 1e-9));
        assert!(quantile(&pair, 0.5).is_some_and(|v| (v - 15.0).abs() < 1e-9));
        let odd = [50.0, 10.0, 40.0, 20.0, 30.0];
        assert!(quantile(&odd, 0.5).is_some_and(|v| (v - 30.0).abs() < 1e-9));
        assert!(quantile(&odd, 1.5).is_some_and(|v| (v - 50.0).abs() < 1e-9));
        assert!(quantile(&odd, -0.5).is_some_and(|v| (v - 10.0).abs() < 1e-9));
    }
}
