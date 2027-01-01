//! Paired alternating A/B QEMU benchmark engine and `os-obs bench-ab` CLI contract tests.
//!
//! Covers:
//! - Strict `(A,B), (B,A), (A,B), (B,A)` execution schedule canceling linear thermal drift
//! - Robust median + MAD calculation and noise-floor (`2 * max(mad_a, mad_b)`) verdict rules
//! - Failure gating (`any_failed` or non-zero `audit_exit_code` forces `AbVerdict::Regressed`)
//! - Strict RFC 8259 JSON validity & escaping of `PairedAbRunSummary::to_json()`
//! - End-to-end `os-obs bench-ab` CLI offline mode (exit `0` pass vs exit `10` regressed vs `2` error)

use std::cell::{Cell, RefCell};
use std::io;
use std::process::Command;

use os_obs::runtime::bench_ab::{
    AbSampleMetrics, AbVerdict, EXIT_AB_REGRESSED, PairOrder, PairedAbSample, PairedAbStats,
    classify_ab_verdict, compute_ab_stats, parse_u64_csv, run_alternating_ab,
    run_alternating_metrics_ab, summarize_ab_pairs, summarize_offline_samples,
};

fn check(cond: bool, msg: &str) -> io::Result<()> {
    if cond {
        Ok(())
    } else {
        Err(io::Error::other(msg))
    }
}

// ---------------------------------------------------------------------------
// Minimal strict RFC 8259 JSON validator (zero external dependencies)
// ---------------------------------------------------------------------------

struct JsonValidator<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonValidator<'a> {
    fn validate(src: &'a str) -> Result<(), String> {
        let mut p = Self {
            bytes: src.as_bytes(),
            pos: 0,
        };
        p.skip_ws();
        p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing bytes at offset {}", p.pos));
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<(), String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string(),
            Some(b't') => self.expect_lit(b"true"),
            Some(b'f') => self.expect_lit(b"false"),
            Some(b'n') => self.expect_lit(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            other => Err(format!("unexpected byte {other:?} at {}", self.pos)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("expected literal at {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<(), String> {
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at {}", self.pos));
            }
            self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            self.parse_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                other => {
                    return Err(format!(
                        "expected ',' or '}}' got {other:?} at {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<(), String> {
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.parse_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                other => return Err(format!("expected ',' or ']' got {other:?} at {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<(), String> {
        self.pos += 1;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(()),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape".to_owned());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    if !matches!(esc, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                        return Err(format!("unsupported escape \\{}", esc as char));
                    }
                }
                0x00..=0x1F => return Err(format!("unescaped control byte 0x{b:02x}")),
                _ => {}
            }
        }
        Err("unterminated string".to_owned())
    }

    fn parse_number(&mut self) -> Result<(), String> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("missing integer digits at {}", self.pos));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(format!("missing fraction digits at {}", self.pos));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Alternating thermal-drift cancellation contracts
// ---------------------------------------------------------------------------

#[test]
fn alternating_order_strictly_cancels_linear_thermal_drift() -> io::Result<()> {
    let step = Cell::new(0u64);
    let order_log: RefCell<Vec<(&'static str, usize)>> = RefCell::new(Vec::new());
    let drift_per_step = 20u64;
    let base_ms = 1_000u64;

    let stats = run_alternating_ab(
        4,
        |idx| {
            order_log.borrow_mut().push(("A", idx));
            let s = step.get();
            step.set(s + 1);
            Ok(base_ms + s * drift_per_step)
        },
        |idx| {
            order_log.borrow_mut().push(("B", idx));
            let s = step.get();
            step.set(s + 1);
            Ok(base_ms + s * drift_per_step)
        },
    )?;

    check(
        order_log.borrow().as_slice()
            == [
                ("A", 0),
                ("B", 0),
                ("B", 1),
                ("A", 1),
                ("A", 2),
                ("B", 2),
                ("B", 3),
                ("A", 3),
            ],
        "expected strict (A,B), (B,A), (A,B), (B,A) execution order",
    )?;
    check(stats.samples == 4, "expected 4 paired samples")?;
    check(
        stats.median_a_ms == 1_070,
        "median_a_ms drift cancel mismatch",
    )?;
    check(
        stats.median_b_ms == 1_070,
        "median_b_ms drift cancel mismatch",
    )?;
    check(stats.mad_a_ms == 40 && stats.mad_b_ms == 40, "MAD mismatch")?;
    check(stats.delta_pct.abs() < 0.001, "expected near-0% delta")?;

    // Also verify run_alternating_metrics_ab preserves true speedup under linear drift.
    let step2 = Cell::new(0u64);
    let metrics_order: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let summary = run_alternating_metrics_ab(
        "mode-1",
        Some(1),
        4,
        5.0,
        |_| {
            metrics_order.borrow_mut().push("A");
            let s = step2.get();
            step2.set(s + 1);
            AbSampleMetrics {
                elapsed_ms: 1_000 + s * drift_per_step,
                gos1_frames: 240,
                audit_exit_code: 0,
                passed: true,
            }
        },
        |_| {
            metrics_order.borrow_mut().push("B");
            let s = step2.get();
            step2.set(s + 1);
            AbSampleMetrics {
                elapsed_ms: 850 + s * drift_per_step,
                gos1_frames: 242,
                audit_exit_code: 0,
                passed: true,
            }
        },
    );

    check(
        metrics_order.borrow().as_slice() == ["A", "B", "B", "A", "A", "B", "B", "A"],
        "metrics runner alternating sequence mismatch",
    )?;
    check(
        summary.schedule == ["A,B", "B,A", "A,B", "B,A"],
        "schedule vector mismatch",
    )?;
    check(
        summary.duration_stats.median_a_ms == 1_070 && summary.duration_stats.median_b_ms == 920,
        "true -150ms speedup must survive +20ms/step linear drift",
    )?;
    check(summary.median_gos1_frames_a == 240, "median_gos1_frames_a")?;
    check(summary.median_gos1_frames_b == 242, "median_gos1_frames_b")?;
    check(
        summary.verdict == AbVerdict::Improved,
        "expected Improved verdict under clear speedup",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Median + MAD and verdict classification contracts
// ---------------------------------------------------------------------------

#[test]
fn median_mad_and_verdict_classification_cover_all_branches() {
    // Improved: -10% with tight MAD (noise_floor = 4ms << 100ms diff).
    let improved = compute_ab_stats(&[1000, 1002, 998], &[900, 902, 898]);
    assert_eq!(improved.median_a_ms, 1000);
    assert_eq!(improved.median_b_ms, 900);
    assert_eq!(improved.mad_a_ms, 2);
    assert_eq!(improved.mad_b_ms, 2);
    assert_eq!(improved.noise_floor_ms(), 4);
    assert_eq!(
        classify_ab_verdict(&improved, 3.0, false),
        AbVerdict::Improved
    );
    assert_eq!(AbVerdict::Improved.exit_code(), 0);

    // WithinTolerance: +1.0% inside +/-3.0% tolerance.
    let within = compute_ab_stats(&[1000, 1002, 998], &[1010, 1012, 1008]);
    assert_eq!(
        classify_ab_verdict(&within, 3.0, false),
        AbVerdict::WithinTolerance
    );
    assert_eq!(AbVerdict::WithinTolerance.exit_code(), 0);

    // Regressed: +10% with tight MAD (noise_floor = 4ms << 100ms diff).
    let regressed = compute_ab_stats(&[1000, 1002, 998], &[1100, 1102, 1098]);
    assert_eq!(
        classify_ab_verdict(&regressed, 3.0, false),
        AbVerdict::Regressed
    );
    assert_eq!(AbVerdict::Regressed.exit_code(), EXIT_AB_REGRESSED);

    // Inconclusive (positive delta): +6% exceeds 3% tol, but MAD=100 -> noise_floor=200 >= 60.
    let noisy_slow = compute_ab_stats(&[900, 1000, 1100], &[960, 1060, 1160]);
    assert_eq!(noisy_slow.mad_a_ms, 100);
    assert_eq!(noisy_slow.noise_floor_ms(), 200);
    assert_eq!(
        classify_ab_verdict(&noisy_slow, 3.0, false),
        AbVerdict::Inconclusive
    );
    assert_eq!(AbVerdict::Inconclusive.exit_code(), 0);

    // Inconclusive (negative delta): apparent -6% speedup obscured by MAD=100 noise floor.
    let noisy_fast = compute_ab_stats(&[900, 1000, 1100], &[840, 940, 1040]);
    assert_eq!(
        classify_ab_verdict(&noisy_fast, 3.0, false),
        AbVerdict::Inconclusive
    );

    // Exact boundary: abs_diff == noise_floor_ms -> Inconclusive; +1ms breaks out -> Regressed.
    let on_floor = PairedAbStats {
        samples: 3,
        median_a_ms: 100,
        median_b_ms: 106,
        mad_a_ms: 3,
        mad_b_ms: 2,
        delta_pct: 6.0,
    };
    assert_eq!(
        classify_ab_verdict(&on_floor, 5.0, false),
        AbVerdict::Inconclusive
    );

    let above_floor = PairedAbStats {
        median_b_ms: 107,
        delta_pct: 7.0,
        ..on_floor
    };
    assert_eq!(
        classify_ab_verdict(&above_floor, 5.0, false),
        AbVerdict::Regressed
    );

    // Empty samples must never masquerade as passing WithinTolerance.
    let empty = compute_ab_stats(&[], &[]);
    assert_eq!(
        classify_ab_verdict(&empty, 5.0, false),
        AbVerdict::Inconclusive
    );
}

#[test]
fn any_failed_or_nonzero_audit_forces_regressed() {
    let faster = compute_ab_stats(&[1000, 1000, 1000], &[700, 700, 700]);
    assert_eq!(
        classify_ab_verdict(&faster, 5.0, true),
        AbVerdict::Regressed
    );

    // `passed == false` forces Regressed even when latency improved by 20%.
    let pairs_fail_flag = vec![
        PairedAbSample {
            pair_index: 0,
            order: PairOrder::AB,
            sample_a: AbSampleMetrics {
                elapsed_ms: 1000,
                gos1_frames: 100,
                audit_exit_code: 0,
                passed: true,
            },
            sample_b: AbSampleMetrics {
                elapsed_ms: 800,
                gos1_frames: 100,
                audit_exit_code: 0,
                passed: false,
            },
        },
        PairedAbSample {
            pair_index: 1,
            order: PairOrder::BA,
            sample_a: AbSampleMetrics {
                elapsed_ms: 1000,
                gos1_frames: 100,
                audit_exit_code: 0,
                passed: true,
            },
            sample_b: AbSampleMetrics {
                elapsed_ms: 800,
                gos1_frames: 100,
                audit_exit_code: 0,
                passed: true,
            },
        },
    ];
    let sum_flag = summarize_ab_pairs("fail-flag", Some(7), pairs_fail_flag, 5.0);
    assert_eq!(sum_flag.failed_a, 0);
    assert_eq!(sum_flag.failed_b, 1);
    assert_eq!(sum_flag.verdict, AbVerdict::Regressed);

    // Non-zero `audit_exit_code` with `passed == true` must also force Regressed.
    let pairs_audit_err = vec![PairedAbSample {
        pair_index: 0,
        order: PairOrder::AB,
        sample_a: AbSampleMetrics {
            elapsed_ms: 1000,
            gos1_frames: 120,
            audit_exit_code: 10,
            passed: true,
        },
        sample_b: AbSampleMetrics {
            elapsed_ms: 900,
            gos1_frames: 120,
            audit_exit_code: 0,
            passed: true,
        },
    }];
    let sum_audit = summarize_ab_pairs("audit-err", Some(15), pairs_audit_err, 5.0);
    assert_eq!(sum_audit.failed_a, 1);
    assert_eq!(sum_audit.failed_b, 0);
    assert_eq!(sum_audit.verdict, AbVerdict::Regressed);
}

// ---------------------------------------------------------------------------
// JSON serialization and CSV parsing contracts
// ---------------------------------------------------------------------------

#[test]
fn summary_to_json_is_valid_rfc8259_and_escapes_special_chars() -> io::Result<()> {
    let summary = summarize_offline_samples(
        "bench \"quoted\"\\path\nline",
        &[100, 102, 98, 100],
        &[90, 92, 88, 90],
        3.0,
    );
    let json = summary.to_json();
    JsonValidator::validate(&json).map_err(io::Error::other)?;

    for needle in [
        "\"label\": \"bench \\\"quoted\\\"\\\\path\\nline\"",
        "\"mode_id\": null",
        "\"verdict\": \"improved\"",
        "\"exit_code\": 0",
        "\"tolerance_pct\": 3.000",
        "\"samples\": 4",
        "\"median_a_ms\": 100",
        "\"median_b_ms\": 90",
        "\"mad_a_ms\": 1",
        "\"mad_b_ms\": 1",
        "\"noise_floor_ms\": 2",
        "\"delta_pct\": -10.000",
        "\"median_gos1_frames_a\": 0",
        "\"median_gos1_frames_b\": 0",
        "\"failed_a\": 0",
        "\"failed_b\": 0",
        "\"schedule\": [\"A,B\", \"B,A\", \"A,B\", \"B,A\"]",
        "\"pairs\": [",
    ] {
        check(
            json.contains(needle),
            &format!("missing expected JSON field `{needle}` in:\n{json}"),
        )?;
    }

    let csv = parse_u64_csv(" 100, 102 ,99 ")?;
    check(csv == [100, 102, 99], "parse_u64_csv mismatch")?;
    check(parse_u64_csv("").is_err(), "empty CSV must fail")?;
    check(parse_u64_csv("10,abc").is_err(), "invalid CSV must fail")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// End-to-end CLI `os-obs bench-ab` contracts
// ---------------------------------------------------------------------------

#[test]
fn cli_bench_ab_offline_pass_inconclusive_regressed_and_errors() -> io::Result<()> {
    let bin = env!("CARGO_BIN_EXE_os-obs");

    // 1. Improved -> exit 0, valid JSON.
    let out_imp = Command::new(bin)
        .args([
            "bench-ab",
            "--samples-a",
            "100,102,99",
            "--samples-b",
            "90,91,89",
            "--tol-pct",
            "3",
            "--json",
        ])
        .output()?;
    check(
        out_imp.status.code() == Some(0),
        "improved CLI case must exit 0",
    )?;
    let stdout_imp = String::from_utf8_lossy(&out_imp.stdout);
    JsonValidator::validate(&stdout_imp).map_err(io::Error::other)?;
    check(
        stdout_imp.contains("\"verdict\": \"improved\""),
        "expected improved verdict in CLI JSON",
    )?;

    // 2. WithinTolerance -> exit 0, human-readable output without --json.
    let out_tol = Command::new(bin)
        .args([
            "bench-ab",
            "--samples-a",
            "100,101,99",
            "--samples-b",
            "101,102,100",
            "--tol-pct",
            "5",
        ])
        .output()?;
    check(
        out_tol.status.code() == Some(0),
        "within-tolerance CLI case must exit 0",
    )?;
    let stdout_tol = String::from_utf8_lossy(&out_tol.stdout);
    check(
        stdout_tol.contains("verdict=within_tolerance"),
        "expected human-readable within_tolerance output",
    )?;

    // 3. Inconclusive (high MAD noise floor) -> exit 0, valid JSON.
    let out_inc = Command::new(bin)
        .args([
            "bench-ab",
            "--samples-a",
            "800,1000,1200",
            "--samples-b",
            "860,1060,1260",
            "--tol-pct",
            "3",
            "--json",
        ])
        .output()?;
    check(
        out_inc.status.code() == Some(0),
        "inconclusive CLI case must exit 0",
    )?;
    let stdout_inc = String::from_utf8_lossy(&out_inc.stdout);
    JsonValidator::validate(&stdout_inc).map_err(io::Error::other)?;
    check(
        stdout_inc.contains("\"verdict\": \"inconclusive\""),
        "expected inconclusive verdict in CLI JSON",
    )?;

    // 4. Regressed -> exit 10 (matching `os-obs diff`), valid JSON.
    let out_reg = Command::new(bin)
        .args([
            "bench-ab",
            "--samples-a",
            "100,101,99",
            "--samples-b",
            "120,121,119",
            "--tol-pct",
            "5",
            "--json",
        ])
        .output()?;
    check(
        out_reg.status.code() == Some(EXIT_AB_REGRESSED),
        "regressed CLI case must exit 10",
    )?;
    let stdout_reg = String::from_utf8_lossy(&out_reg.stdout);
    JsonValidator::validate(&stdout_reg).map_err(io::Error::other)?;
    check(
        stdout_reg.contains("\"verdict\": \"regressed\"")
            && stdout_reg.contains("\"exit_code\": 10"),
        "expected regressed verdict and exit_code 10 in CLI JSON",
    )?;

    // 5. Invalid CLI inputs -> exit 2.
    let out_mismatch = Command::new(bin)
        .args(["bench-ab", "--samples-a", "100,101", "--samples-b", "100"])
        .output()?;
    check(
        out_mismatch.status.code() == Some(2),
        "mismatched sample lengths must exit 2",
    )?;

    let out_missing_b = Command::new(bin)
        .args(["bench-ab", "--samples-a", "100,101"])
        .output()?;
    check(
        out_missing_b.status.code() == Some(2),
        "missing --samples-b must exit 2",
    )?;

    // P1-5: Unknown/typo flags, duplicate flags, and missing/flag-like values MUST exit 2.
    for bad_args in [
        &["bench-ab", "--tol", "1"][..],
        &["bench-ab", "--sample-a", "100", "--sample-b", "120"][..],
        &["bench-ab", "--tol-pct"][..],
        &["bench-ab", "--os-root-a", "--json"][..],
        &["bench-ab", "--samples-a", "100", "--samples-a", "101"][..],
    ] {
        let out = Command::new(bin).args(bad_args).output()?;
        check(
            out.status.code() == Some(2),
            "strict bench-ab flag parser must exit 2 on malformed args",
        )?;
    }

    // P1-4 & P2-6: med_a == 0 && med_b > 0, NaN/inf delta_pct, and negative tol_pct edge checks.
    let zero_to_nonzero = compute_ab_stats(&[0, 0, 0], &[50, 50, 50]);
    check(
        classify_ab_verdict(&zero_to_nonzero, 5.0, false) == AbVerdict::Regressed,
        "0ms -> 50ms must classify as Regressed",
    )?;
    let nan_stats = PairedAbStats {
        samples: 3,
        median_a_ms: 100,
        median_b_ms: 100,
        mad_a_ms: 0,
        mad_b_ms: 0,
        delta_pct: f64::NAN,
    };
    check(
        classify_ab_verdict(&nan_stats, 5.0, false) == AbVerdict::Inconclusive,
        "NaN delta_pct must classify as Inconclusive",
    )?;
    let slight_reg = compute_ab_stats(&[100, 100, 100], &[102, 102, 102]);
    check(
        classify_ab_verdict(&slight_reg, -10.0, false) == AbVerdict::Regressed,
        "negative tol_pct must clamp to 0.0 instead of loosening via abs()",
    )?;

    // 6. Usage documents `bench-ab`.
    let out_help = Command::new(bin).arg("--help").output()?;
    check(out_help.status.code() == Some(0), "--help must exit 0")?;
    let stdout_help = String::from_utf8_lossy(&out_help.stdout);
    check(
        stdout_help.contains("bench-ab"),
        "--help output must document bench-ab",
    )?;

    Ok(())
}
