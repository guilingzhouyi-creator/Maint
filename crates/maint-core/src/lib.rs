pub mod config;
pub mod error;
pub mod logging;
pub mod redaction;
pub mod sync;

pub use config::{
    expand_env_vars, normalize_win_path, DnsDohConfig, DnsHealthState, LoggingPolicy, Policy,
    PortsConfig, DEFAULT_MAIN_DIR, DEFAULT_OUT_DIR, DEFAULT_PROXYPAIR_DIR,
};
pub use error::{MaintError, Result};
pub use logging::{
    append_raw, compress_file_to_gz, get_line_utc, is_current_process_admin, new_op_id,
    parse_utc_datetime, read_any_log_lines, rotate_log_file, write_maint_event, LogLevel,
    MaintEvent,
};
pub use redaction::{anomaly_domain, anomaly_signature, domain_hint_cmd, redact_text, sha1_hex8};
pub use sync::{
    named_mutex_key, path_mutex_name, with_named_mutex, write_atomic_utf8, NamedEvent, NamedMutex,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn redaction_strips_credentials_and_tokens() {
        let out = redact_text("https://alice:s3cr3t@example.com Bearer tok_abc_123 api_key=xyz999");
        assert!(!out.contains("s3cr3t"));
        assert!(!out.contains("tok_abc_123"));
        assert!(!out.contains("xyz999"));
        assert!(out.contains("https://***@example.com"));
        assert!(out.contains("Bearer ***"));
        assert!(out.contains("api_key=***"));
    }

    #[test]
    fn anomaly_domain_matches_powershell_matrix() {
        assert_eq!(anomaly_domain("mem-audit", "Ghost=2"), "MEM");
        assert_eq!(
            anomaly_domain("runtime-governor", "infPid=123 privMb=7000 vramResMb=6000"),
            "MEM"
        );
        assert_eq!(
            anomaly_domain(
                "runtime-governor",
                "Process foo#100 monotonic growth dPriv=+320MB"
            ),
            "MEM"
        );
        assert_eq!(anomaly_domain("gpu-audit", "VRAM=96%"), "GPU");
        assert_eq!(anomaly_domain("disk-audit", "Lat=50ms"), "DISK");
        assert_eq!(
            anomaly_domain("dev-memory", "inference_server op=rerank priv=7000MB"),
            "AGENT"
        );
    }

    #[test]
    fn anomaly_signatures_collapse_identical_incidents() {
        let s1 = anomaly_signature(
            r#"{"ts":"2026-11-27T01:14:09.465Z","level":"WARN","component":"mem-audit","event":"mem_threshold_warn","opId":"audit-20261127-011238Z-d98e","pid":35484,"message":"used=11.78GB commit=71.4% Ghosts=[python#30612:845.5M/7.67x]"}"#,
        );
        let s2 = anomaly_signature(
            r#"{"ts":"2026-11-27T01:25:12.901Z","level":"WARN","component":"mem-audit","event":"mem_threshold_warn","opId":"audit-20261127-012423Z-d5e3","pid":18512,"message":"used=13.09GB commit=72.8% Ghosts=[python#99999:840.9M/7.63x]"}"#,
        );
        assert_eq!(s1, s2);

        let i1 = anomaly_signature(
            r#"{"ts":"2026-11-27T12:38:01.000Z","level":"WARN","component":"dev-memory","event":"inference_mem_spike","pid":1001,"message":"inference_server op=rerank items=20 hits=0 misses=20 maxTokens=1800 dur=900ms priv=7100.5MB vramAlloc=2280.0MB vramPeakRes=6200.0MB"}"#,
        );
        let i2 = anomaly_signature(
            r#"{"ts":"2026-11-27T12:48:01.000Z","level":"WARN","component":"dev-memory","event":"inference_mem_spike","pid":2002,"message":"inference_server op=rerank items=20 hits=12 misses=8 maxTokens=1800 dur=950ms priv=8400.1MB vramAlloc=2284.4MB vramPeakRes=7500.0MB"}"#,
        );
        assert_eq!(i1, i2);

        let m1 = anomaly_signature(
            r#"{"ts":"2026-11-28T07:19:33Z","level":"WARN","component":"runtime-governor","event":"runtime_mem_spike","pid":1,"message":"infPid=45196 privMb=5112.1 vramAllocMb=2284.4 vramResMb=2706 usedGb=23.39 freeGb=8.41 commitPct=81.9 pagesInSec=4706.2 copyHitPct=100 top=[pythonw#45196:5112M]"}"#,
        );
        let m2 = anomaly_signature(
            r#"{"ts":"2026-11-28T08:49:33Z","level":"WARN","component":"runtime-governor","event":"runtime_mem_spike","pid":2,"message":"infPid=24416 privMb=2397.8 vramAllocMb=8.1 vramResMb=20 usedGb=27.33 freeGb=4.47 commitPct=85.1 pagesInSec=242684.5 copyHitPct=0 top=[rust-analyzer#22212:2293M]"}"#,
        );
        assert_eq!(m1, m2);
    }

    #[test]
    fn protected_path_guard_enforces_prefixes_case_insensitively() {
        let pol = Policy {
            protected_prefixes: vec![r"C:\Maintenance".to_owned(), r"R:\CODE".to_owned()],
            ..Default::default()
        };
        assert!(pol.is_protected_path(Path::new(r"c:\maintenance\AGENTS.md")));
        assert!(pol.is_protected_path(Path::new(r"r:/code/")));
        assert!(!pol.is_protected_path(Path::new(r"R:\cargo-build\abc")));
    }

    #[test]
    fn named_mutex_and_atomic_write_work() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        if let Some(d) = dir {
            let p = d.path().join("sub").join("test.json");
            assert!(write_atomic_utf8(&p, "{\"ok\":true}\n").is_ok());
            assert_eq!(
                std::fs::read_to_string(&p).ok().as_deref(),
                Some("{\"ok\":true}\n")
            );
        }
        let m = NamedMutex::acquire("Local\\PCMaintUnitTestMutex_01", 500);
        assert!(m.is_ok());
    }
}
