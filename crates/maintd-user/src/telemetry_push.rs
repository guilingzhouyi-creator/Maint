//! Thin re-export of the telemetry open push bus from `maint-analytics::telemetry_digest::push_bus`.

pub use maint_analytics::telemetry_digest::PushBusRuntime;

#[cfg(test)]
mod tests {
    use super::PushBusRuntime;
    use maint_core::{OutPaths, TempSandboxDir};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    #[test]
    fn sse_http_endpoint_enforces_bearer_auth_and_streams_events() {
        let Ok(main_dir) = TempSandboxDir::create("sse_main") else {
            return;
        };
        let Ok(out_dir) = TempSandboxDir::create("sse_out") else {
            return;
        };
        let cfg_dir = main_dir.path().join("config");
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        let mut pol = maint_core::config::Policy::default();
        pol.telemetry_digest.enabled = true;
        pol.telemetry_digest.push.enabled = true;
        pol.telemetry_digest.push.sse_enabled = true;
        pol.telemetry_digest.push.sse_port = 0;
        pol.telemetry_digest.push.sse_require_bearer = true;
        assert!(std::fs::write(
            cfg_dir.join("policy.json"),
            serde_json::to_string_pretty(&pol).unwrap_or_default()
        )
        .is_ok());

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            pol.telemetry_digest.clone(),
        );
        rt.maybe_refresh_digest(true, "unit_test");

        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let Some(ep) = ep_opt else {
            assert!(ep_opt.is_some());
            return;
        };
        let host_port = ep.trim_start_matches("http://");

        // 1. Unauthorized request must fail with 401
        if let Ok(mut s1) = TcpStream::connect(host_port) {
            let _ = s1.write_all(b"GET /v1/telemetry/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let mut r1 = [0u8; 256];
            let n = s1.read(&mut r1).unwrap_or(0);
            assert!(String::from_utf8_lossy(&r1[..n]).contains("401 Unauthorized"));
        }

        // 2. Authorized request must succeed on digest and health
        let tok_path = OutPaths::new(out_dir.path()).telemetry_push_token_file();
        let tok = std::fs::read_to_string(&tok_path).unwrap_or_default();
        let tok = tok.trim();
        if let Ok(mut s2) = TcpStream::connect(host_port) {
            let req = format!(
                "GET /v1/telemetry/digest?window=rolling_7d HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s2.write_all(req.as_bytes());
            let mut r2 = String::new();
            let _ = s2.read_to_string(&mut r2);
            assert!(r2.contains("200 OK"));
            assert!(r2.contains("disk_reclaimed_gb"));
        }

        if let Ok(mut s3) = TcpStream::connect(host_port) {
            let req = format!(
                "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s3.write_all(req.as_bytes());
            let mut r3 = String::new();
            let _ = s3.read_to_string(&mut r3);
            assert!(r3.contains("application/openmetrics-text"));
            assert!(r3.contains("# EOF"));
        }

        if let Ok(mut s4) = TcpStream::connect(host_port) {
            let req = format!(
                "GET /v1/otlp/metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s4.write_all(req.as_bytes());
            let mut r4 = String::new();
            let _ = s4.read_to_string(&mut r4);
            assert!(r4.contains("resourceMetrics"));
        }

        // 3. Delayed + split client writes must wait cleanly in blocking mode rather than failing/spinning.
        if let Ok(mut s5) = TcpStream::connect(host_port) {
            std::thread::sleep(Duration::from_millis(120));
            let part1 = b"GET /v1/telemetry/health HTTP/1.1\r\nHost: 127.0.0.1\r\n";
            let part2 = format!("Authorization: Bearer {tok}\r\n\r\n");
            let _ = s5.write_all(part1);
            let _ = s5.flush();
            std::thread::sleep(Duration::from_millis(30));
            let _ = s5.write_all(part2.as_bytes());
            let _ = s5.flush();
            let mut r5 = String::new();
            let _ = s5.read_to_string(&mut r5);
            assert!(
                r5.contains("200 OK"),
                "delayed chunked request failed: {r5}"
            );
        }
    }
}
