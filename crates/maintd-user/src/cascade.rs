//! Thin re-export of shared OS cascade & timezone stabilization primitives from `maint-core` and `maint-win32`.

#[cfg(test)]
pub(crate) use maint_core::{dedup_semicolon_list, parse_geoip_json, ExitInfo};
pub(crate) use maint_core::{TzSwitchDecision, TzSwitchStabilizer};
#[cfg(test)]
pub(crate) use maint_win32::network_win::plan_curlrc_write;
pub(crate) use maint_win32::network_win::{
    append_user_log_cfg, apply_exit_timezone_and_toolchain, apply_user_proxy_state,
    emit_user_transition_event, probe_exit_geoip, reconcile_inactive_cascade_state,
    reconcile_toolchain_tz_conflicts, restore_cascade_env_and_tz, teardown_stale_upstream_port,
    ExitTzApplyCtx, InactiveCascadeCtx, ProxyStateCtx, RestoreEnvTzCtx, TzConflictReconcileCtx,
};

#[cfg(test)]
mod tests {
    use super::{
        parse_geoip_json, plan_curlrc_write, ExitInfo, TzSwitchDecision, TzSwitchStabilizer,
    };

    #[test]
    fn plan_curlrc_write_preserves_custom_user_directives() {
        let want = "proxy = \"http://127.0.0.1:8329\"\n";
        assert_eq!(plan_curlrc_write(None, want), (true, false));
        assert_eq!(plan_curlrc_write(Some("  \n"), want), (true, false));
        assert_eq!(plan_curlrc_write(Some(want), want), (false, false));
        assert_eq!(
            plan_curlrc_write(Some("proxy = \"http://127.0.0.1:7897\"\n"), want),
            (true, false)
        );
        assert_eq!(
            plan_curlrc_write(
                Some("proxy = \"http://127.0.0.1:8329\"\ninsecure\nconnect-timeout = 10\n"),
                want
            ),
            (false, true)
        );
        assert_eq!(
            plan_curlrc_write(Some("proxy = \"http://corp-proxy.internal:8080\"\n"), want),
            (false, true)
        );
    }

    #[test]
    fn parse_geoip_json_supports_multiple_provider_schemas() {
        let ipwho = br#"{"ip":"1.2.3.4","success":true,"country_code":"JP","timezone":{"id":"Asia/Tokyo"}}"#;
        assert_eq!(
            parse_geoip_json(ipwho),
            Some(ExitInfo {
                ip: "1.2.3.4".to_owned(),
                iana: "Asia/Tokyo".to_owned(),
                country_code: Some("JP".to_owned()),
            })
        );
        let ipapi = br#"{"status":"success","query":"5.6.7.8","countryCode":"us","timezone":"America/Los_Angeles"}"#;
        assert_eq!(
            parse_geoip_json(ipapi),
            Some(ExitInfo {
                ip: "5.6.7.8".to_owned(),
                iana: "America/Los_Angeles".to_owned(),
                country_code: Some("US".to_owned()),
            })
        );
    }

    #[test]
    fn tz_switch_stabilizer_enforces_hysteresis_and_circuit_breaker() {
        let mut st = TzSwitchStabilizer::new(12, 2, 2, 180, 120);
        let jp = ExitInfo {
            ip: "1.1.1.1".to_owned(),
            iana: "Asia/Tokyo".to_owned(),
            country_code: Some("JP".to_owned()),
        };
        let us = ExitInfo {
            ip: "2.2.2.2".to_owned(),
            iana: "America/New_York".to_owned(),
            country_code: Some("US".to_owned()),
        };
        let uk = ExitInfo {
            ip: "3.3.3.3".to_owned(),
            iana: "Europe/London".to_owned(),
            country_code: Some("GB".to_owned()),
        };
        assert!(matches!(
            st.observe(100, &jp),
            TzSwitchDecision::Stabilizing { hits: 1, .. }
        ));
        assert!(matches!(
            st.observe(108, &jp),
            TzSwitchDecision::Stabilizing { hits: 2, .. }
        ));
        assert_eq!(st.observe(113, &jp), TzSwitchDecision::Commit(jp.clone()));
        assert_eq!(st.observe(120, &jp), TzSwitchDecision::SameAsActive);

        assert!(matches!(
            st.observe(130, &us),
            TzSwitchDecision::Stabilizing { hits: 1, .. }
        ));
        assert_eq!(st.observe(134, &jp), TzSwitchDecision::SameAsActive);

        assert!(matches!(
            st.observe(140, &us),
            TzSwitchDecision::Stabilizing { .. }
        ));
        assert_eq!(st.observe(155, &us), TzSwitchDecision::Commit(us.clone()));

        assert!(matches!(
            st.observe(170, &uk),
            TzSwitchDecision::Stabilizing { .. }
        ));
        assert_eq!(st.observe(185, &uk), TzSwitchDecision::Commit(uk));

        assert!(matches!(
            st.observe(195, &jp),
            TzSwitchDecision::Stabilizing { .. }
        ));
        assert!(matches!(
            st.observe(210, &jp),
            TzSwitchDecision::CircuitOpen {
                cooldown_remaining_sec: 120,
                ..
            }
        ));
        assert!(matches!(
            st.observe(250, &us),
            TzSwitchDecision::CircuitOpen { .. }
        ));
        assert!(matches!(
            st.observe(340, &us),
            TzSwitchDecision::Stabilizing { hits: 1, .. }
        ));
    }
}
