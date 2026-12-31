pub mod adapters_routes;
pub mod cascade;
pub mod dns_config;
#[cfg(feature = "win32-firewall")]
pub mod firewall;
pub mod https_probe;
pub mod probe_tables;
pub mod proxy_discovery;
pub mod proxy_hygiene;
pub mod services;
pub mod supervisor_ops;
pub(crate) mod traffic;
pub mod winhttp;

pub use winhttp::{probe_https_headers, probe_https_headers_with_cfg};

pub use adapters_routes::{
    DefaultRouteRow, NetworkAdapterInfo, query_active_adapters, query_best_ipv4_interface_index,
    query_best_ipv4_interface_index_for, query_default_routes,
};
pub use cascade::{
    ExitTzApplyCtx, InactiveCascadeCtx, ProxyStateCtx, RestoreEnvTzCtx, TzConflictReconcileCtx,
    append_user_log, append_user_log_cfg, append_user_log_for_home,
    apply_exit_timezone_and_toolchain, apply_user_proxy_state, apply_user_proxy_state_with_opts,
    emit_user_transition_event, plan_curlrc_write, probe_exit_geoip,
    reconcile_inactive_cascade_state, reconcile_toolchain_tz_conflicts, restore_cascade_env_and_tz,
    sync_wsl_timezone, teardown_stale_upstream_port,
};
pub use dns_config::{
    adapter_dns_by_family, flush_dns_resolver_cache, parse_guid, set_interface_dns_servers,
    set_service_demand_start,
};
#[cfg(feature = "win32-firewall")]
pub use firewall::{delete_firewall_rule, set_firewall_rule_remote_addresses};
pub use https_probe::{HttpsProbeRuntime, HttpsProbeTargetState, HttpsProbeTransition};
pub use probe_tables::{
    TcpRow, TcpStatsSummary, UdpEndpointRow, base64url_no_pad, build_dns_a_query,
    is_http_proxy_connect_response, is_loopback_http_reachable, is_loopback_ip,
    parse_loopback_http_port, probe_dns_udp_server, probe_proxy_port_protocol,
    query_listening_port_set, query_tcp_listener_rows, query_tcp_table, query_udp_v4_table,
    socks5_http_get, tcp_connect_probe, test_http_proxy_connect, test_socks5_upstream,
};
pub use proxy_discovery::{
    ActiveProxyRuntime, classify_tun_adapter_name, classify_tun_adapter_name_with,
    discover_active_proxy_runtime, discover_active_proxy_runtime_with_overrides,
    is_known_proxy_process_lower, is_known_proxy_process_lower_with_overrides,
};
pub use proxy_hygiene::{
    CascadeCleanupReport, CascadeProxyState, ProxyHygieneReport, ProxyHygieneSnapshot,
    cleanup_cascade_proxy_artifacts, cleanup_dead_wininet_entries, evaluate_proxy_hygiene,
    parse_curlrc_loopback_proxy, parse_loopback_proxy_port, probe_proxy_hygiene,
    read_cascade_proxy_state, write_cascade_proxy_state,
};
pub use services::{
    IpInterfaceWatcher, ScopedServicePauseGuard, WinServiceState, query_service_state,
    start_service_by_name,
};
pub use supervisor_ops::{
    append_svc_log, append_svc_log_for_home, compute_bridge_profile_sha256_validated,
    detect_conflict_av_processes, ensure_packet_driver_running, forward_engine_errors_for_home,
    optimize_tcp_stack_once, resolve_bridge_exe, resolve_bridge_profile, spawn_bridge_with_spec,
    spawn_doh_guard_thread, spawn_proxybridge, stop_all_bridges, verify_bridge_integrity,
};
pub use winhttp::{
    DohProbeSample, HttpResponse, broadcast_setting_change, invalidate_winhttp_sessions,
    notify_wininet_proxy_changed, probe_doh_template_endpoint_for, reset_winhttp_default_proxy,
    set_winhttp_session_pool_max_entries, test_doh_template_endpoint_for, winhttp_download_to_file,
    winhttp_post_json, winhttp_request, winhttp_request_with_policy, winhttp_stream_get,
};
