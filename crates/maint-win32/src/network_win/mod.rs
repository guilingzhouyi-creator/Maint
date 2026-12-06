pub mod adapters_routes;
pub mod dns_config;
pub mod firewall;
pub mod probe_tables;
pub mod proxy_discovery;
pub mod proxy_hygiene;
pub mod services;
pub mod winhttp;

pub use winhttp::probe_https_headers;

pub use adapters_routes::{
    query_active_adapters, query_best_ipv4_interface_index, query_default_routes, DefaultRouteRow,
    NetworkAdapterInfo,
};
pub use dns_config::{
    adapter_dns_by_family, flush_dns_resolver_cache, parse_guid, set_interface_dns_servers,
    set_service_demand_start,
};
pub use firewall::{delete_firewall_rule, set_firewall_rule_remote_addresses};
pub use probe_tables::{
    base64url_no_pad, build_dns_a_query, is_clash_gui_proc, is_http_proxy_connect_response,
    is_loopback_http_reachable, is_loopback_ip, parse_loopback_http_port, probe_dns_udp_server,
    probe_proxy_port_protocol, query_listening_port_set, query_tcp_table, query_udp_v4_table,
    socks5_http_get, tcp_connect_probe, test_http_proxy_connect, test_socks5_upstream, TcpRow,
    TcpStatsSummary, UdpEndpointRow,
};
pub use proxy_discovery::{
    classify_tun_adapter_name, discover_active_proxy_runtime, is_known_proxy_process_lower,
    ActiveProxyRuntime,
};
pub use proxy_hygiene::{
    cleanup_cascade_proxy_artifacts, cleanup_dead_wininet_entries, evaluate_proxy_hygiene,
    parse_curlrc_loopback_proxy, parse_loopback_proxy_port, probe_proxy_hygiene,
    read_cascade_proxy_state, write_cascade_proxy_state, CascadeCleanupReport, CascadeProxyState,
    ProxyHygieneReport, ProxyHygieneSnapshot,
};
pub use services::{
    query_service_state, start_service_by_name, IpInterfaceWatcher, ScopedServicePauseGuard,
    WinServiceState,
};
pub use winhttp::{
    broadcast_setting_change, invalidate_winhttp_sessions, notify_wininet_proxy_changed,
    reset_winhttp_default_proxy, set_winhttp_session_pool_max_entries, test_doh_template_endpoint,
    test_doh_template_endpoint_for, winhttp_post_json, winhttp_request,
    winhttp_request_with_policy, winhttp_session_pool_stats, winhttp_session_pool_stats_full,
    HttpResponse,
};
