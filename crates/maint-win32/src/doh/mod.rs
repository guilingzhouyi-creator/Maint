pub mod common;
pub mod guard;
pub mod resolver;
pub mod verify;

pub use common::{
    apply_proxy_hardening, apply_proxy_hardening_with, apply_reg_policy_batch, doh_guard_decision,
    enforce_browser_policies, enforce_browser_policies_with, ensure_wsl_portproxy,
    ensure_wsl_portproxy_with, remove_wsl_portproxy, remove_wsl_portproxy_with,
    resolve_ports_file_path, resolve_wsl_portproxy_listen_port, DnsAppliedState, DnsBaseline,
    DohGuardReport, DohPaths, RegPolicyVal,
};
pub use guard::ensure_doh_tick_with;
pub use resolver::{
    restore_dns_baseline, restore_dns_baseline_with, set_doh_resolver, set_doh_resolver_with,
    DohApplyOpts, DohRestoreOpts,
};
pub use verify::{
    verify_ports_contract, verify_ports_contract_with_tcp, PortCheckItem, PortsVerifyReport,
};
