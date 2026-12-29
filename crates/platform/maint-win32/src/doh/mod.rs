pub mod dns_wire;
pub mod guard;
pub mod resolver;
pub mod verify;

pub use dns_wire::{
    DnsAppliedState, DnsBaseline, DohGuardReport, DohPaths, RegPolicyVal, apply_proxy_hardening,
    apply_proxy_hardening_with, apply_reg_policy_batch, doh_guard_decision,
    enforce_browser_policies, enforce_browser_policies_with, ensure_wsl_portproxy_with,
    remove_wsl_portproxy_with,
};
pub use guard::ensure_doh_tick_for_network;
pub use resolver::{
    DohApplyOpts, DohRestoreOpts, restore_dns_baseline_with, set_doh_resolver_with,
};
pub(crate) use verify::query_excluded_port_ranges;
pub use verify::{
    PortCheckItem, PortsVerifyReport, find_excluded_port_range,
    verify_ports_contract_for_cfg_with_tcp,
};
