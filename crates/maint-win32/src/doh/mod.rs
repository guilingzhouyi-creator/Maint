pub mod common;
pub mod guard;
pub mod resolver;
pub mod verify;

pub use common::{
    apply_proxy_hardening, doh_guard_decision, enforce_browser_policies, ensure_wsl_portproxy,
    DnsAppliedState, DnsBaseline, DohGuardReport,
};
pub use guard::ensure_doh_tick;
pub use resolver::{restore_dns_baseline, set_doh_resolver, DohApplyOpts, DohRestoreOpts};
pub use verify::{verify_ports_contract, PortCheckItem, PortsVerifyReport};
