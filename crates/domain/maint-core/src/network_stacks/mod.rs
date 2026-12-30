//! Config-driven third-party network stack registry, `.pbprofile` rule compiler,
//! collision analyzer, and companion environment policy resolver (`Maint` OS-agnostic SSOT).
//!
//! Security boundary:
//! - Medium-IL user runtimes (`maint.exe`, `maintd-user.exe`) may merge validated entries from
//!   `third-party-extensions.json` alongside admin-managed `network-stacks(.local).json`.
//! - High-IL supervisors (`maintd-sys.exe`) NEVER read user-writable `third-party-extensions.json`;
//!   they only consume the active `.pbprofile` compiled/approved under explicit admin authorization.

mod compile;
mod env_resolve;
pub mod lkg_ring;
pub mod radix_rules;
mod types;
mod validate;

pub use compile::{compile_network_stacks, merge_network_stacks};
pub use env_resolve::{
    compile_network_snapshot, load_admin_network_stacks, resolve_all_companion_network_envs,
    resolve_companion_network_env, resolve_companion_network_envs_for,
    save_admin_network_stacks_local,
};
pub use lkg_ring::{
    DEFAULT_NETWORK_LKG_KEEP, LkgCompileRing, NetworkCompileSnapshot, NetworkLkgEntry,
    NetworkRuleDelta, NetworkSnapshotDiff, diff_pb_profiles,
};
pub use radix_rules::{
    CidrPrefix, CidrRadixSet, DomainSuffixTrie, PortRangeSet, analyze_compiled_rule_shadows,
};
pub use types::{
    CompiledNetworkStacks, NETWORK_STACKS_SCHEMA, NetworkEnvCaseMode, NetworkEnvPolicySpec,
    NetworkNoProxyMode, NetworkProcessAliasSpec, NetworkRouteMode, NetworkRuleProvenance,
    NetworkRuleSpec, NetworkStackConflict, NetworkStackSpec, NetworkStacksDoc, PbProxyConfig,
    PbProxyRule, ProfileTargetKind, ProxyBridgeProfileDoc, ResolvedCompanionNetwork,
};
pub use validate::{validate_network_stack_spec, validate_network_stacks_doc};
