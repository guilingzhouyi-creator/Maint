//! Focused tests for `maintd-user` deferred AutoGC tick guardrails (#156).

use maint_core::config::Policy;
use maintd_user::deferred_gc_tick::tick_deferred_gc;
use maintd_user::state::{DaemonBootstrapConfig, DaemonRuntimeState};

#[test]
fn deferred_gc_tick_is_noop_when_disabled_or_queue_absent() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let root = td.path();
    let cfg_dir = root.join("config");
    let out_dir = root.join("out");
    let _ = std::fs::create_dir_all(&cfg_dir);
    let _ = std::fs::create_dir_all(&out_dir);
    let pol = Policy {
        output_dir: out_dir.display().to_string(),
        ..Policy::default()
    };
    let _ = std::fs::write(
        cfg_dir.join(maint_core::config::catalog::FILE_POLICY_JSON),
        serde_json::to_string(&pol).unwrap_or_default(),
    );
    let mut net = maint_core::config::NetworkConfig::default();
    net.profile.enabled = false;
    let _ = std::fs::write(
        cfg_dir.join(maint_core::config::catalog::FILE_NETWORK_JSON),
        serde_json::to_string(&net).unwrap_or_default(),
    );
    let mut lp = maint_core::config::LoggingPolicy::default();
    lp.telemetry_digest.enabled = false;
    let _ = std::fs::write(
        cfg_dir.join(maint_core::config::catalog::FILE_LOGGING_POLICY_JSON),
        serde_json::to_string(&lp).unwrap_or_default(),
    );
    let args = maintd_user::cli::Args {
        once: true,
        dry_run: false,
        skip_resource_guard: false,
        main_dir: Some(root.to_path_buf()),
        ..Default::default()
    };
    let boot = DaemonBootstrapConfig::load(&args, root);
    let mut st = DaemonRuntimeState::init(boot, &args, root.to_path_buf(), None);
    tick_deferred_gc(&mut st);
    assert!(st.deferred_gc.last_poll.is_none());
    assert!(st.deferred_gc.lock_gone_since.is_empty());
}
