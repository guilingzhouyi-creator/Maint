//! Regression tests for `maintd-user` steady-state I/O optimizations.

use maint_core::lifecycle::LifecyclePhase;
use maintd_user::companion_loop::effective_companion_probe_interval_sec;

#[test]
fn companion_probe_backoff_doubles_when_steady_and_resets_immediately_on_fault() {
    // Warms up at base interval until steady_streak >= 4.
    assert_eq!(
        effective_companion_probe_interval_sec(15, LifecyclePhase::Healthy, 0, 0, false),
        15
    );
    assert_eq!(
        effective_companion_probe_interval_sec(15, LifecyclePhase::Healthy, 3, 0, false),
        15
    );
    // Steady Healthy and Stopped back off smoothly (capped at 60 s).
    assert_eq!(
        effective_companion_probe_interval_sec(15, LifecyclePhase::Healthy, 4, 0, false),
        30
    );
    assert_eq!(
        effective_companion_probe_interval_sec(30, LifecyclePhase::Stopped, 6, 0, false),
        60
    );
    assert_eq!(
        effective_companion_probe_interval_sec(45, LifecyclePhase::Healthy, 10, 0, false),
        60
    );
    // Any unhealthy streak or pending down grace immediately drops back to base interval.
    assert_eq!(
        effective_companion_probe_interval_sec(15, LifecyclePhase::Healthy, 10, 1, false),
        15
    );
    assert_eq!(
        effective_companion_probe_interval_sec(15, LifecyclePhase::Healthy, 10, 0, true),
        15
    );
    assert_eq!(
        effective_companion_probe_interval_sec(15, LifecyclePhase::Degraded, 10, 0, false),
        15
    );
    // Respects larger caller-configured base intervals (> 60 s).
    assert_eq!(
        effective_companion_probe_interval_sec(120, LifecyclePhase::Healthy, 10, 0, false),
        120
    );
}
