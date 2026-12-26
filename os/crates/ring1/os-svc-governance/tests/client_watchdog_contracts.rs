//! Per-client Ring 1 render watchdog, Bug W1a focus-switch grace, TSC-calibrated thresholds,
//! and 3-strike cooldown circuit breaker regression contracts.

use os_abi::stream_abi::{RenderWatchdogAction, RenderWatchdogState, StreamRenderHeartbeat};
use os_svc_governance::{ClientWatchdogTable, RenderLivenessWatchdog, RenderWatchdogConfig};

#[test]
fn bug_w1a_focus_switch_stale_loop_tick_never_triggers_false_l3() {
    let cfg = RenderWatchdogConfig {
        l1_stall_ticks: 2_000,
        l2_stall_ticks: 5_000,
        l3_stall_ticks: 12_000,
        max_consecutive_l2: 3,
    };
    let mut wd = RenderLivenessWatchdog::new(cfg);
    let hb = StreamRenderHeartbeat::new();

    // Client pulsed long ago before losing focus, and is not marked idle-sleeping yet.
    hb.pulse_loop(1_000, 0);
    hb.set_idle_sleeping(false);

    // At t = 100_000, Ring 1 switches focus to this client and resets grace.
    wd.reset_for_client(100_000);
    // Polling 500 ticks later must see stall age == 500 (anchored to last_progress_tick), NOT 99_500!
    let dir = wd.poll_heartbeat(&hb, 100_500);
    assert_eq!(dir.state, RenderWatchdogState::Healthy);
    assert_eq!(dir.action, RenderWatchdogAction::None);
    assert_eq!(dir.stall_ticks, 0);
}

#[test]
fn idle_sleeping_client_never_trips_watchdog_even_after_long_pause() {
    let cfg = RenderWatchdogConfig {
        l1_stall_ticks: 2_000,
        l2_stall_ticks: 5_000,
        l3_stall_ticks: 12_000,
        max_consecutive_l2: 3,
    };
    let mut table = ClientWatchdogTable::<16>::ZERO;
    table.set_config(cfg);

    let hb = StreamRenderHeartbeat::new();
    hb.pulse_loop(1_000, 0);
    hb.set_idle_sleeping(true);

    table.reset_client_grace(3, 5, 1, 1_000);
    let dir = table.poll_client(3, 5, 1, &hb, 500_000);
    assert_eq!(dir.state, RenderWatchdogState::Healthy);
    assert_eq!(dir.action, RenderWatchdogAction::None);
    assert_eq!(table.worst_state(), RenderWatchdogState::Healthy);
}

#[test]
fn tsc_frequency_calibration_scales_thresholds_proportionally() {
    let cfg_1g = RenderWatchdogConfig::for_tsc_khz(1_000_000);
    let cfg_4g = RenderWatchdogConfig::for_tsc_khz(4_000_000);
    assert_eq!(cfg_4g.l1_stall_ticks, cfg_1g.l1_stall_ticks * 4);
    assert_eq!(cfg_4g.l2_stall_ticks, cfg_1g.l2_stall_ticks * 4);
    assert_eq!(cfg_4g.l3_stall_ticks, cfg_1g.l3_stall_ticks * 4);
    assert!(cfg_4g.l1_stall_ticks < cfg_4g.l2_stall_ticks);
    assert!(cfg_4g.l2_stall_ticks < cfg_4g.l3_stall_ticks);
}

#[test]
fn per_client_table_isolates_slots_and_enforces_3_strike_cooldown_circuit_breaker() {
    let cfg = RenderWatchdogConfig {
        l1_stall_ticks: 1_000,
        l2_stall_ticks: 3_000,
        l3_stall_ticks: 6_000,
        max_consecutive_l2: 3,
    };
    let mut table = ClientWatchdogTable::<16>::ZERO;
    table.set_config(cfg);

    let hb_desk = StreamRenderHeartbeat::new();
    let hb_term = StreamRenderHeartbeat::new();
    hb_desk.pulse_loop(10_000, 0);
    hb_term.pulse_loop(10_000, 0);

    table.reset_client_grace(1, 2, 1, 10_000);
    table.reset_client_grace(3, 5, 1, 10_000);

    // Slot 3 genuinely hangs (busy loop, not idle-sleeping) while Desktop (Slot 1) stays healthy.
    hb_desk.pulse_loop(20_000, 0);
    let d1 = table.poll_client(1, 2, 1, &hb_desk, 20_000);
    assert_eq!(d1.state, RenderWatchdogState::Healthy);

    // 3 consecutive L3 strikes trip the circuit breaker for Slot 3 only.
    for strike in 0..3u64 {
        let now = 20_000 + strike * 10_000;
        let d3 = table.poll_client(3, 5, 1, &hb_term, now);
        assert_eq!(d3.state, RenderWatchdogState::L3RestartRequired);
        assert_eq!(d3.action, RenderWatchdogAction::RestartTerminalAndRerender);
        if strike < 2 {
            assert!(table.can_auto_restart(3, now));
        } else {
            assert!(
                !table.can_auto_restart(3, now),
                "3rd L3 strike must open circuit breaker during cooldown"
            );
        }
    }
    assert_eq!(table.worst_state(), RenderWatchdogState::L3RestartRequired);

    // Slot 1 (Desktop) remains unaffected and eligible.
    assert!(table.can_auto_restart(1, 40_000));

    // After cooldown expires (15_000_000_000 ticks), half-open retry is permitted.
    assert!(table.can_auto_restart(3, 40_000 + 15_000_000_000));

    // Reaping Slot 3 removes it cleanly and drops worst_state back to Healthy.
    table.remove_client(3);
    assert_eq!(table.worst_state(), RenderWatchdogState::Healthy);
}
