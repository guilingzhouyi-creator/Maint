use maint_core::logging::get_line_utc;
use maint_core::platform_dto::TrafficChange;
use maint_core::{NetworkTrafficCounters, UtcTimestamp};
use std::time::Duration;

#[test]
fn monotonic_delta_has_explicit_gaps_and_never_wraps() {
    let start = NetworkTrafficCounters {
        rx_bytes: 20,
        tx_bytes: 9,
    };
    let end = NetworkTrafficCounters {
        rx_bytes: 45,
        tx_bytes: 11,
    };
    assert_eq!(
        end.change_since(start, Duration::from_nanos(1), 1),
        TrafficChange::Delta {
            interval_ns: 1,
            bytes: NetworkTrafficCounters {
                rx_bytes: 25,
                tx_bytes: 2
            }
        }
    );
    assert_eq!(
        end.change_since(end, Duration::from_millis(1), 1),
        TrafficChange::Delta {
            interval_ns: 1_000_000,
            bytes: NetworkTrafficCounters::default()
        }
    );
    for elapsed in [
        Duration::ZERO,
        Duration::from_nanos(1_000_001),
        Duration::MAX,
    ] {
        assert_eq!(end.change_since(start, elapsed, 1), TrafficChange::Gap);
    }
    for (rx_bytes, tx_bytes) in [(19, 13), (21, 0)] {
        let reset = NetworkTrafficCounters { rx_bytes, tx_bytes };
        assert_eq!(
            reset.change_since(start, Duration::from_nanos(5), 1),
            TrafficChange::CounterDecrease
        );
    }
    assert_eq!(start.checked_add_interface(u64::MAX, 0), None);
    assert_eq!(start.checked_add_interface(0, u64::MAX), None);
}

#[test]
fn event_precision_round_trips_without_losing_leading_zeros() {
    for (sec, ns) in [
        (-1, 999_999_999),
        (1, 1),
        (86_400, 0),
        (1_700_000_000, 123_456_789),
    ] {
        let timestamp = UtcTimestamp::from_timestamp(sec, ns);
        assert!(timestamp.is_some());
        let Some(t) = timestamp else { return };
        let mut buf = [0; 30];
        let stamp = t.format_iso_nanos_z_stack(&mut buf);
        assert_eq!(
            stamp,
            format!("{}.{ns:09}Z", t.to_iso_z().trim_end_matches('Z'))
        );
        for line in [
            format!("{stamp} [INFO] test"),
            format!(r#"{{"ts":"{stamp}"}}"#),
        ] {
            assert_eq!(get_line_utc(&line, UtcTimestamp::UNIX_EPOCH), t);
        }
    }
}
