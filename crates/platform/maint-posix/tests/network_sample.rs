//! Synthetic Linux network statistics. No host interfaces or network access required.
use maint_posix::proc_probes::{parse_proc_net_dev, parse_proc_net_dev_entries};

const HEADER: &str = "Inter-| Receive | Transmit\n face |bytes|bytes\n";

fn counters(name: &str, rx: &str, tx: &str) -> String {
    format!(" {name}: {rx} 0 0 0 0 0 0 0 {tx} 0 0 0 0 0 0 0\n")
}

#[test]
fn malformed_samples_do_not_invent_zero_traffic() {
    let text = [
        HEADER,
        &counters("bad", "?", "100"),
        &counters("overflow", "999", "18446744073709551616"),
        "short: 1 2\n",
        &counters("idle", "0", "0"),
        &counters("eth0", "3", "7"),
    ]
    .concat();
    assert_eq!(parse_proc_net_dev(&text), (3, 7));
    assert_eq!(
        parse_proc_net_dev_entries(&text),
        vec![("idle".to_owned(), 0, 0), ("eth0".to_owned(), 3, 7)]
    );
}

#[test]
fn totals_saturate_and_ignore_loopback_but_keep_it_in_details() {
    let text = [
        HEADER,
        &counters("lo", "1", "999"),
        &counters("eth0", "18446744073709551615", "2"),
        &counters("eth1", "1", "3"),
    ]
    .concat();
    assert_eq!(parse_proc_net_dev(&text), (u64::MAX, 5));
    assert_eq!(parse_proc_net_dev_entries(&text).len(), 3);
}

#[cfg(unix)]
#[test]
fn totals_include_interfaces_outside_the_detail_window() {
    with_sysfs(|root| {
        let mut text = String::from(HEADER);
        for i in (0..40).rev() {
            let name = format!("eth{i:02}");
            assert!(std::fs::create_dir(root.join(&name)).is_ok());
            text.push_str(&counters(&name, "11", "23"));
        }
        let sample = maint_posix::sample_linux_network(&text, root);
        assert_eq!((sample.rx_bytes, sample.tx_bytes), (440, 920));
        assert_eq!(sample.interfaces.len(), 32);
        for (i, nic) in sample.interfaces.iter().enumerate() {
            assert_eq!(nic.name, format!("eth{i:02}"));
            assert_eq!((nic.rx_bytes, nic.tx_bytes), (Some(11), Some(23)));
        }
    });
}

#[cfg(unix)]
fn with_sysfs(check: impl FnOnce(&std::path::Path)) {
    let fixture = tempfile::tempdir();
    assert!(fixture.is_ok(), "failed to create mock sysfs: {fixture:?}");
    if let Ok(root) = fixture {
        check(root.path());
    }
}

#[cfg(unix)]
#[test]
fn missing_sysfs_preserves_traffic_and_missing_proc_counters_remain_unknown() {
    with_sysfs(|root| {
        let text = [
            HEADER,
            &counters("lo", "99", "88"),
            &counters("eth0", "2", "9"),
        ]
        .concat();
        let sample = maint_posix::sample_linux_network(&text, &root.join("missing"));
        assert_eq!((sample.rx_bytes, sample.tx_bytes), (2, 9));
        assert!(sample.interfaces.is_empty());

        for name in ["lo", "eth0", "eth1"] {
            assert!(std::fs::create_dir(root.join(name)).is_ok());
        }
        let text = [text, counters("eth1", "bad", "50")].concat();
        let sample = maint_posix::sample_linux_network(&text, root);
        assert_eq!((sample.rx_bytes, sample.tx_bytes), (2, 9));
        assert_eq!(sample.interfaces.len(), 2);
        assert_eq!(sample.interfaces[1].name, "eth1");
        assert_eq!(sample.interfaces[1].rx_bytes, None);
        assert_eq!(sample.interfaces[1].tx_bytes, None);
    });
}

#[cfg(unix)]
#[test]
fn sysfs_type_identifies_a_renamed_loopback_and_proc_only_traffic() {
    with_sysfs(|root| {
        for (name, kind) in [("loopback0", "772"), ("lo", "1")] {
            let path = root.join(name);
            assert!(std::fs::create_dir(&path).is_ok());
            assert!(std::fs::write(path.join("type"), kind).is_ok());
        }
        let text = [
            HEADER,
            &counters("loopback0", "100", "200"),
            &counters("lo", "1", "2"),
            &counters("veth10", "3", "6"),
        ]
        .concat();
        let sample = maint_posix::sample_linux_network(&text, root);
        assert_eq!((sample.rx_bytes, sample.tx_bytes), (4, 8));
        assert_eq!(sample.interfaces.len(), 1);
        assert_eq!(sample.interfaces[0].name, "lo");
        assert_eq!(sample.interfaces[0].tx_bytes, Some(2));
    });
}

#[test]
fn live_counters_reject_partial_tables_and_accept_loopback_only() {
    use maint_posix::proc_probes::checked_network_traffic;
    let idle = [HEADER, &counters("lo", "300", "900")].concat();
    assert_eq!(
        checked_network_traffic(&idle, "lo"),
        Some(maint_core::NetworkTrafficCounters::default())
    );
    assert_eq!(checked_network_traffic("", "lo"), None);
    assert_eq!(checked_network_traffic(HEADER, "lo"), None);
    assert_eq!(checked_network_traffic(&idle, "other"), None);
    let bad = [idle.as_str(), &counters("eth0", "88", "invalid")].concat();
    assert_eq!(checked_network_traffic(&bad, "lo"), None);
    let sample = [idle.as_str(), &counters("eth0", "88", "100")].concat();
    assert_eq!(
        checked_network_traffic(&sample, "lo"),
        Some(maint_core::NetworkTrafficCounters {
            rx_bytes: 88,
            tx_bytes: 100
        })
    );
}

#[test]
fn live_counters_reject_short_rows_and_aggregate_overflow() {
    use maint_posix::proc_probes::checked_network_traffic;
    let valid = [
        HEADER,
        &counters("lo", "7", "1"),
        &counters("eth0", "1", "1"),
    ]
    .concat();
    for row in [
        "eth1: 1 0 0 0 0 0 0 0 2\n",
        "eth1: 1 0 0 0 0 0 0 0 2 0 0 0 0 0 0 x\n",
        &counters("eth1", "18446744073709551615", "0"),
        &counters("eth1", "0", "18446744073709551615"),
        &counters("lo", "0", "0"),
    ] {
        assert_eq!(
            checked_network_traffic(&format!("{valid}{row}"), "lo"),
            None,
            "{row}"
        );
    }
    assert_eq!(checked_network_traffic(valid.trim_end(), "lo"), None);
}
