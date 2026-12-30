use maint_posix::proc_probes::{parse_physical_memory, parse_uptime_seconds};

#[test]
fn proc_memory_distinguishes_missing_invalid_and_real_zero() {
    let actual =
        parse_physical_memory("MemFree: 4 kB\nMemAvailable: 0 kB\nMemTotal: 8796093022209 kB\n");
    assert!(actual.is_ok());
    let Ok(m) = actual else { return };
    assert_eq!(m.total_bytes, 9_007_199_254_742_016);
    assert_eq!(m.available_bytes, 0);
    for bad in [
        "",
        "MemTotal: 128 kB",
        "MemAvailable: 12 kB",
        "MemTotal: 0 kB\nMemAvailable: 0 kB",
        "MemTotal: 1 kB\nMemAvailable: 2 kB",
        "MemTotal: 10 MB\nMemAvailable: 1 kB",
        "MemTotal: 10 kB\nMemAvailable: +1 kB",
        "MemTotal: 10 kB\nMemAvailable: 1 kB\nMemAvailable: 2 kB",
        "MemTotal: 18014398509481984 kB\nMemAvailable: 1 kB",
    ] {
        assert!(parse_physical_memory(bad).is_err(), "{bad}");
    }
}
#[test]
fn proc_uptime_floors_only_valid_fractions() {
    assert_eq!(
        parse_uptime_seconds("9.999999999999999999 23.0").ok(),
        Some(9)
    );
    assert_eq!(parse_uptime_seconds("0.01 0.00").ok(), Some(0));
    for bad in ["NaN", "inf", "-1.5", "0.", "2.3.4", "18446744073709551616"] {
        assert!(parse_uptime_seconds(bad).is_err());
    }
}
