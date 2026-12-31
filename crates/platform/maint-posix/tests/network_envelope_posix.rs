//! Wave 2 POSIX network counter and timezone offset regression tests.

use maint_posix::parse_posix_tz_offset_minutes;

#[test]
fn posix_tz_bias_parses_standard_and_quoted_offsets() -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        ("UTC0", Some(0)),
        ("CST-8", Some(480)),
        ("EST5EDT,M3.2.0,M11.1.0", Some(-300)),
        ("IST-5:30", Some(330)),
        ("<+09>-9", Some(540)),
    ];
    for (spec, expected) in cases {
        let got = parse_posix_tz_offset_minutes(spec);
        if got != expected {
            return Err(format!("TZ `{spec}` expected {expected:?}, got {got:?}").into());
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn posix_net_dev_populates_packets_errors_drops() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let sys_net = tmp.path();
    std::fs::create_dir_all(sys_net.join("eth0"))?;
    std::fs::create_dir_all(sys_net.join("lo"))?;
    std::fs::write(sys_net.join("lo/type"), "772\n")?;
    std::fs::write(sys_net.join("eth0/type"), "1\n")?;
    std::fs::write(sys_net.join("eth0/operstate"), "up\n")?;
    std::fs::write(sys_net.join("eth0/address"), "aa:bb:cc:dd:ee:ff\n")?;
    std::fs::write(sys_net.join("eth0/speed"), "1000\n")?;

    let net_dev = "\
Inter-|   Receive                                                |  Transmit\n\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
    lo:   1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0\n\
  eth0: 500000    1200    3    7    0     0          0         0   250000     800    2    5    0     0       0          0\n";

    let sample = maint_posix::sample_linux_network(net_dev, sys_net);
    if sample.rx_bytes != 500_000 || sample.tx_bytes != 250_000 || sample.interfaces.len() != 1 {
        return Err(format!("unexpected linux network sample: {sample:?}").into());
    }
    let nic = &sample.interfaces[0];
    if nic.rx_packets != Some(1200)
        || nic.tx_packets != Some(800)
        || nic.rx_errors != Some(3)
        || nic.tx_errors != Some(2)
        || nic.rx_drops != Some(7)
        || nic.tx_drops != Some(5)
    {
        return Err(format!("missing packet/error/drop counters: {nic:?}").into());
    }
    Ok(())
}
