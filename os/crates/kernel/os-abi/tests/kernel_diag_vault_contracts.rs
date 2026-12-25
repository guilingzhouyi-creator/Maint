//! Contract tests for Ring 0 `KernelDiagRing<16>` + CRC32C-sealed `DIAG_LOG_VAULT_OBJ_ID` persistence codec.

use os_abi::constants::DOMAIN_COMPOSITOR;
use os_abi::kernel_diag::{
    DIAG_SITE_SURFACE_MODAL_DROP, DIAG_SITE_VSPACE_SPAWN_FAIL, KernelDiagEvent, KernelDiagRing,
    decode_anomaly_vault, encode_anomaly_vault,
};
use os_abi::ports::{EventLogSinkPort, LogSeverity};
use os_abi::process::sys_log::{AnomalyLogRecord, DualTierSystemLog};

#[test]
fn kernel_diag_ring_drains_into_dual_log_and_vault_roundtrips_with_crc() {
    let mut ring = KernelDiagRing::<16>::new_zeroed();
    assert!(ring.push(KernelDiagEvent {
        tsc_tick: 100,
        detail_u64: 0x0080_02A0_0010,
        site_hash: DIAG_SITE_VSPACE_SPAWN_FAIL,
        err_code: 52,
        subsystem_id: DOMAIN_COMPOSITOR,
        pid: 1,
        slot_idx: 5,
        ring_sev: KernelDiagEvent::pack_ring_sev(0, LogSeverity::Error),
        flags: 0,
        pad: [0; 3],
    }));
    // Normal Info event must NOT enter sticky anomaly vault.
    assert!(ring.push(KernelDiagEvent {
        tsc_tick: 120,
        detail_u64: 1,
        site_hash: DIAG_SITE_SURFACE_MODAL_DROP,
        err_code: 0,
        subsystem_id: DOMAIN_COMPOSITOR,
        pid: 2,
        slot_idx: 1,
        ring_sev: KernelDiagEvent::pack_ring_sev(0, LogSeverity::Info),
        flags: 0,
        pad: [0; 3],
    }));

    let mut dual = DualTierSystemLog::<16, 8>::new_zero();
    assert_eq!(ring.drain_into_log(&mut dual), 2);
    assert_eq!(dual.anomalies().len(), 1);
    assert_eq!(dual.stats().active_normal_count, 1);

    // Expire normal logs naturally while sticky anomalies remain untouched.
    assert_eq!(dual.expire_normal_before(200), 1);
    assert_eq!(dual.stats().active_normal_count, 0);
    assert_eq!(dual.anomalies().len(), 1);

    // Encode and decode CRC32C-sealed anomaly vault.
    let mut buf = [0u8; 512];
    let n = encode_anomaly_vault(dual.anomalies(), &mut buf);
    assert!(n > 12);
    let mut decoded = [AnomalyLogRecord::EMPTY; 4];
    let got = decode_anomaly_vault(&buf[..n], &mut decoded);
    assert_eq!(got, 1);
    assert_eq!(decoded[0].site_hash, DIAG_SITE_VSPACE_SPAWN_FAIL);
    assert_eq!(decoded[0].sample_addr, 0x0080_02A0_0010);
    assert!(decoded[0].is_valid());

    // Corrupting 1 payload byte fails closed with 0 decoded records.
    buf[n - 1] ^= 0x5A;
    assert_eq!(decode_anomaly_vault(&buf[..n], &mut decoded), 0);
}
