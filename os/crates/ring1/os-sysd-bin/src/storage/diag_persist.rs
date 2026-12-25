//! Crash-durable asynchronous anomaly log persistence over `BLKDRV.ELF` (`BlockPoolStore` CoW
//! object `DIAG_LOG_VAULT_OBJ_ID = 0x1002`, CRC32C-sealed, `#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::process::kernel_diag::{
    DIAG_LOG_VAULT_OBJ_ID, decode_anomaly_vault, encode_anomaly_vault,
};
use os_abi::process::sys_log::AnomalyLogRecord;
use os_user_rt::Ring1PortalView;

use crate::storage::state::SysdStorageState;

/// Load surviving persisted anomaly diagnostics from `BLKDRV.ELF` (`0x1002`) at boot.
#[inline(never)]
pub fn load_persisted_diag_vault(
    portal: &mut Ring1PortalView,
    storage: &mut SysdStorageState,
    out: &mut [AnomalyLogRecord],
) -> usize {
    let mut raw = [0u8; 1024];
    let Some(n) = crate::storage::blk_transport::read_blk_object(
        portal,
        storage,
        DIAG_LOG_VAULT_OBJ_ID,
        &mut raw,
    ) else {
        return 0;
    };
    decode_anomaly_vault(&raw[..n], out)
}

/// Asynchronously flush sticky deduplicated anomalies to `BLKDRV.ELF` CoW object `0x1002`.
#[inline(never)]
pub fn persist_diag_vault(
    portal: &mut Ring1PortalView,
    storage: &mut SysdStorageState,
    anomalies: &[AnomalyLogRecord],
) -> bool {
    if anomalies.is_empty() {
        return false;
    }
    let mut raw = [0u8; 1024];
    let n = encode_anomaly_vault(anomalies, &mut raw);
    n > 0
        && crate::storage::blk_transport::put_blk_object(
            portal,
            storage,
            DIAG_LOG_VAULT_OBJ_ID,
            &raw[..n],
        )
}
