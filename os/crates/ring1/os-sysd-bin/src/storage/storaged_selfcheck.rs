//! Dev-mode Mode 9 `STORAGED.ELF` persistence, RO snapshot, mount-plan, and strict
//! RW-mount bypass-denial selfcheck (`#![cfg(feature = "dev-mode")]`, `#![forbid(unsafe_code)]`).

use os_abi::codec::crc32c_abi;
use os_abi::daemon_portal::{
    DAEMON_SERVICE_STORAGED, DIAG_SELFCHECK_SENTINEL_OBJ_ID, STORAGED_FLAG_REQUIRE_RW_MOUNT,
    STORAGED_OP_ATTACH_RECOVER, STORAGED_OP_CREATE_ENTRY, STORAGED_OP_FLUSH_SYNC,
    STORAGED_OP_MOUNT_COMMIT, STORAGED_OP_MOUNT_PREVIEW, STORAGED_OP_PERSIST_JOURNAL,
    STORAGED_OP_UNMOUNT,
};
use os_abi::error::KernelErrorCode;
use os_svc_storage::CATALOG_ROOT_ENTRY_ID;

use crate::SysdRuntimeState;
use crate::storage::blk_transport::{BOOT_PERSIST_POOL_UUID, DiskMediaState};

const TRACE_CODE_STORAGED_PERSIST_OK: u16 = 0xD008;
const TRACE_CODE_STORAGED_REBOOT_RECOVER_OK: u16 = 0xD009;

impl SysdRuntimeState {
    #[cold]
    #[inline(never)]
    fn storaged_m9_status(&mut self, write_gen: u32, op_fl: u32, args: &[u64], pay: &[u8]) -> u16 {
        self.rpc_daemon_flags(
            DAEMON_SERVICE_STORAGED,
            op_fl as u16,
            (op_fl >> 16) as u8,
            write_gen,
            args,
            pay,
            None,
        )
        .err()
        .unwrap_or(0)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn run_storaged_mode9_selfcheck(
        &mut self,
        pid: u16,
        slot: u16,
        dgen: u32,
        write_gen: u32,
        media_state: u8,
    ) {
        const SENTINEL_ID: u64 = DIAG_SELFCHECK_SENTINEL_OBJ_ID;
        const USER_DENY_ID: u32 = 0x2029;
        const SENTINEL: &[u8] = b"GATEOS_M2_SD_V1";
        const NAME43: &[u8] = b"a234567890123456789012345678901234567890123";
        const NAME_CJK: &[u8] =
            "\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}".as_bytes();
        const RO_PATH: &[u8] = b"/mnt/ro";
        const BAD_PATH: &[u8] = b"/mnt/rx";
        const TRAV_PATH: &[u8] = b"/mnt/../bad";

        // Strict RW-mount and path-validation matrix executed after RO mount commit.
        // Payload tags: `0=&[]`, `1=TRAV_PATH`, `2=SENTINEL`, `3=BAD_PATH`, `4=RO_PATH`, `5=NAME43`, `6=NAME_CJK`.
        const PAYS: [&[u8]; 7] = [
            &[],
            TRAV_PATH,
            SENTINEL,
            BAD_PATH,
            RO_PATH,
            NAME43,
            NAME_CJK,
        ];
        const RW_PERSIST_OP: u32 =
            (STORAGED_FLAG_REQUIRE_RW_MOUNT as u32) << 16 | (STORAGED_OP_PERSIST_JOURNAL as u32);
        const STATIC_CHECKS: [(u32, u32, u8, u8, u8, u16); 10] = [
            (
                STORAGED_OP_CREATE_ENTRY as u32,
                CATALOG_ROOT_ENTRY_ID as u32,
                1,
                64,
                5,
                u16::MAX,
            ),
            (
                STORAGED_OP_CREATE_ENTRY as u32,
                CATALOG_ROOT_ENTRY_ID as u32,
                1,
                64,
                6,
                u16::MAX,
            ),
            (STORAGED_OP_PERSIST_JOURNAL as u32, 0, 0, 0, 0, 0),
            (STORAGED_OP_FLUSH_SYNC as u32, 0, 0, 0, 0, 0),
            (
                STORAGED_OP_MOUNT_PREVIEW as u32,
                1,
                101,
                1,
                1,
                KernelErrorCode::InvalidUri.as_u16(),
            ),
            (
                STORAGED_OP_PERSIST_JOURNAL as u32,
                USER_DENY_ID,
                0,
                0,
                2,
                KernelErrorCode::InvalidField.as_u16(),
            ),
            (
                RW_PERSIST_OP,
                USER_DENY_ID,
                1,
                0,
                2,
                KernelErrorCode::InvalidField.as_u16(),
            ),
            (
                RW_PERSIST_OP,
                USER_DENY_ID,
                1,
                1,
                2,
                KernelErrorCode::PermissionDenied.as_u16(),
            ),
            (
                STORAGED_OP_UNMOUNT as u32,
                100,
                1,
                0,
                3,
                KernelErrorCode::ResourceNotFound.as_u16(),
            ),
            (STORAGED_OP_UNMOUNT as u32, 100, 1, 0, 4, 0),
        ];

        // Phase 1: format blank media (boot #1) or recover existing media (boot #2).
        let mut raw = [0u8; 64];
        let (code, mut ok) = if media_state == DiskMediaState::BlankUninitialized as u8 {
            let mut cfg_blob = self.config.settings;
            cfg_blob.settings_epoch = 7;
            let cfg_raw = cfg_blob.encode_bytes();
            let ok = self
                .storaged_simple(
                    STORAGED_OP_ATTACH_RECOVER,
                    write_gen,
                    &[BOOT_PERSIST_POOL_UUID, 1],
                )
                .is_ok_and(|r| r[0] == u64::from(DiskMediaState::Recovered as u8))
                && self.storaged_persist_object(SENTINEL_ID, SENTINEL).is_ok()
                && self.storaged_create_ro_snapshot().is_ok_and(|(sid, _)| {
                    self.storaged_persist_object(SENTINEL_ID, b"M9_OVERWRITE")
                        .is_ok()
                        && self
                            .storaged_read_snapshot_object(sid, SENTINEL_ID, &mut raw)
                            .is_some_and(|n| n == SENTINEL.len() && &raw[..n] == SENTINEL)
                        && self.storaged_persist_object(SENTINEL_ID, SENTINEL).is_ok()
                })
                && self
                    .storaged_persist_object(
                        os_abi::system_settings::SYSTEM_SETTINGS_OBJ_ID,
                        &cfg_raw,
                    )
                    .is_ok();
            if ok {
                self.sync_logd_durability_state(true, 0);
            }
            (TRACE_CODE_STORAGED_PERSIST_OK, ok)
        } else if media_state == DiskMediaState::Recovered as u8 {
            (TRACE_CODE_STORAGED_REBOOT_RECOVER_OK, true)
        } else {
            return;
        };

        // Phase 2: preview RO mount, verify persisted settings & audit critical log, then commit.
        let exp_cat = if code == TRACE_CODE_STORAGED_PERSIST_OK {
            0
        } else {
            KernelErrorCode::ProviderConflict.as_u16()
        };
        let mut mnt = [1u64, 100, 0, 1, u64::from(crc32c_abi(RO_PATH)), 0];
        let digest = self
            .rpc_daemon(
                DAEMON_SERVICE_STORAGED,
                STORAGED_OP_MOUNT_PREVIEW,
                write_gen,
                &mnt[..5],
                RO_PATH,
                None,
            )
            .ok()
            .map_or(0, |(r, _)| r[2]);
        ok = ok
            && digest != 0
            && self
                .read_storaged_settings()
                .is_some_and(|b| b.settings_epoch == 7)
            && self
                .record_audit_critical_to_logd(
                    os_abi::ports::LogSeverity::Warn,
                    os_abi::constants::DOMAIN_STORAGE,
                    0,
                    0xD00D,
                    u64::from(pid),
                    u64::from(write_gen),
                    1,
                )
                .is_ok_and(|ack| ack >= 1)
            && self
                .storaged_read_object(SENTINEL_ID, &mut raw)
                .is_some_and(|n| n == SENTINEL.len() && &raw[..n] == SENTINEL);

        // Phase 3: digest CAS commit, catalog UTF-8 entry bounds, and strict RW-mount denials.
        for &(d, exp) in &[
            (digest ^ 1, KernelErrorCode::StalePolicyEpoch.as_u16()),
            (digest, 0),
        ] {
            mnt[5] = d;
            ok &= self.storaged_m9_status(
                write_gen,
                u32::from(STORAGED_OP_MOUNT_COMMIT),
                &mnt,
                RO_PATH,
            ) == exp;
        }
        for &(op_fl, a0, a1, a2, ptag, raw_exp) in &STATIC_CHECKS {
            let pay = PAYS[usize::from(ptag).min(PAYS.len() - 1)];
            let crc = if pay.is_empty() {
                0
            } else {
                u64::from(crc32c_abi(pay))
            };
            let a64 = match ptag {
                1 => [u64::from(a0), u64::from(a1), 0, u64::from(a2), crc],
                2 => [u64::from(a0), crc, u64::from(a1), u64::from(a2), 0],
                _ => [u64::from(a0), u64::from(a1), u64::from(a2), crc, 0],
            };
            let exp = if raw_exp == u16::MAX {
                exp_cat
            } else {
                raw_exp
            };
            ok &= self.storaged_m9_status(write_gen, op_fl, &a64, pay) == exp;
        }

        // Phase 4: emit signed completion trace upon 100% pass.
        if ok {
            self.emit_daemon_trace_packed(
                pid,
                slot,
                dgen,
                code,
                write_gen,
                SENTINEL.len() as u32,
                0x7F,
            );
        }
    }
}
