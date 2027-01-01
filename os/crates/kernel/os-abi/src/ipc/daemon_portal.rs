//! Headless 4-page (16 KiB) Ring 1 `SYSD` <-> isolated `SystemDaemon` (`LOGD` / `STORAGED` / `COMPD`)
//! shared-memory RPC portal ABI (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Layout inside both the daemon's isolated PML4 (`KERN_DAEMON_PORTAL_VA`) and `sysd`'s per-slot
//! alias (`KERN_RING1_CLIENT_PORTAL_BASE_VA + slot * STRIDE`):
//! - Page 0 (`+0x0000`, `R1:RO | Daemon:RO`): Domain A read-only kernel snapshot alias.
//! - Page 1 (`+0x1000`, `R1:RW | Daemon:RO`): `DaemonCallFrame` (128 B, `sysd -> daemon`).
//! - Page 2 (`+0x2000`, `R1:RO | Daemon:RW`): `DaemonReplyFrame` (128 B, `daemon -> sysd`).
//! - Page 3 (`+0x3000`, `R1:RW | Daemon:RW`): 4 KiB bulk payload/vault/tail exchange buffer.

use crate::codec::{Crc32cHasher, write_bytes};
use crate::compositor_abi::{SURFACE_LEASE_MAX_OCCLUDERS, SurfaceLease};
use crate::constants::{ABI_VERSION, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};
use crate::display_abi::DirtyRect;
use crate::error::KernelErrorCode;
use crate::syscall_abi::pack_dirty_rect_u64;

/// Magic identifying `DaemonCallFrame` and `DaemonReplyFrame` (`"GDM1"`).
pub const ABI_DAEMON_PORTAL_MAGIC: u32 = u32::from_le_bytes(*b"GDM1");

/// `GDM2` 8-slot pipelined Call/Reply ring offsets inside existing Page 1 & Page 2 (`+0` extra pages).
/// Slot 0 at offset `0` remains 100% backward-compatible with `GDM1` single-shot RPC.
pub const GDM2_PIPE_RING_SLOTS: usize = 8;
pub const GDM2_PIPE_RING_OFF: usize = 128;
pub const GDM2_PIPE_PROD_HEAD_OFF: usize = 128 + GDM2_PIPE_RING_SLOTS * 128;
pub const GDM2_PIPE_CONS_TAIL_OFF: usize = GDM2_PIPE_PROD_HEAD_OFF + 64;

const _: () = {
    assert!(GDM2_PIPE_PROD_HEAD_OFF == 1152);
    assert!(GDM2_PIPE_CONS_TAIL_OFF == 1216);
    assert!(GDM2_PIPE_CONS_TAIL_OFF + 64 <= 4096);
};

/// Canonical isolated Ring 1 service daemon kinds.
pub const DAEMON_SERVICE_LOGD: u8 = 1;
pub const DAEMON_SERVICE_STORAGED: u8 = 2;
pub const DAEMON_SERVICE_COMPD: u8 = 3;
pub const DAEMON_SERVICE_DEVMGRD: u8 = 4;
pub const DAEMON_SERVICE_FONTD: u8 = 5;

/// Common single-writer cutover & liveness opcodes shared by all Ring 1 daemons.
pub const DAEMON_OP_PING: u16 = 0x0001;
pub const DAEMON_OP_ACTIVATE_GEN: u16 = 0x0002;
pub const DAEMON_OP_FREEZE_AND_DRAIN: u16 = 0x0003;

/// Typed `LOGD.ELF` service opcodes (`service_kind == DAEMON_SERVICE_LOGD`).
pub const LOGD_OP_RECORD_GOS1: u16 = 0x0101;
pub const LOGD_OP_RECORD_OP_DAG: u16 = 0x0102;
pub const LOGD_OP_RECORD_DUAL_TIER: u16 = 0x0103;
pub const LOGD_OP_ENCODE_VAULTS: u16 = 0x0104;
pub const LOGD_OP_QUERY_DIGEST_AND_TAIL: u16 = 0x0105;
/// Inform `LOGD.ELF` whether the durable audit persistence sink (`STORAGED.ELF`) is ready
/// and advance the durably flushed audit watermark (`args[0] = ready_u64`, `args[1] = flushed_seq`).
pub const LOGD_OP_SET_DURABILITY_STATE: u16 = 0x0106;
/// `DaemonCallFrame::flags` bit marking an audit-critical governance record requiring durable ACK.
pub const LOGD_FLAG_AUDIT_CRITICAL: u8 = 1 << 0;
/// `DaemonCallFrame::flags` bit marking an emergency revocation/halt audit record that MUST remain
/// unblocked even when durable persistence is temporarily unavailable (`TRACE_AND_RECOVERY.md §2`).
pub const LOGD_FLAG_EMERGENCY_REVOKE: u8 = 1 << 1;
/// `DaemonCallFrame::flags` capability bit authorizing log digest/tail READ (`QUERY_DIGEST_AND_TAIL`).
pub const LOGD_FLAG_CAP_READ: u8 = 1 << 2;
/// `DaemonCallFrame::flags` capability bit authorizing bulk vault EXPORT (`ENCODE_VAULTS`),
/// strictly separated from READ authorization (`TRACE_AND_RECOVERY.md §2`).
pub const LOGD_FLAG_CAP_EXPORT: u8 = 1 << 3;

/// Typed `STORAGED.ELF` service opcodes (`service_kind == DAEMON_SERVICE_STORAGED`).
pub const STORAGED_OP_ATTACH_RECOVER: u16 = 0x0201;
pub const STORAGED_OP_QUERY_DIGEST: u16 = 0x0202;
pub const STORAGED_OP_MOUNT_PREVIEW: u16 = 0x0203;
pub const STORAGED_OP_MOUNT_COMMIT: u16 = 0x0204;
pub const STORAGED_OP_UNMOUNT: u16 = 0x0205;
pub const STORAGED_OP_LIST_PROJECTION: u16 = 0x0206;
pub const STORAGED_OP_CREATE_ENTRY: u16 = 0x0207;
pub const STORAGED_OP_FLUSH_SYNC: u16 = 0x0208;
pub const STORAGED_OP_PERSIST_JOURNAL: u16 = 0x0209;
pub const STORAGED_OP_STAT_MEDIA: u16 = 0x020A;
pub const STORAGED_OP_FORMAT_EXPLICIT: u16 = 0x020B;
pub const STORAGED_OP_SNAPSHOT_CREATE: u16 = 0x020C;
pub const STORAGED_OP_SNAPSHOT_READ: u16 = 0x020D;
/// Durably upsert an idempotent 64 B `DurableEffectReceipt` into CoW `0x0001_0031` + flush.
pub const STORAGED_OP_RECEIPT_UPSERT: u16 = 0x020E;
/// Query or explicitly reconcile an `Unknown` persisted `DurableEffectReceipt` across reboots.
pub const STORAGED_OP_RECEIPT_QUERY: u16 = 0x020F;
/// Control & durably persist decoupled OS / Terminal A/B upgrade FSM (`0x0001_0030`).
pub const STORAGED_OP_UPGRADE_CTL: u16 = 0x0210;
/// `DaemonCallFrame::flags` bit requiring an active RW mount before any object/catalog mutation.
pub const STORAGED_FLAG_REQUIRE_RW_MOUNT: u8 = 1 << 0;
/// `DaemonCallFrame::flags` bit strictly scoping Ring 1 internal system metadata persistence.
/// Rejected (`PermissionDenied`) whenever `obj_id` is not an allowlisted system metadata object.
pub const STORAGED_FLAG_SYS_JOURNAL_INTERNAL: u8 = 1 << 1;
/// Lower bound of user/volume object IDs that unconditionally require a verified active RW mount.
pub const STORAGED_USER_OBJ_ID_MIN: u64 = 0x2000;
/// Reserved internal system metadata sentinel ID for Ring 1 boot persistence selfchecks.
pub const DIAG_SELFCHECK_SENTINEL_OBJ_ID: u64 = 0x0001_000F;

/// Returns `true` strictly for Ring 1 allowlisted internal system metadata object IDs.
/// Every other object ID (including user volume objects `>= 0x2000` and `0x4F42_4A31_*`)
/// unconditionally requires an active verified RW mount (`verify_rw_mount_active`).
#[inline]
#[must_use]
pub const fn is_storaged_system_metadata_obj(obj_id: u64) -> bool {
    matches!(
        obj_id,
        0 | 0x1002
            | 0x1003
            | 0x0001_0001
            | 0x0001_0002
            | DIAG_SELFCHECK_SENTINEL_OBJ_ID
            | 0x0001_0020..=0x0001_0023
            | 0x0001_0030..=0x0001_003F
            | 0x4341_544C_0000_0001
    )
}

/// Typed `COMPD.ELF` service opcodes (`service_kind == DAEMON_SERVICE_COMPD`).
pub const COMPD_OP_UPSERT_LAYER: u16 = 0x0301;
pub const COMPD_OP_REMOVE_PID: u16 = 0x0302;
pub const COMPD_OP_SYNC_MODAL_STATE: u16 = 0x0303;
pub const COMPD_OP_SUBMIT_ANIM: u16 = 0x0304;
pub const COMPD_OP_STEP_TICK_EXPORT_LEASES: u16 = 0x0305;
pub const COMPD_OP_COMMIT_FRAME: u16 = 0x0306;
pub const COMPD_OP_QUERY_DIGEST: u16 = 0x0307;
pub const COMPD_OP_PROBE_OVERLAY_DENIED: u16 = 0x0308;
pub const COMPD_OP_MOVE_CURSOR: u16 = 0x0309;
pub const COMPD_OP_SET_REFRESH_HZ: u16 = 0x030A;
pub const COMPD_OP_SET_SHELL_LAYER: u16 = 0x030B;
pub const COMPD_OP_HIT_TEST: u16 = 0x030C;
pub const COMPD_OP_QUERY_DAMAGE_STATS: u16 = 0x030D;

/// Typed `DEVMGRD.ELF` (`svc.devmgr`) service opcodes (`service_kind == DAEMON_SERVICE_DEVMGRD`).
pub const DEVMGRD_OP_SYNC_INVENTORY: u16 = 0x0401;
pub const DEVMGRD_OP_RECORD_DRV_HEALTH: u16 = 0x0402;
pub const DEVMGRD_OP_QUERY_DIGEST: u16 = 0x0403;
pub const DEVMGRD_OP_BIND_DEVICE: u16 = 0x0404;
pub const DEVMGRD_OP_QUARANTINE_DEVICE: u16 = 0x0405;
pub const DEVMGRD_OP_QUERY_REGISTRY_TABLE: u16 = 0x0406;

/// Packed 16-byte wire record for one `DEVMGRD.ELF` authoritative driver registry entry
/// (`24 x 16 B = 384 B` inside Page 3 bulk payload).
pub const DEVMGR_ENTRY_WIRE_BYTES: usize = 16;

/// Decoded tuple for one 16-byte `DEVMGRD.ELF` registry wire record:
/// `(device_uid, grant_epoch, cluster, mount_policy, isolation_tier, state, restart_count, flags)`.
pub type DecodedDevmgrEntry16 = (u32, u32, u8, u8, u8, u8, u16, u16);

/// Encode one authoritative device binding record into `out[..16]`.
// ALLOW_REASON: flat zero-alloc bare-metal wire encoder avoids constructing an intermediate struct.
#[allow(clippy::too_many_arguments)]
pub fn encode_devmgr_entry_16(
    device_uid: u32,
    grant_epoch: u32,
    cluster: u8,
    mount_policy: u8,
    isolation_tier: u8,
    state: u8,
    restart_count: u16,
    flags: u16,
    out: &mut [u8],
) -> bool {
    if out.len() < DEVMGR_ENTRY_WIRE_BYTES {
        return false;
    }
    let _ = write_bytes(out, 0, &device_uid.to_le_bytes());
    let _ = write_bytes(out, 4, &grant_epoch.to_le_bytes());
    out[8] = cluster;
    out[9] = mount_policy;
    out[10] = isolation_tier;
    out[11] = state;
    let _ = write_bytes(out, 12, &restart_count.to_le_bytes());
    let _ = write_bytes(out, 14, &flags.to_le_bytes());
    true
}

/// Decode one authoritative 16-byte device binding record exported by `DEVMGRD.ELF`.
#[must_use]
pub fn decode_devmgr_entry_16(src: &[u8]) -> Option<DecodedDevmgrEntry16> {
    let b = src.first_chunk::<DEVMGR_ENTRY_WIRE_BYTES>()?;
    Some((
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        u16::from_le_bytes([b[12], b[13]]),
        u16::from_le_bytes([b[14], b[15]]),
    ))
}

/// Typed `FONTD.ELF` (`svc.font`) read-only A8 glyph & optical icon mask service opcodes.
pub const FONTD_OP_BAKE_GLYPH_A8: u16 = 0x0501;
pub const FONTD_OP_BAKE_ICON_A8: u16 = 0x0502;
pub const FONTD_OP_QUERY_DIGEST: u16 = 0x0503;
pub const FONTD_OP_BAKE_ASCII_ATLAS: u16 = 0x0504;
pub const FONTD_OP_EXPORT_SHARED_ATLAS: u16 = 0x0505;

/// Exact wire size of one full 64 B `SurfaceLease` record inside Page 3 (`8 x 64 B = 512 B`).
pub const SURFACE_LEASE_WIRE_BYTES: usize = 64;

/// Encode one full 64 B `SurfaceLease` (including `owner_gen`, `z_tier`, `sub_order`, and all
/// 5 `occluders`) into Page 3 bulk payload without unsafe pointer casts.
pub fn encode_surface_lease_64(lease: &SurfaceLease, out: &mut [u8]) -> bool {
    if out.len() < SURFACE_LEASE_WIRE_BYTES {
        return false;
    }
    let _ = write_bytes(out, 0, &lease.surface_id.to_le_bytes());
    let _ = write_bytes(out, 4, &lease.owner_gen.to_le_bytes());
    let _ = write_bytes(out, 8, &lease.owner_pid.to_le_bytes());
    out[10] = lease.z_tier;
    out[11] = lease.occluder_count;
    out[12] = lease.active;
    out[13] = lease.sub_order;
    let _ = write_bytes(out, 14, &lease.reserved0.to_le_bytes());
    let _ = write_bytes(out, 16, &pack_dirty_rect_u64(lease.clip_rect).to_le_bytes());
    let mut k = 0usize;
    while k < SURFACE_LEASE_MAX_OCCLUDERS {
        let _ = write_bytes(
            out,
            24 + k * 8,
            &pack_dirty_rect_u64(lease.occluders[k]).to_le_bytes(),
        );
        k += 1;
    }
    true
}

/// Decode one full 64 B `SurfaceLease` exported by `COMPD.ELF` over Page 3.
#[must_use]
pub fn decode_surface_lease_64(src: &[u8]) -> Option<SurfaceLease> {
    let b = src.first_chunk::<SURFACE_LEASE_WIRE_BYTES>()?;
    if usize::from(b[11]) > SURFACE_LEASE_MAX_OCCLUDERS {
        return None;
    }
    let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
    let rect_at = |o: usize| DirtyRect {
        x: u16_at(o),
        y: u16_at(o + 2),
        width: u16_at(o + 4),
        height: u16_at(o + 6),
    };
    let mut lease = SurfaceLease {
        surface_id: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        owner_gen: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        owner_pid: u16_at(8),
        z_tier: b[10],
        occluder_count: b[11],
        active: b[12],
        sub_order: b[13],
        reserved0: u16_at(14),
        clip_rect: rect_at(16),
        occluders: [DirtyRect::ZERO; SURFACE_LEASE_MAX_OCCLUDERS],
    };
    let mut k = 0usize;
    while k < SURFACE_LEASE_MAX_OCCLUDERS {
        lease.occluders[k] = rect_at(24 + k * 8);
        k += 1;
    }
    Some(lease)
}

/// Decode up to `expected` 64 B `SurfaceLease` records from a Page-3 bulk slice directly into `out`.
#[cfg_attr(target_os = "none", inline(never))]
pub fn decode_surface_leases_batch(src: &[u8], expected: usize, out: &mut [SurfaceLease]) -> usize {
    let mut written = 0usize;
    for chunk in src.as_chunks::<SURFACE_LEASE_WIRE_BYTES>().0 {
        if written >= expected || written >= out.len() {
            break;
        }
        if let Some(lease) = decode_surface_lease_64(chunk) {
            out[written] = lease;
            written += 1;
        }
    }
    written
}

/// Reply status flag indicating the daemon is active and accepting its bound `write_gen`.
pub const DAEMON_STATE_ACTIVE: u8 = 1 << 0;
/// Reply status flag indicating the daemon has frozen intake for cutover/drain.
pub const DAEMON_STATE_FROZEN: u8 = 1 << 1;

const RO: u8 = KERN_PAGE_PERM_READ;
const RW: u8 = KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE;

/// Compact 4-page headless portal permission table: `(page_idx, daemon_perms, sysd_perms)`.
pub const DAEMON_PORTAL_PAGE_PERMS: [(u8, u8, u8); 4] =
    [(0, RO, RO), (1, RO, RW), (2, RW, RO), (3, RW, RW)];

/// 128-byte `sysd -> daemon` RPC request frame in Page 1 (`R1:RW | Daemon:RO`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonCallFrame {
    pub magic: u32,
    pub abi_version: u16,
    pub service_kind: u8,
    pub flags: u8,
    pub req_seq: u32,
    pub write_gen: u32,
    pub op_code: u16,
    pub caller_domain: u16,
    pub payload_len: u32,
    pub args: [u64; 8],
    pub reserved0: [u64; 4],
    pub crc32c: u32,
    pub reserved1: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DaemonCallFrame>() == 128);
    assert!(core::mem::align_of::<DaemonCallFrame>() == 64);
    assert!(core::mem::offset_of!(DaemonCallFrame, crc32c) == 120);
};

impl Default for DaemonCallFrame {
    fn default() -> Self {
        Self::empty()
    }
}

#[inline(never)]
fn crc_daemon_frame(hdr: [u32; 6], w1: &[u64], bytes: &[u8], w2: &[u64]) -> u32 {
    let mut h = Crc32cHasher::new();
    h.write_u32_words(&hdr);
    for &w in w1 {
        h.write_u64(w);
    }
    if !bytes.is_empty() {
        h.write_bytes(bytes);
    }
    for &w in w2 {
        h.write_u64(w);
    }
    h.finish()
}

impl DaemonCallFrame {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: ABI_DAEMON_PORTAL_MAGIC,
            abi_version: ABI_VERSION,
            service_kind: 0,
            flags: 0,
            req_seq: 0,
            write_gen: 0,
            op_code: 0,
            caller_domain: 0,
            payload_len: 0,
            args: [0; 8],
            reserved0: [0; 4],
            crc32c: 0,
            reserved1: 0,
        }
    }

    #[must_use]
    pub fn compute_crc(&self) -> u32 {
        crc_daemon_frame(
            [
                self.magic,
                u32::from(self.abi_version)
                    | (u32::from(self.service_kind) << 16)
                    | (u32::from(self.flags) << 24),
                self.req_seq,
                self.write_gen,
                u32::from(self.op_code) | (u32::from(self.caller_domain) << 16),
                self.payload_len,
            ],
            &self.args,
            &[],
            &self.reserved0,
        )
    }

    pub fn seal_in_place(&mut self) {
        self.magic = ABI_DAEMON_PORTAL_MAGIC;
        self.abi_version = ABI_VERSION;
        self.reserved0 = [0; 4];
        self.reserved1 = 0;
        self.crc32c = self.compute_crc();
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.seal_in_place();
        self
    }

    pub fn validate(&self, expected_service: u8) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_DAEMON_PORTAL_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.service_kind != expected_service
            || self.payload_len as usize > crate::constants::KERN_DAEMON_PORTAL_PAYLOAD_BYTES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.reserved0[0] | self.reserved0[1] | self.reserved0[2] | self.reserved0[3]) != 0
            || self.reserved1 != 0
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.compute_crc() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// Snapshot `self.payload_len` bytes from the shared Page 3 buffer into a private caller buffer
    /// BEFORE semantic parsing and verify optional payload CRC32C (`expected_crc != 0`) so concurrent
    /// peer mutation of Page 3 can never trigger TOCTOU (`SYSTEM_IMPLEMENTATION_DELTA.md §3`).
    pub fn copy_stable_payload(
        &self,
        shared_page3: &[u8],
        dst: &mut [u8],
        expected_payload_crc: u32,
    ) -> Result<usize, KernelErrorCode> {
        let len = self.payload_len as usize;
        if len > crate::constants::KERN_DAEMON_PORTAL_PAYLOAD_BYTES
            || len > shared_page3.len()
            || len > dst.len()
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        if len > 0 {
            dst[..len].copy_from_slice(&shared_page3[..len]);
            if expected_payload_crc != 0
                && crate::codec::crc32c_abi(&dst[..len]) != expected_payload_crc
            {
                return Err(KernelErrorCode::InvalidCrc);
            }
        }
        Ok(len)
    }
}

/// 128-byte `daemon -> sysd` RPC completion & digest frame in Page 2 (`R1:RO | Daemon:RW`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonReplyFrame {
    pub magic: u32,
    pub abi_version: u16,
    pub service_kind: u8,
    pub state_flags: u8,
    pub resp_seq: u32,
    pub write_gen: u32,
    pub status: u16,
    pub reserved0: u16,
    pub payload_len: u32,
    pub results: [u64; 4],
    pub digest: [u8; 32],
    pub reserved1: [u64; 4],
    pub crc32c: u32,
    pub reserved2: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DaemonReplyFrame>() == 128);
    assert!(core::mem::align_of::<DaemonReplyFrame>() == 64);
    assert!(core::mem::offset_of!(DaemonReplyFrame, crc32c) == 120);
};

impl Default for DaemonReplyFrame {
    fn default() -> Self {
        Self::empty()
    }
}

impl DaemonReplyFrame {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: ABI_DAEMON_PORTAL_MAGIC,
            abi_version: ABI_VERSION,
            service_kind: 0,
            state_flags: 0,
            resp_seq: 0,
            write_gen: 0,
            status: 0,
            reserved0: 0,
            payload_len: 0,
            results: [0; 4],
            digest: [0; 32],
            reserved1: [0; 4],
            crc32c: 0,
            reserved2: 0,
        }
    }

    #[must_use]
    pub fn compute_crc(&self) -> u32 {
        crc_daemon_frame(
            [
                self.magic,
                u32::from(self.abi_version)
                    | (u32::from(self.service_kind) << 16)
                    | (u32::from(self.state_flags) << 24),
                self.resp_seq,
                self.write_gen,
                u32::from(self.status) | (u32::from(self.reserved0) << 16),
                self.payload_len,
            ],
            &self.results,
            &self.digest,
            &self.reserved1,
        )
    }

    pub fn seal_in_place(&mut self) {
        self.magic = ABI_DAEMON_PORTAL_MAGIC;
        self.abi_version = ABI_VERSION;
        self.reserved0 = 0;
        self.reserved1 = [0; 4];
        self.reserved2 = 0;
        self.crc32c = self.compute_crc();
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.seal_in_place();
        self
    }

    pub fn validate(&self, expected_service: u8) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_DAEMON_PORTAL_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.service_kind != expected_service
            || self.payload_len as usize > crate::constants::KERN_DAEMON_PORTAL_PAYLOAD_BYTES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0
            || (self.reserved1[0] | self.reserved1[1] | self.reserved1[2] | self.reserved1[3]) != 0
            || self.reserved2 != 0
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.compute_crc() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// Encode a compact summary digest into a caller buffer for readback verification.
    pub fn write_digest_prefix(&self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(32);
        let _ = write_bytes(dst, 0, &self.digest[..n]);
        n
    }
}

/// Unified single-writer generation & freeze admission gate shared by all 5 isolated Ring 1 daemons
/// (`LOGD`, `STORAGED`, `COMPD`, `DEVMGRD`, `FONTD`).
///
/// Enforces strict monotonic generation promotion (`new_gen > active_write_gen && new_gen != 0`),
/// exact-generation write admission (`!frozen && call_gen == active_write_gen`), and fail-closed
/// stale-generation accounting (`0 B` ELF `.data` via `ZERO`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DaemonIntakeGate {
    pub active_write_gen: u32,
    pub rejected_stale_gen: u32,
    pub frozen: bool,
    pub _pad: [u8; 3],
}

const _: () = assert!(core::mem::size_of::<DaemonIntakeGate>() == 12);

impl DaemonIntakeGate {
    pub const ZERO: Self = Self {
        active_write_gen: 0,
        rejected_stale_gen: 0,
        frozen: false,
        _pad: [0; 3],
    };

    /// Strictly promote to a higher non-zero single-writer generation and unfreeze intake.
    pub fn promote(&mut self, new_gen: u32) -> Result<u32, KernelErrorCode> {
        if new_gen == 0 || new_gen <= self.active_write_gen {
            self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.active_write_gen = new_gen;
        self.frozen = false;
        Ok(new_gen)
    }

    /// Enforce active single-writer generation match and optional non-frozen mutation gate.
    pub fn require_active(
        &mut self,
        call_gen: u32,
        allow_frozen: bool,
    ) -> Result<(), KernelErrorCode> {
        if self.active_write_gen == 0 || call_gen != self.active_write_gen {
            self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if self.frozen && !allow_frozen {
            return Err(KernelErrorCode::BackpressureFull);
        }
        Ok(())
    }

    /// Enforce read-only query admission (permits gen=0 before first activation; exact match once active).
    pub fn require_query(&mut self, call_gen: u32) -> Result<(), KernelErrorCode> {
        if self.active_write_gen != 0 && call_gen != self.active_write_gen {
            self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(())
    }

    /// Freeze intake under the active single-writer generation (rejects stale writers).
    pub fn freeze(&mut self, call_gen: u32) -> Result<(), KernelErrorCode> {
        self.require_active(call_gen, true)?;
        self.frozen = true;
        Ok(())
    }

    /// Freeze intake permitting pre-activation drain (`active_write_gen == 0`) as used by `LOGD`.
    pub fn freeze_allow_unactivated(&mut self, call_gen: u32) -> Result<(), KernelErrorCode> {
        self.require_query(call_gen)?;
        self.frozen = true;
        Ok(())
    }

    #[inline]
    #[must_use]
    pub const fn state_flags(&self) -> u8 {
        let mut f = 0u8;
        if self.active_write_gen != 0 {
            f |= DAEMON_STATE_ACTIVE;
        }
        if self.frozen {
            f |= DAEMON_STATE_FROZEN;
        }
        f
    }
}

#[doc(hidden)]
pub(crate) mod root_exports {
    pub use super::super::async_abi::{
        ASYNC_CQE_FLAG_ALL, ASYNC_CQE_FLAG_CANCELLED, ASYNC_SLOT_HINT_NONE, ASYNC_SQE_FLAG_ALL,
        ASYNC_SQE_FLAG_CANCEL_ON_EPOCH, ASYNC_SQE_FLAG_DOORBELL_COALESCE, AsyncCqe, AsyncEventKind,
        AsyncPriorityClass, AsyncSqe, KERN_TIMER_WHEEL_LEVELS, KERN_TIMER_WHEEL_MAX_SPAN_TICKS,
        KERN_TIMER_WHEEL_SHIFT_PER_LEVEL, KERN_TIMER_WHEEL_SLOTS_PER_LEVEL, WaitInterestMask,
        WaitWakeOutcome, WaitWakeReason,
    };
    pub use super::super::batch_ipc::{
        BatchCqe, BatchSqe, FIXED_BUF_FLAG_ALL, FIXED_BUF_FLAG_PINNED, FIXED_BUF_FLAG_READ,
        FIXED_BUF_FLAG_WRITE, FixedBufDesc, KERN_BATCH_SQE_FLAG_ALL, KERN_BATCH_SQE_FLAG_FIXED_BUF,
        KERN_BATCH_SQE_FLAG_MUTATING, KERN_BATCH_SQE_FLAG_WRITE_BUF, KERN_MAX_BATCH_OPS,
    };
    pub use super::super::bus_frame::{BusFrameHeader, OperationManifest, Ring0ClientPort};
    pub use super::super::bus_payload::{
        ActionPayloadView, ElicitationRespondPayload, PayloadCursor, encode_args_tlv,
        find_tlv_value, read_tlv_u8, read_tlv_u32, read_tlv_u64, validate_args_tlv,
    };
    pub use super::super::bus_reply::{BusReplyHeader, CapTransferDesc};
    pub use super::super::client_mailbox::{
        ClientControlMailbox, MAILBOX_EVENT_CONFIG_SYNC, MAILBOX_EVENT_EXPOSE_DAMAGE,
        MAILBOX_EVENT_FOCUS_CHANGED, MAILBOX_EVENT_TOGGLE_QUICK_MENU, MAILBOX_EVENT_WINDOW_RESIZED,
        MAILBOX_WIN_FLAG_BAR_VISIBLE, MAILBOX_WIN_FLAG_FOCUSED, MAILBOX_WIN_FLAG_WINDOWED,
    };
    pub use super::super::console_shm::{
        ConsoleDirtyBatch, ConsoleIpcReply, ConsoleIpcRequest, KERN_USER_EXIT_PORTAL_ERR,
        KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_RING2_TERMINATED, KERN_USER_EXIT_SELFCHECK_OK,
        KERN_USER_EXIT_SYSCALL_OP, KERN_WAIT_FLAG_COMMIT_DIRTY, SHM_INPUT_RING_CONS_TAIL_OFF,
        SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF, SHM_UPCALL_RING_BYTES,
        SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_DROPPED_OFF, SHM_UPCALL_RING_PROD_HEAD_OFF,
        SHM_UPCALL_RING_SLOTS_OFF, SYSD_WAKE_DAEMON_FAULT, SYSD_WAKE_DAEMON_REPLY,
        SYSD_WAKE_DRIVER_FAULT, SYSD_WAKE_IDL_REQUEST, SYSD_WAKE_IDLE_TICK, SYSD_WAKE_RING2_EXITED,
        SYSD_WAKE_RING2_FAULTED, SYSD_WAKE_WATCHDOG_TICK,
    };
    pub use super::super::daemon_portal::{
        ABI_DAEMON_PORTAL_MAGIC, COMPD_OP_QUERY_DAMAGE_STATS, DAEMON_OP_ACTIVATE_GEN,
        DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_PORTAL_PAGE_PERMS, DAEMON_SERVICE_COMPD,
        DAEMON_SERVICE_DEVMGRD, DAEMON_SERVICE_FONTD, DAEMON_SERVICE_LOGD, DAEMON_SERVICE_STORAGED,
        DAEMON_STATE_ACTIVE, DAEMON_STATE_FROZEN, DEVMGR_ENTRY_WIRE_BYTES, DEVMGRD_OP_BIND_DEVICE,
        DEVMGRD_OP_QUARANTINE_DEVICE, DEVMGRD_OP_QUERY_DIGEST, DEVMGRD_OP_QUERY_REGISTRY_TABLE,
        DEVMGRD_OP_RECORD_DRV_HEALTH, DEVMGRD_OP_SYNC_INVENTORY, DIAG_SELFCHECK_SENTINEL_OBJ_ID,
        DaemonCallFrame, DaemonReplyFrame, FONTD_OP_BAKE_ASCII_ATLAS, FONTD_OP_BAKE_GLYPH_A8,
        FONTD_OP_BAKE_ICON_A8, FONTD_OP_EXPORT_SHARED_ATLAS, FONTD_OP_QUERY_DIGEST,
        LOGD_FLAG_AUDIT_CRITICAL, LOGD_FLAG_CAP_EXPORT, LOGD_FLAG_CAP_READ,
        LOGD_FLAG_EMERGENCY_REVOKE, LOGD_OP_ENCODE_VAULTS, LOGD_OP_QUERY_DIGEST_AND_TAIL,
        LOGD_OP_RECORD_DUAL_TIER, LOGD_OP_RECORD_GOS1, LOGD_OP_RECORD_OP_DAG,
        LOGD_OP_SET_DURABILITY_STATE, STORAGED_FLAG_SYS_JOURNAL_INTERNAL,
        STORAGED_OP_RECEIPT_QUERY, STORAGED_OP_RECEIPT_UPSERT, STORAGED_OP_UPGRADE_CTL,
        STORAGED_USER_OBJ_ID_MIN, decode_devmgr_entry_16, encode_devmgr_entry_16,
        is_storaged_system_metadata_obj,
    };
    pub use super::super::descriptors::{
        EndpointDesc, FaultFrame, IpcBufferDesc, MsgTag, NotificationDesc, ReplyDesc,
    };
    pub use super::super::fast_ipc::{FastIpcCapCall, FastIpcReply};
    pub use super::super::lease::{
        CallScopedLease, LEASE_FLAG_ALL, LEASE_FLAG_READ, LEASE_FLAG_WRITE,
    };
    pub use super::super::native_bus::{
        ApprovalAuthority, FrontendKind, LocalHandle, NativeCapRef, NativeOpKind,
        NativeOperationSpec, NativePrincipalRole, NativeReply, NativeRequest, ObjectId,
        ObjectVersion, OperationPhase, approval_action_sha256,
    };
    pub use super::super::operation_abi::{
        AuthenticatedPeer, CatalogEntryState, DataFreshness, DependencyNodeState, MountAccessMode,
        MountLifetime, PLAN_LIFECYCLE_FSM, PlanLifecyclePhase, PrivilegeRing, ProcessRealm,
        ResourceKind, TerminalLifecycleAnchor, TypedResourceRef,
    };
    pub use super::super::pipe_stage_abi::{MAX_SELECT_COLS, PipeStageList, PipeStageSpec};
    pub use super::super::pipeline_abi::{
        PipeCmpOp, PipeStageOpKind, UserJobState, UserSessionScope,
    };
    pub use super::super::service_channel::{
        CachePersistPort, DigestAccelPort, NoopCachePersist, SERVICE_CHAN_FLAG_ALL,
        SERVICE_CHAN_FLAG_FIXED_BUF, SERVICE_CHAN_FLAG_ISOLATED_DMA, SERVICE_CHAN_FLAG_MUTATING,
        ServiceChannelDesc, ServiceState, SoftDigestAccel,
    };
    pub use super::super::upcall_abi::{KernelUpcallEvent, KernelUpcallKind, UpcallRing};
}
