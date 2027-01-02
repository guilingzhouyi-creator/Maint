//! Read-only validated firmware topology descriptor (`FirmwareNodeDesc`, 64 B) and
//! arch-neutral `FirmwareTablePort` bridging Ring 0 read-only ACPI/UEFI/SMBIOS/TPM2 tables
//! into Ring 1 control-plane & unprivileged firmware drivers (`#![no_std]`, `#![forbid(unsafe_code)]`).

use core::sync::atomic::{AtomicU32, Ordering};

use crate::codec::{crc32c_abi, write_bytes};
use crate::constants::{
    ABI_FW_NODE_MAGIC, ABI_VERSION, BUS_KIND_FIRMWARE_TABLE, SVC_DEV_FLAG_ACS_ISOLATED,
    SVC_DEV_FLAG_IOMMU_PROTECTED, SVC_FW_FLAG_ALL, SVC_FW_NODE_EXT_BASE,
};
use crate::device_abi::DeviceDesc;
use crate::error::KernelErrorCode;

/// Open firmware node kind identifier (`>= SVC_FW_NODE_EXT_BASE` open for external platforms).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FirmwareNodeKind(pub u16);

impl FirmwareNodeKind {
    pub const ACPI_THERMAL: Self = Self(crate::constants::SVC_FW_NODE_ACPI_THERMAL);
    pub const ACPI_POWER: Self = Self(crate::constants::SVC_FW_NODE_ACPI_POWER);
    pub const SMBIOS_SYS: Self = Self(crate::constants::SVC_FW_NODE_SMBIOS_SYS);
    pub const TPM2_TIS: Self = Self(crate::constants::SVC_FW_NODE_TPM2_TIS);
    pub const UEFI_CAPSULE: Self = Self(crate::constants::SVC_FW_NODE_UEFI_CAPSULE);
    pub const HPET_TIMER: Self = Self(crate::constants::SVC_FW_NODE_HPET_TIMER);

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_external(self) -> bool {
        self.0 >= SVC_FW_NODE_EXT_BASE
    }
}

/// 64-byte cache-line-aligned read-only firmware node exported from Ring 0 verified tables.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FirmwareNodeDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub node_uid: u32,
    pub node_kind: u16,
    pub irq_hint: u16,
    pub acpi_sig: [u8; 4],
    pub policy_tier: u8,
    pub reserved0: [u8; 3],
    pub compat_hash: u64,
    pub reg_base_phys: u64,
    pub reg_len: u64,
    pub aux_meta: u64,
    pub reserved1: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<FirmwareNodeDesc>() == 64);
    assert!(core::mem::align_of::<FirmwareNodeDesc>() == 64);
    assert!(core::mem::offset_of!(FirmwareNodeDesc, crc32c) == 60);
};

impl FirmwareNodeDesc {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            flags: 0,
            node_uid: 0,
            node_kind: 0,
            irq_hint: 0,
            acpi_sig: [0; 4],
            policy_tier: 0,
            reserved0: [0; 3],
            compat_hash: 0,
            reg_base_phys: 0,
            reg_len: 0,
            aux_meta: 0,
            reserved1: 0,
            crc32c: 0,
        }
    }

    #[inline]
    const fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.node_uid.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.node_kind.to_le_bytes());
        let _ = write_bytes(&mut out, 14, &self.irq_hint.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.acpi_sig);
        let _ = write_bytes(
            &mut out,
            20,
            &[
                self.policy_tier,
                self.reserved0[0],
                self.reserved0[1],
                self.reserved0[2],
            ],
        );
        let _ = write_bytes(&mut out, 24, &self.compat_hash.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.reg_base_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.reg_len.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.aux_meta.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved1.to_le_bytes());
        out
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_FW_NODE_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_FW_NODE_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !SVC_FW_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.node_uid == 0 || !FirmwareNodeKind(self.node_kind).is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != [0, 0, 0] || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// Project a validated non-TCB firmware node onto `BusKind::FIRMWARE_TABLE` so Ring 1
    /// `DriverMatchTable` and `DEVICE_FSM` govern it uniformly without special-case branches.
    #[must_use]
    pub fn to_device_desc(&self) -> DeviceDesc {
        DeviceDesc {
            device_uid: self.node_uid,
            bus_kind: BUS_KIND_FIRMWARE_TABLE,
            segment: 0,
            bus_addr_bdf: u32::from(self.node_kind),
            vendor_id: 0,
            device_id: self.node_kind,
            class_code: 0,
            subclass: 0,
            prog_if: self.policy_tier,
            revision: 0,
            bar_count: u8::from(self.reg_base_phys != 0),
            iommu_unit_idx: 0,
            irq_hint: self.irq_hint,
            compat_hash: self.compat_hash,
            bar0_phys: self.reg_base_phys,
            bar0_len: self.reg_len.min(u64::from(u32::MAX)) as u32,
            acs_group_id: self.node_uid,
            flags: SVC_DEV_FLAG_ACS_ISOLATED | SVC_DEV_FLAG_IOMMU_PROTECTED,
            ..DeviceDesc::empty()
        }
        .seal()
    }
}

/// Architecture-neutral read-only firmware table export port implemented by Ring 0 arch crates.
pub trait FirmwareTablePort {
    fn firmware_epoch(&self) -> u64;
    fn snapshot_firmware_nodes(
        &self,
        kind_filter: Option<FirmwareNodeKind>,
        out: &mut [FirmwareNodeDesc],
    ) -> Result<usize, KernelErrorCode>;
}

/// Default firmware node capacity inside Domain A Page 0 (`64 + 8 * 64 = 576 B`).
pub const FW_SNAPSHOT_DEFAULT_MAX_NODES: usize = 8;

/// Lock-free Seqlock firmware node snapshot (`64 + MAX_NODES * 64` bytes; `576 B` for `MAX_NODES=8`)
/// published by Ring 0 at Domain A Page 0 (`offset 3264..3840`, R0 RW | R1 RO | R2 RO).
#[repr(C, align(64))]
pub struct KernelFirmwareSnapshot<const MAX_NODES: usize = FW_SNAPSHOT_DEFAULT_MAX_NODES> {
    seqlock: AtomicU32,
    node_count: AtomicU32,
    acpi_flags: AtomicU32,
    _pad: [u32; 13],
    nodes: [FirmwareNodeDesc; MAX_NODES],
}

const _: () = {
    assert!(core::mem::size_of::<KernelFirmwareSnapshot<8>>() == 576);
    assert!(core::mem::align_of::<KernelFirmwareSnapshot<8>>() == 64);
};

impl<const MAX_NODES: usize> Default for KernelFirmwareSnapshot<MAX_NODES> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const MAX_NODES: usize> KernelFirmwareSnapshot<MAX_NODES> {
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            seqlock: AtomicU32::new(0),
            node_count: AtomicU32::new(0),
            acpi_flags: AtomicU32::new(0),
            _pad: [0; 13],
            nodes: [FirmwareNodeDesc::empty(); MAX_NODES],
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn node_count(&self) -> usize {
        (self.node_count.load(Ordering::Acquire) as usize).min(MAX_NODES)
    }

    #[inline(always)]
    #[must_use]
    pub fn acpi_flags(&self) -> u32 {
        self.acpi_flags.load(Ordering::Acquire)
    }

    /// Reserve and zero-initialize the next boot firmware slot in place (zero 64 B stack staging).
    #[cold]
    pub fn alloc_boot_slot(&mut self) -> Option<&mut FirmwareNodeDesc> {
        let cur = (self.node_count.load(Ordering::Relaxed) as usize).min(MAX_NODES);
        if cur >= MAX_NODES {
            return None;
        }
        self.node_count.store((cur + 1) as u32, Ordering::Relaxed);
        self.nodes[cur] = FirmwareNodeDesc::empty();
        Some(&mut self.nodes[cur])
    }

    /// Append a sealed `FirmwareNodeDesc` during single-writer Ring 0 boot discovery.
    #[cold]
    pub fn push_boot_node(&mut self, node: FirmwareNodeDesc) -> bool {
        if let Some(slot) = self.alloc_boot_slot() {
            *slot = node;
            true
        } else {
            false
        }
    }

    /// Finalize boot firmware publication under Seqlock ordering.
    #[cold]
    pub fn seal_boot_nodes(&mut self, acpi_flags: u32) {
        let s0 = self.seqlock.load(Ordering::Relaxed);
        let odd = (s0 & !1u32).wrapping_add(1);
        self.seqlock.store(odd, Ordering::Release);
        self.acpi_flags.store(acpi_flags, Ordering::Relaxed);
        self.seqlock.store(odd.wrapping_add(1), Ordering::Release);
    }

    /// Publish a validated batch atomically under Seqlock ordering (host/unit tests & runtime).
    pub fn publish_batch(
        &mut self,
        entries: &[FirmwareNodeDesc],
        acpi_flags: u32,
    ) -> Result<usize, KernelErrorCode> {
        if entries.len() > MAX_NODES {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        for n in entries {
            n.validate()?;
        }
        let s0 = self.seqlock.load(Ordering::Relaxed);
        let odd = (s0 & !1u32).wrapping_add(1);
        self.seqlock.store(odd, Ordering::Release);
        let count = entries.len();
        self.nodes[..count].copy_from_slice(entries);
        let mut idx = count;
        while idx < MAX_NODES {
            self.nodes[idx] = FirmwareNodeDesc::empty();
            idx += 1;
        }
        self.node_count.store(count as u32, Ordering::Relaxed);
        self.acpi_flags.store(acpi_flags, Ordering::Relaxed);
        self.seqlock.store(odd.wrapping_add(1), Ordering::Release);
        Ok(count)
    }

    /// Lock-free consistent read of all published firmware nodes.
    /// Returns `(copied_count, acpi_flags)` or `Err(Busy)` on bounded retry exhaustion.
    pub fn read_consistent(
        &self,
        out: &mut [FirmwareNodeDesc],
    ) -> Result<(usize, u32), KernelErrorCode> {
        for _ in 0..8 {
            let s1 = self.seqlock.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let cnt = (self.node_count.load(Ordering::Acquire) as usize).min(MAX_NODES);
            let flags = self.acpi_flags.load(Ordering::Acquire);
            let copy_len = cnt.min(out.len());
            out[..copy_len].copy_from_slice(&self.nodes[..copy_len]);
            core::sync::atomic::fence(Ordering::Acquire);
            if self.seqlock.load(Ordering::Acquire) == s1 {
                return Ok((copy_len, flags));
            }
        }
        Err(KernelErrorCode::Busy)
    }
}

// ── Consolidated Submodule: `op_dag` ─────────────────────────────────────
/// 4-ring causal operation DAG flight recorder (`OpDagNode`, `OpDagRing`, and CRC32C-sealed
/// `BLKDRV.ELF` persistence codec for `DIAG_DAG_VAULT_OBJ_ID = 0x1003`).
///
/// Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero plaintext secret payloads:
/// records only numeric causal edges (`trace_id`, `span_id`, `parent_span_id`, ring, kind, edge,
/// pid, slot, domain, op/vector, error code, numeric args) for deterministic crash/hang replay.
pub mod op_dag {
    use crate::process::kernel_diag::{
        encode_u64_vault_hdr, read_u64_words_le, validate_u64_vault_hdr, write_u64_words_le,
    };

    /// Persistent `BlockPoolStore` CoW object ID for causal operation DAG tail persistence.
    pub const DIAG_DAG_VAULT_OBJ_ID: u64 = 0x1003;
    /// Magic header for persisted causal operation DAG vault binary blob (`"ODAG"`).
    pub const DAG_VAULT_MAGIC: [u8; 4] = *b"ODAG";
    /// Default power-of-two capacity of the HHDM-hosted Ring 0 flight recorder (64 * 64 B = 4 KiB).
    pub const OP_DAG_RING_DEFAULT_SLOTS: usize = 64;
    /// Compact 40-byte wire encoding per DAG node (5 x `u64`; 24 nodes = 972 B < 1 KiB).
    pub const OP_DAG_VAULT_ENTRY_WIRE_BYTES: usize = 40;
    /// 12-byte vault header (`magic[4] + count[2] + reserved[2] + crc32c[4]`).
    pub const OP_DAG_VAULT_HDR_BYTES: usize = 12;

    /// Causal operation kind recorded across Ring 0 / Tier 1 / Ring 1 / Ring 2.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OpDagKind {
        InputHotkey = 0,
        IdlRequest = 1,
        IdlReply = 2,
        ProcSpawn = 3,
        ProcReap = 4,
        FocusSwitch = 5,
        SessionTransition = 6,
        MemPressure = 7,
        MemCompact = 8,
        FaultContain = 9,
        WatchdogAlert = 10,
        DiskPersist = 11,
        MemLeakQuarantine = 12,
        SubtreeCascade = 13,
        LifecycleEvent = 14,
    }

    impl OpDagKind {
        #[inline]
        #[must_use]
        pub const fn from_u8(v: u8) -> Self {
            match v & 0x0F {
                0 => Self::InputHotkey,
                1 => Self::IdlRequest,
                2 => Self::IdlReply,
                3 => Self::ProcSpawn,
                4 => Self::ProcReap,
                5 => Self::FocusSwitch,
                6 => Self::SessionTransition,
                7 => Self::MemPressure,
                8 => Self::MemCompact,
                9 => Self::FaultContain,
                10 => Self::WatchdogAlert,
                11 => Self::DiskPersist,
                12 => Self::MemLeakQuarantine,
                13 => Self::SubtreeCascade,
                _ => Self::LifecycleEvent,
            }
        }
    }

    /// Canonical machine-readable failure/lifecycle reason codes shared across Ring 0/1/2 & COM1.
    #[repr(u16)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum LifecycleFailureReason {
        #[default]
        NormalExit = 0,
        WatchdogL1Throttle = 1,
        WatchdogL2Rerender = 2,
        WatchdogL3HungKill = 3,
        PageFaultTrap = 4,
        MemoryQuotaLeak = 5,
        ParentCascadeExit = 6,
        OrphanReaped = 7,
        ChannelAuthDenied = 8,
        CircuitTripped = 9,
        ReapFailedQuarantine = 10,
    }

    impl LifecycleFailureReason {
        #[inline]
        #[must_use]
        pub const fn pack_com1_meta(
            self,
            ring: u8,
            slot_idx: u8,
            pid: u16,
            parent_pid: u16,
        ) -> u64 {
            ((self as u16) as u64)
                | ((ring as u64) << 16)
                | ((slot_idx as u64) << 24)
                | ((pid as u64) << 32)
                | ((parent_pid as u64) << 48)
        }
    }

    /// Lifecycle transition edge of a causal DAG span.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OpDagEdge {
        Issued = 0,
        Accepted = 1,
        Completed = 2,
        Rejected = 3,
        Faulted = 4,
    }

    impl OpDagEdge {
        #[inline]
        #[must_use]
        pub const fn from_u8(v: u8) -> Self {
            match v & 0x07 {
                0 => Self::Issued,
                1 => Self::Accepted,
                2 => Self::Completed,
                3 => Self::Rejected,
                _ => Self::Faulted,
            }
        }
    }

    /// 64-byte cache-line-aligned causal operation DAG node (`0` sensitive plaintext fields).
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct OpDagNode {
        pub seq: u32,
        pub trace_id: u32,
        pub span_id: u32,
        pub parent_span_id: u32,
        pub tsc_tick: u64,
        pub op_or_vec: u32,
        pub err_code: u16,
        pub pid: u16,
        pub domain_id: u16,
        pub slot_idx: u8,
        /// Low 4 bits = `OpDagKind`, high 4 bits = privilege ring (`0=R0, 1=R1, 2=R2, 3=Drv`).
        pub ring_and_kind: u8,
        pub state_edge: u8,
        pub flags: u8,
        pub _pad: u16,
        pub arg_a: u64,
        pub arg_b: u64,
        pub crc32c: u32,
        pub _tail: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<OpDagNode>() == 64);
        assert!(core::mem::align_of::<OpDagNode>() == 64);
    };

    impl OpDagNode {
        pub const EMPTY: Self = Self {
            seq: 0,
            trace_id: 0,
            span_id: 0,
            parent_span_id: 0,
            tsc_tick: 0,
            op_or_vec: 0,
            err_code: 0,
            pid: 0,
            domain_id: 0,
            slot_idx: 0,
            ring_and_kind: 0,
            state_edge: 0,
            flags: 0,
            _pad: 0,
            arg_a: 0,
            arg_b: 0,
            crc32c: 0,
            _tail: 0,
        };

        #[inline]
        #[must_use]
        pub const fn pack_ring_kind(ring: u8, kind: OpDagKind) -> u8 {
            ((ring & 0x0F) << 4) | ((kind as u8) & 0x0F)
        }

        #[inline]
        #[must_use]
        pub const fn ring(&self) -> u8 {
            (self.ring_and_kind >> 4) & 0x0F
        }

        #[inline]
        #[must_use]
        pub const fn kind(&self) -> OpDagKind {
            OpDagKind::from_u8(self.ring_and_kind)
        }

        #[inline]
        #[must_use]
        pub const fn edge(&self) -> OpDagEdge {
            OpDagEdge::from_u8(self.state_edge)
        }
    }

    /// Fixed-capacity zero-heap causal DAG ring buffer (all-zero `.bss` compatible).
    #[derive(Debug, Clone, Copy)]
    pub struct OpDagRing<const N: usize = 32> {
        head: u32,
        next_trace_id: u32,
        next_span_id: u32,
        last_span_id: u32,
        slots: [OpDagNode; N],
    }

    impl<const N: usize> Default for OpDagRing<N> {
        fn default() -> Self {
            Self::new_zero()
        }
    }

    impl<const N: usize> OpDagRing<N> {
        #[must_use]
        pub const fn new_zero() -> Self {
            Self {
                head: 0,
                next_trace_id: 0,
                next_span_id: 0,
                last_span_id: 0,
                slots: [OpDagNode::EMPTY; N],
            }
        }

        /// Record a causal DAG node, chaining `parent_span_id` (0 -> previous span) and returning `span_id`.
        // ALLOW_REASON: compact zero-alloc causal node recorder avoids temporary stack wrapper copies.
        #[allow(clippy::too_many_arguments)]
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn record(
            &mut self,
            ring: u8,
            kind: OpDagKind,
            edge: OpDagEdge,
            trace_id: u32,
            parent_span_id: u32,
            pid: u16,
            slot_idx: u8,
            domain_id: u16,
            op_or_vec: u32,
            err_code: u16,
            tsc_tick: u64,
            arg_a: u64,
            arg_b: u64,
        ) -> u32 {
            const { assert!(N > 0 && N.is_power_of_two()) };
            let seq = self.head.wrapping_add(1);
            self.head = seq;
            let span_id = self.next_span_id.wrapping_add(1).max(1);
            self.next_span_id = span_id;
            let tr = if trace_id != 0 {
                trace_id
            } else {
                let t = self.next_trace_id.wrapping_add(1).max(1);
                self.next_trace_id = t;
                t
            };
            let par = if parent_span_id != 0 {
                parent_span_id
            } else {
                self.last_span_id
            };
            self.last_span_id = span_id;
            let idx = ((seq.wrapping_sub(1)) as usize) & (N - 1);
            let dst = &mut self.slots[idx];
            *dst = OpDagNode::EMPTY;
            dst.seq = seq;
            dst.trace_id = tr;
            dst.span_id = span_id;
            dst.parent_span_id = par;
            dst.tsc_tick = tsc_tick;
            dst.op_or_vec = op_or_vec;
            dst.err_code = err_code;
            dst.pid = pid;
            dst.domain_id = domain_id;
            dst.slot_idx = slot_idx;
            dst.ring_and_kind = OpDagNode::pack_ring_kind(ring, kind);
            dst.state_edge = edge as u8;
            dst.arg_a = arg_a;
            dst.arg_b = arg_b;
            span_id
        }

        #[inline]
        #[must_use]
        pub const fn total_recorded(&self) -> u32 {
            self.head
        }

        /// Return the `i`-th entry within the last `max_items` chronological nodes (zero stack buffer).
        #[inline]
        #[must_use]
        pub fn recent_count(&self, max_items: usize) -> usize {
            (self.head as usize).min(N).min(max_items)
        }

        #[inline]
        #[must_use]
        pub fn get_recent(&self, total: usize, idx_in_window: usize) -> Option<&OpDagNode> {
            const { assert!(N > 0 && N.is_power_of_two()) };
            if idx_in_window >= total {
                return None;
            }
            let start_seq = self.head.wrapping_sub(total as u32);
            let slot = (start_seq.wrapping_add(idx_in_window as u32) as usize) & (N - 1);
            Some(&self.slots[slot])
        }

        /// Snapshot the most recent nodes in chronological order into `out` and return copied count.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn snapshot_recent(&self, out: &mut [OpDagNode]) -> usize {
            let take = self.recent_count(out.len());
            let mut i = 0usize;
            while i < take {
                if let Some(n) = self.get_recent(take, i) {
                    out[i] = *n;
                }
                i += 1;
            }
            take
        }
        /// Encode up to 16 recent causal DAG nodes directly into `out` (zero intermediate node array).
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn encode_recent_vault(&self, max_nodes: usize, out: &mut [u8]) -> usize {
            if out.len() < OP_DAG_VAULT_HDR_BYTES {
                return 0;
            }
            let max_e =
                out.len().saturating_sub(OP_DAG_VAULT_HDR_BYTES) / OP_DAG_VAULT_ENTRY_WIRE_BYTES;
            let count = self.recent_count(max_nodes.min(24).min(max_e));
            let mut off = OP_DAG_VAULT_HDR_BYTES;
            let mut i = 0usize;
            while i < count {
                if let Some(n) = self.get_recent(count, i) {
                    encode_one_dag_node(n, out, off);
                    off += OP_DAG_VAULT_ENTRY_WIRE_BYTES;
                }
                i += 1;
            }
            encode_u64_vault_hdr(DAG_VAULT_MAGIC, count, off - OP_DAG_VAULT_HDR_BYTES, out)
        }
    }

    fn encode_one_dag_node(n: &OpDagNode, out: &mut [u8], off: usize) {
        let words = [
            u64::from(n.seq) | (u64::from(n.trace_id) << 32),
            u64::from(n.span_id) | (u64::from(n.parent_span_id) << 32),
            u64::from(n.op_or_vec) | (u64::from(n.err_code) << 32) | (u64::from(n.pid) << 48),
            u64::from(n.domain_id)
                | (u64::from(n.slot_idx) << 16)
                | (u64::from(n.ring_and_kind) << 24)
                | (u64::from(n.state_edge) << 32)
                | (u64::from(n.flags) << 40),
            n.arg_a,
        ];
        write_u64_words_le(out, off, &words);
    }

    /// Encode up to 24 causal DAG nodes into a CRC32C-sealed compact binary vault (`0` heap).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn encode_op_dag_vault(nodes: &[OpDagNode], out: &mut [u8]) -> usize {
        if out.len() < OP_DAG_VAULT_HDR_BYTES {
            return 0;
        }
        let max_entries =
            out.len().saturating_sub(OP_DAG_VAULT_HDR_BYTES) / OP_DAG_VAULT_ENTRY_WIRE_BYTES;
        let count = nodes.len().min(24).min(max_entries);
        let mut off = OP_DAG_VAULT_HDR_BYTES;
        let mut i = 0usize;
        while i < count {
            encode_one_dag_node(&nodes[i], out, off);
            off += OP_DAG_VAULT_ENTRY_WIRE_BYTES;
            i += 1;
        }
        encode_u64_vault_hdr(DAG_VAULT_MAGIC, count, off - OP_DAG_VAULT_HDR_BYTES, out)
    }

    /// Decode and CRC32C-verify a persisted causal DAG vault blob (`0` heap, fail-closed).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn decode_op_dag_vault(raw: &[u8], out: &mut [OpDagNode]) -> usize {
        let Some(count) =
            validate_u64_vault_hdr(raw, DAG_VAULT_MAGIC, OP_DAG_VAULT_ENTRY_WIRE_BYTES)
        else {
            return 0;
        };
        let take = count.min(out.len());
        let mut i = 0usize;
        while i < take {
            let off = OP_DAG_VAULT_HDR_BYTES + i * OP_DAG_VAULT_ENTRY_WIRE_BYTES;
            let mut w = [0u64; 5];
            read_u64_words_le(raw, off, &mut w);
            let d = &mut out[i];
            *d = OpDagNode::EMPTY;
            d.seq = w[0] as u32;
            d.trace_id = (w[0] >> 32) as u32;
            d.span_id = w[1] as u32;
            d.parent_span_id = (w[1] >> 32) as u32;
            d.op_or_vec = w[2] as u32;
            d.err_code = ((w[2] >> 32) & 0xFFFF) as u16;
            d.pid = (w[2] >> 48) as u16;
            d.domain_id = (w[3] & 0xFFFF) as u16;
            d.slot_idx = ((w[3] >> 16) & 0xFF) as u8;
            d.ring_and_kind = ((w[3] >> 24) & 0xFF) as u8;
            d.state_edge = ((w[3] >> 32) & 0xFF) as u8;
            d.flags = ((w[3] >> 40) & 0xFF) as u8;
            d.arg_a = w[4];
            i += 1;
        }
        take
    }
}
