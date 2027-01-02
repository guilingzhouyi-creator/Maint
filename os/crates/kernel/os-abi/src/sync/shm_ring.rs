//! Strict V2 shared-memory ring layout: 3x64B embedded cache lines + 32B slot headers.
//!
//! `ShmRingHeader` is shared in-memory (at offset 0 of a shared region); producer-owned
//! and consumer-owned lines are disjoint 64-byte cache lines. Atomics use Release/Acquire
//! ordering; producer never writes consumer-owned line fields.

use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

use crate::codec::{crc32c_const, write_bytes};
use crate::constants::{
    ABI_MAX_SHM_PAYLOAD_BYTES, ABI_MAX_SHM_SLOTS, ABI_SHM_CACHE_LINE_BYTES, ABI_SHM_CONFIG_MAGIC,
    ABI_SHM_CONSUMER_MAGIC, ABI_SHM_HEADER_BYTES, ABI_SHM_PRODUCER_MAGIC,
    ABI_SHM_SLOT_HEADER_BYTES, ABI_VERSION,
};
use crate::error::KernelErrorCode;

pub use crate::shm_slot::{ShmFrameSlotHeader, shm_payload_crc32c};
pub use crate::shm_spsc::{LocalSpscConsumer, LocalSpscProducer};

/// Consumer line state.
pub const ABI_SHM_STATE_READY: u8 = 0;
pub const ABI_SHM_STATE_QUARANTINED: u8 = 1;
pub const ABI_SHM_STATE_CLOSED: u8 = 2;

/// Producer-owned 64 B cache line (only producer writes `head_seq`).
#[repr(C, align(64))]
pub struct ProducerLine {
    pub head_seq: AtomicU64,
    pub cached_consumer_seq: AtomicU64,
    pub magic: u32,
    pub version: u16,
    pub flags: u16,
    pub qos_class: u8,
    pub reserved0: u8,
    pub reserved_pad0: u16,
    pub config_crc32c: u32,
    pub line_crc32c: u32,
    pub reserved1: [u8; 28],
}

const _: () = {
    assert!(core::mem::size_of::<ProducerLine>() == ABI_SHM_CACHE_LINE_BYTES);
    assert!(core::mem::align_of::<ProducerLine>() == 64);
};

/// Consumer-owned 64 B cache line (only consumer writes tail/overrun/poison/state).
#[repr(C, align(64))]
pub struct ConsumerLine {
    pub tail_seq: AtomicU64,
    pub cached_producer_seq: AtomicU64,
    pub poison_seq: AtomicU64,
    pub magic: u32,
    pub version: u16,
    pub state: AtomicU8,
    pub reserved0: u8,
    pub overrun_count: AtomicU32,
    pub line_crc32c: u32,
    pub reserved1: [u8; 24],
}

const _: () = {
    assert!(core::mem::size_of::<ConsumerLine>() == ABI_SHM_CACHE_LINE_BYTES);
    assert!(core::mem::align_of::<ConsumerLine>() == 64);
};

/// Read-only config line 64 B.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct ConfigLine {
    pub slot_capacity_bytes: u32,
    pub max_payload_bytes: u32,
    pub max_frame_count: u32,
    pub max_inflight_bytes: u32,
    pub slot_stride_bytes: u32,
    pub header_layout_version: u16,
    pub config_flags: u16,
    pub magic: u32,
    pub version: u16,
    pub reserved0: u16,
    pub config_crc32c: u32,
    pub line_crc32c: u32,
    pub reserved1: [u8; 24],
}

const _: () = {
    assert!(core::mem::size_of::<ConfigLine>() == ABI_SHM_CACHE_LINE_BYTES);
    assert!(core::mem::align_of::<ConfigLine>() == 64);
};

/// Embedded 192 B SHM ring header (3 cache lines).
#[repr(C, align(64))]
pub struct ShmRingHeader {
    pub producer: ProducerLine,
    pub consumer: ConsumerLine,
    pub config: ConfigLine,
}

const _: () = {
    assert!(core::mem::size_of::<ShmRingHeader>() == ABI_SHM_HEADER_BYTES);
    assert!(core::mem::align_of::<ShmRingHeader>() == 64);
    assert!(core::mem::offset_of!(ShmRingHeader, producer) == 0);
    assert!(core::mem::offset_of!(ShmRingHeader, consumer) == 64);
    assert!(core::mem::offset_of!(ShmRingHeader, config) == 128);
};

impl ShmRingHeader {
    /// Initialize a fresh SPSC ring configuration at compile time or runtime.
    #[must_use]
    pub const fn new(
        max_frame_count: u32,
        max_payload_bytes: u32,
        max_inflight_bytes: u32,
    ) -> Self {
        let stride = align_up_u32(
            (ABI_SHM_SLOT_HEADER_BYTES as u32).saturating_add(max_payload_bytes),
            ABI_SHM_CACHE_LINE_BYTES as u32,
        );
        let slot_capacity_bytes = stride.saturating_mul(max_frame_count);
        let config = ConfigLine {
            slot_capacity_bytes,
            max_payload_bytes,
            max_frame_count,
            max_inflight_bytes,
            slot_stride_bytes: stride,
            header_layout_version: ABI_VERSION,
            config_flags: 0,
            magic: ABI_SHM_CONFIG_MAGIC,
            version: ABI_VERSION,
            reserved0: 0,
            config_crc32c: 0,
            line_crc32c: 0,
            reserved1: [0u8; 24],
        };
        let cfg_crc = config_digest(&config);
        let config = ConfigLine {
            config_crc32c: cfg_crc,
            line_crc32c: cfg_crc,
            ..config
        };
        Self {
            producer: ProducerLine {
                head_seq: AtomicU64::new(0),
                cached_consumer_seq: AtomicU64::new(0),
                magic: ABI_SHM_PRODUCER_MAGIC,
                version: ABI_VERSION,
                flags: 0,
                qos_class: 0,
                reserved0: 0,
                reserved_pad0: 0,
                config_crc32c: cfg_crc,
                line_crc32c: 0,
                reserved1: [0u8; 28],
            },
            consumer: ConsumerLine {
                tail_seq: AtomicU64::new(0),
                cached_producer_seq: AtomicU64::new(0),
                poison_seq: AtomicU64::new(0),
                magic: ABI_SHM_CONSUMER_MAGIC,
                version: ABI_VERSION,
                state: AtomicU8::new(ABI_SHM_STATE_READY),
                reserved0: 0,
                overrun_count: AtomicU32::new(0),
                line_crc32c: 0,
                reserved1: [0u8; 24],
            },
            config,
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.config.magic != ABI_SHM_CONFIG_MAGIC || self.config.version != ABI_VERSION {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.config.max_frame_count == 0
            || self.config.max_frame_count as usize > ABI_MAX_SHM_SLOTS
            || self.config.max_frame_count > 64
            || !self.config.max_frame_count.is_power_of_two()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.config.max_payload_bytes == 0
            || self.config.max_payload_bytes > ABI_MAX_SHM_PAYLOAD_BYTES
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        let expected_stride = align_up_u32(
            (ABI_SHM_SLOT_HEADER_BYTES as u32).saturating_add(self.config.max_payload_bytes),
            ABI_SHM_CACHE_LINE_BYTES as u32,
        );
        if self.config.slot_stride_bytes != expected_stride {
            return Err(KernelErrorCode::InvalidField);
        }
        let expected_cap = expected_stride
            .checked_mul(self.config.max_frame_count)
            .ok_or(KernelErrorCode::InvalidLength)?;
        if self.config.slot_capacity_bytes != expected_cap {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.config.config_flags != 0
            || self.config.reserved0 != 0
            || self.config.reserved1.iter().any(|b| *b != 0)
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let digest = config_digest(&self.config);
        if digest != self.config.config_crc32c || digest != self.config.line_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        if self.producer.magic != ABI_SHM_PRODUCER_MAGIC
            || self.consumer.magic != ABI_SHM_CONSUMER_MAGIC
        {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.producer.config_crc32c != digest {
            return Err(KernelErrorCode::InvalidCrc);
        }
        if self.producer.reserved0 != 0
            || self.producer.reserved_pad0 != 0
            || self.producer.reserved1.iter().any(|b| *b != 0)
            || self.consumer.reserved0 != 0
            || self.consumer.reserved1.iter().any(|b| *b != 0)
            || self.producer.flags != 0
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.consumer.state.load(Ordering::Acquire) > ABI_SHM_STATE_CLOSED {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }

    /// Publish produced sequence with Release ordering.
    pub fn publish_head(&self, seq: u64) {
        self.producer.head_seq.store(seq, Ordering::Release);
    }

    /// Observe produced sequence with Acquire ordering.
    #[must_use]
    pub fn observe_head(&self) -> u64 {
        self.producer.head_seq.load(Ordering::Acquire)
    }

    /// Cache consumer sequence (producer side).
    pub fn observe_consumer_tail(&self) -> u64 {
        let t = self.consumer.tail_seq.load(Ordering::Acquire);
        self.producer
            .cached_consumer_seq
            .store(t, Ordering::Relaxed);
        t
    }

    /// Mark consumed sequence with Release ordering (consumer side).
    pub fn publish_tail(&self, seq: u64) {
        self.consumer.tail_seq.store(seq, Ordering::Release);
    }

    /// Producer side (Rigtorp shadow tail): acquire next writable `(seq, slot_idx)` using
    /// `producer.cached_consumer_seq` on the fast path, only reading `ConsumerLine` when
    /// the cached view appears full. Returns `None` when full, misconfigured, or not READY.
    #[inline]
    #[must_use]
    pub fn try_acquire_produce_slot(&self) -> Option<(u64, usize)> {
        let cap = u64::from(self.config.max_frame_count);
        let (head, _) = self.try_acquire_produce_batch(1)?;
        Some((head, (head as usize) & ((cap - 1) as usize)))
    }

    /// Producer side (batch): reserve up to `max_count` contiguous writable slots with one
    /// shadow-tail check, returning `(start_head_seq, granted_count)`.
    #[inline]
    #[must_use]
    pub fn try_acquire_produce_batch(&self, max_count: u64) -> Option<(u64, u64)> {
        let cap = u64::from(self.config.max_frame_count);
        if max_count == 0 || cap == 0 || !cap.is_power_of_two() {
            return None;
        }
        let head = self.producer.head_seq.load(Ordering::Relaxed);
        let cached_tail = self.producer.cached_consumer_seq.load(Ordering::Relaxed);
        let used = head.wrapping_sub(cached_tail);
        if used >= cap {
            return self.try_acquire_produce_batch_slow(head, cap, max_count);
        }
        Some((head, (cap - used).min(max_count)))
    }

    #[inline(never)]
    fn try_acquire_produce_batch_slow(
        &self,
        head: u64,
        cap: u64,
        max_count: u64,
    ) -> Option<(u64, u64)> {
        if self.consumer.state.load(Ordering::Acquire) != ABI_SHM_STATE_READY {
            return None;
        }
        let fresh_tail = self.consumer.tail_seq.load(Ordering::Acquire);
        self.producer
            .cached_consumer_seq
            .store(fresh_tail, Ordering::Relaxed);
        let used = head.wrapping_sub(fresh_tail);
        if used >= cap {
            return None;
        }
        Some((head, (cap - used).min(max_count)))
    }

    /// Consumer side (Rigtorp shadow head): acquire next readable `(seq, slot_idx)` using
    /// `consumer.cached_producer_seq` on the fast path, only reading `ProducerLine` when
    /// the cached view appears empty. Returns `None` when empty, misconfigured, or not READY.
    #[inline]
    #[must_use]
    pub fn try_acquire_consume_slot(&self) -> Option<(u64, usize)> {
        let cap = u64::from(self.config.max_frame_count);
        let (tail, _) = self.try_acquire_consume_batch(1)?;
        Some((tail, (tail as usize) & ((cap - 1) as usize)))
    }

    /// Consumer side (batch): reserve up to `max_count` contiguous readable slots with one
    /// shadow-head check, returning `(start_tail_seq, granted_count)`.
    #[inline]
    #[must_use]
    pub fn try_acquire_consume_batch(&self, max_count: u64) -> Option<(u64, u64)> {
        let cap = u64::from(self.config.max_frame_count);
        if max_count == 0 || cap == 0 || !cap.is_power_of_two() {
            return None;
        }
        let tail = self.consumer.tail_seq.load(Ordering::Relaxed);
        let cached_head = self.consumer.cached_producer_seq.load(Ordering::Relaxed);
        let avail = cached_head.wrapping_sub(tail);
        if avail == 0 || avail > cap {
            return self.try_acquire_consume_batch_slow(tail, cap, max_count);
        }
        Some((tail, avail.min(max_count)))
    }

    #[inline(never)]
    fn try_acquire_consume_batch_slow(
        &self,
        tail: u64,
        cap: u64,
        max_count: u64,
    ) -> Option<(u64, u64)> {
        if self.consumer.state.load(Ordering::Acquire) != ABI_SHM_STATE_READY {
            return None;
        }
        let fresh_head = self.producer.head_seq.load(Ordering::Acquire);
        self.consumer
            .cached_producer_seq
            .store(fresh_head, Ordering::Relaxed);
        let avail = fresh_head.wrapping_sub(tail);
        if avail == 0 || avail > cap {
            return None;
        }
        Some((tail, avail.min(max_count)))
    }

    /// Consumer-side poison handling (only consumer writes ConsumerLine).
    pub fn mark_poisoned(&self, bad_seq: u64, skip_seq: u64) {
        let n = self.consumer.overrun_count.load(Ordering::Relaxed);
        self.consumer
            .overrun_count
            .store(n.saturating_add(1), Ordering::Relaxed);
        self.consumer.poison_seq.store(bad_seq, Ordering::Relaxed);
        self.consumer
            .cached_producer_seq
            .store(skip_seq, Ordering::Relaxed);
        self.consumer
            .state
            .store(ABI_SHM_STATE_QUARANTINED, Ordering::Release);
        self.consumer.tail_seq.store(skip_seq, Ordering::Release);
    }

    /// Recover consumer line after monitor confirms quiescence.
    pub fn recover_consumer(&self) -> Result<(), KernelErrorCode> {
        if self.consumer.state.load(Ordering::Acquire) != ABI_SHM_STATE_QUARANTINED {
            return Err(KernelErrorCode::InvalidField);
        }
        let head = self.producer.head_seq.load(Ordering::Acquire);
        let tail = self.consumer.tail_seq.load(Ordering::Acquire);
        if tail > head {
            return Err(KernelErrorCode::InternalCorruption);
        }
        self.consumer
            .cached_producer_seq
            .store(head, Ordering::Relaxed);
        self.consumer
            .state
            .store(ABI_SHM_STATE_READY, Ordering::Release);
        Ok(())
    }
}

const fn align_up_u32(v: u32, align: u32) -> u32 {
    if align == 0 {
        return v;
    }
    let rem = v % align;
    if rem == 0 {
        v
    } else {
        v.saturating_add(align - rem)
    }
}

const fn config_digest(c: &ConfigLine) -> u32 {
    let mut buf = [0u8; 32];
    let _ = write_bytes(&mut buf, 0, &c.slot_capacity_bytes.to_le_bytes());
    let _ = write_bytes(&mut buf, 4, &c.max_payload_bytes.to_le_bytes());
    let _ = write_bytes(&mut buf, 8, &c.max_frame_count.to_le_bytes());
    let _ = write_bytes(&mut buf, 12, &c.max_inflight_bytes.to_le_bytes());
    let _ = write_bytes(&mut buf, 16, &c.slot_stride_bytes.to_le_bytes());
    let _ = write_bytes(&mut buf, 20, &c.header_layout_version.to_le_bytes());
    let _ = write_bytes(&mut buf, 22, &c.config_flags.to_le_bytes());
    let _ = write_bytes(&mut buf, 24, &c.magic.to_le_bytes());
    let _ = write_bytes(&mut buf, 28, &c.version.to_le_bytes());
    let _ = write_bytes(&mut buf, 30, &c.reserved0.to_le_bytes());
    crc32c_const(&buf)
}

// ── Consolidated Submodule: `shm_spsc` ─────────────────────────────────────
/// Register-resident lock-free SPSC producer/consumer cursors over `ShmRingHeader`.
///
/// Eliminates all per-slot reads of `ConfigLine` (3rd cache line), `ConsumerLine::state`,
/// and redundant memory-atomic round-trips by keeping `(local_head, cached_tail)` in CPU
/// registers and amortizing `Release` fences via explicit batched `commit()`.
pub mod shm_spsc {
    use core::sync::atomic::Ordering;

    use crate::constants::ABI_MAX_SHM_SLOTS;
    use crate::error::KernelErrorCode;
    use crate::shm_ring::{ABI_SHM_STATE_READY, ShmRingHeader};

    /// Register-local SPSC producer cursor with compile-time power-of-two capacity `CAP`.
    pub struct LocalSpscProducer<'a, const CAP: usize> {
        ring: &'a ShmRingHeader,
        local_head: u64,
        cached_tail: u64,
    }

    impl<'a, const CAP: usize> LocalSpscProducer<'a, CAP> {
        const MASK: usize = {
            assert!(CAP > 0 && CAP <= ABI_MAX_SHM_SLOTS && CAP.is_power_of_two());
            CAP - 1
        };

        /// Bind a register-local producer cursor to `ring` after validating capacity & READY state.
        pub fn new(ring: &'a ShmRingHeader) -> Result<Self, KernelErrorCode> {
            let _ = Self::MASK;
            if ring.config.max_frame_count as usize != CAP {
                return Err(KernelErrorCode::InvalidField);
            }
            if ring.consumer.state.load(Ordering::Acquire) != ABI_SHM_STATE_READY {
                return Err(KernelErrorCode::Suspended);
            }
            let local_head = ring.producer.head_seq.load(Ordering::Relaxed);
            let cached_tail = ring.consumer.tail_seq.load(Ordering::Acquire);
            Ok(Self {
                ring,
                local_head,
                cached_tail,
            })
        }

        #[inline]
        #[must_use]
        pub const fn head_seq(&self) -> u64 {
            self.local_head
        }

        /// Reserve one writable `(seq, slot_idx)` using register-only arithmetic on the fast path.
        #[inline]
        #[must_use]
        pub fn try_reserve(&mut self) -> Option<(u64, usize)> {
            if self.local_head.wrapping_sub(self.cached_tail) >= CAP as u64
                && !self.refresh_tail_slow()
            {
                return None;
            }
            let seq = self.local_head;
            self.local_head = seq.wrapping_add(1);
            Some((seq, (seq as usize) & Self::MASK))
        }

        /// Reserve up to `max_count` contiguous writable slots with at most one cross-core refresh.
        /// Returns `(start_seq, granted_count)` and advances the local cursor immediately.
        #[inline]
        #[must_use]
        pub fn try_reserve_batch(&mut self, max_count: usize) -> Option<(u64, usize)> {
            if max_count == 0 {
                return None;
            }
            let mut used = self.local_head.wrapping_sub(self.cached_tail);
            if used >= CAP as u64 {
                if !self.refresh_tail_slow() {
                    return None;
                }
                used = self.local_head.wrapping_sub(self.cached_tail);
            }
            let free = (CAP as u64 - used) as usize;
            let granted = free.min(max_count);
            let start = self.local_head;
            self.local_head = start.wrapping_add(granted as u64);
            Some((start, granted))
        }

        /// Publish all locally reserved slots with a single `Release` fence.
        #[inline]
        pub fn commit(&mut self) {
            self.ring
                .producer
                .head_seq
                .store(self.local_head, Ordering::Release);
        }

        #[inline(never)]
        fn refresh_tail_slow(&mut self) -> bool {
            if self.ring.consumer.state.load(Ordering::Acquire) != ABI_SHM_STATE_READY {
                return false;
            }
            let fresh = self.ring.consumer.tail_seq.load(Ordering::Acquire);
            self.cached_tail = fresh;
            self.local_head.wrapping_sub(fresh) < CAP as u64
        }
    }

    /// Register-local SPSC consumer cursor with compile-time power-of-two capacity `CAP`.
    pub struct LocalSpscConsumer<'a, const CAP: usize> {
        ring: &'a ShmRingHeader,
        local_tail: u64,
        cached_head: u64,
    }

    impl<'a, const CAP: usize> LocalSpscConsumer<'a, CAP> {
        const MASK: usize = {
            assert!(CAP > 0 && CAP <= ABI_MAX_SHM_SLOTS && CAP.is_power_of_two());
            CAP - 1
        };

        /// Bind a register-local consumer cursor to `ring` after validating capacity & READY state.
        pub fn new(ring: &'a ShmRingHeader) -> Result<Self, KernelErrorCode> {
            let _ = Self::MASK;
            if ring.config.max_frame_count as usize != CAP {
                return Err(KernelErrorCode::InvalidField);
            }
            if ring.consumer.state.load(Ordering::Acquire) != ABI_SHM_STATE_READY {
                return Err(KernelErrorCode::Suspended);
            }
            let local_tail = ring.consumer.tail_seq.load(Ordering::Relaxed);
            let cached_head = ring.producer.head_seq.load(Ordering::Acquire);
            Ok(Self {
                ring,
                local_tail,
                cached_head,
            })
        }

        #[inline]
        #[must_use]
        pub const fn tail_seq(&self) -> u64 {
            self.local_tail
        }

        /// Reserve one readable `(seq, slot_idx)` using register-only arithmetic on the fast path.
        #[inline]
        #[must_use]
        pub fn try_reserve(&mut self) -> Option<(u64, usize)> {
            let avail = self.cached_head.wrapping_sub(self.local_tail);
            if (avail == 0 || avail > CAP as u64) && !self.refresh_head_slow() {
                return None;
            }
            let seq = self.local_tail;
            self.local_tail = seq.wrapping_add(1);
            Some((seq, (seq as usize) & Self::MASK))
        }

        /// Reserve up to `max_count` contiguous readable slots with at most one cross-core refresh.
        #[inline]
        #[must_use]
        pub fn try_reserve_batch(&mut self, max_count: usize) -> Option<(u64, usize)> {
            if max_count == 0 {
                return None;
            }
            let mut avail = self.cached_head.wrapping_sub(self.local_tail);
            if avail == 0 || avail > CAP as u64 {
                if !self.refresh_head_slow() {
                    return None;
                }
                avail = self.cached_head.wrapping_sub(self.local_tail);
            }
            let granted = (avail as usize).min(max_count);
            let start = self.local_tail;
            self.local_tail = start.wrapping_add(granted as u64);
            Some((start, granted))
        }

        /// Publish all locally consumed slots with a single `Release` fence.
        #[inline]
        pub fn commit(&mut self) {
            self.ring
                .consumer
                .tail_seq
                .store(self.local_tail, Ordering::Release);
        }

        #[inline(never)]
        fn refresh_head_slow(&mut self) -> bool {
            if self.ring.consumer.state.load(Ordering::Acquire) != ABI_SHM_STATE_READY {
                return false;
            }
            let fresh = self.ring.producer.head_seq.load(Ordering::Acquire);
            self.cached_head = fresh;
            let avail = fresh.wrapping_sub(self.local_tail);
            avail > 0 && avail <= CAP as u64
        }
    }
}

#[doc(hidden)]
pub(crate) mod root_exports {
    pub use super::super::bitset_pool::{
        BitSet4096, GenHandle, GenSlotPool64, SlotMask64, SlotMaskIter, valid_mask_u64,
    };
    pub use super::super::fixed_ring::FixedRing;
    pub use super::super::hsm::{
        DynamicHsm, HSM_FLAG_SHALLOW_HISTORY, HSM_FLAG_SUPERSTATE, HSM_FLAG_TERMINAL,
        HSM_MAX_DEPTH, HSM_ROOT, HSM_RULE_ACTIVE, HSM_RULE_USE_HISTORY, HsmDomainId, HsmRule,
        HsmStateNode, HsmStepOutcome, HsmTopology, HsmTransitionPlan,
    };
    pub use super::super::lockfree::{AtomicBitPool64, CachePadded, SeqLockWords};
    pub use super::super::mpsc_ring::{MPSC_MAX_CAPACITY, MpscBatchRing, MpscEnqueueOutcome};
    pub use super::super::shared_epoch::SharedEpochTracker;
    pub use super::super::shm_ring::{
        LocalSpscConsumer, LocalSpscProducer, ShmFrameSlotHeader, ShmRingHeader, shm_payload_crc32c,
    };
    pub use super::super::state_machine::{
        APPROVAL_FSM, CIRCUIT_FSM, ConstFsm, DEVICE_FSM, DRIVER_LOOP_FSM, PROCESS_FSM, SERVICE_FSM,
        THREAD_FSM,
    };
}
