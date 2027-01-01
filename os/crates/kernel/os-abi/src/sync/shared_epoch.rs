//! Zero-refcount Quiescent-State-Based Reclamation (`SharedEpochTracker`, QSBR/RCU style)
//! for massive read-mostly shared arenas (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Each reader worker writes strictly to its own 64 B cache-line-isolated `WorkerEpochSlot`,
//! eliminating cross-core `Arc` atomic reference-count cache-line bouncing while guaranteeing
//! safe reclamation of retired shared immutable buffers once all active readers advance.

use core::sync::atomic::{AtomicU64, Ordering, fence};

use crate::error::KernelErrorCode;

const EPOCH_ACTIVE_BIT: u64 = 1u64 << 63;
const EPOCH_VALUE_MASK: u64 = !EPOCH_ACTIVE_BIT;

#[repr(C, align(64))]
#[derive(Debug)]
struct WorkerEpochSlot {
    pinned: AtomicU64,
    quiescent_epoch: AtomicU64,
}

const _: () = {
    assert!(core::mem::size_of::<WorkerEpochSlot>() == 64);
    assert!(core::mem::align_of::<WorkerEpochSlot>() == 64);
};

impl WorkerEpochSlot {
    const fn new() -> Self {
        Self {
            pinned: AtomicU64::new(0),
            quiescent_epoch: AtomicU64::new(0),
        }
    }
}

#[repr(C, align(64))]
#[derive(Debug)]
struct EpochHeader {
    global_epoch: AtomicU64,
}

const _: () = {
    assert!(core::mem::align_of::<EpochHeader>() == 64);
};

/// Zero-heap, cache-line-isolated QSBR epoch tracker (`1 <= WORKERS <= 64`).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct SharedEpochTracker<const WORKERS: usize = 64> {
    header: EpochHeader,
    workers: [WorkerEpochSlot; WORKERS],
}

impl<const WORKERS: usize> Default for SharedEpochTracker<WORKERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WORKERS: usize> SharedEpochTracker<WORKERS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(WORKERS > 0 && WORKERS <= 64);
        Self {
            header: EpochHeader {
                global_epoch: AtomicU64::new(1),
            },
            workers: [const { WorkerEpochSlot::new() }; WORKERS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.header.global_epoch.load(Ordering::Acquire) & EPOCH_VALUE_MASK
    }

    /// Enter a read-side shared-arena critical section on `worker_id` (writes ONLY own 64 B line).
    #[inline(always)]
    pub fn pin(&self, worker_id: usize) -> Result<u64, KernelErrorCode> {
        if worker_id >= WORKERS {
            return Err(KernelErrorCode::InvalidField);
        }
        let g = self.header.global_epoch.load(Ordering::Acquire) & EPOCH_VALUE_MASK;
        self.workers[worker_id]
            .pinned
            .store(EPOCH_ACTIVE_BIT | g, Ordering::Release);
        fence(Ordering::SeqCst);
        Ok(g)
    }

    /// Exit the read-side critical section on `worker_id` (single uncontended Release store).
    #[inline(always)]
    pub fn unpin(&self, worker_id: usize) -> Result<(), KernelErrorCode> {
        if worker_id >= WORKERS {
            return Err(KernelErrorCode::InvalidField);
        }
        self.workers[worker_id].pinned.store(0, Ordering::Release);
        Ok(())
    }

    /// Writer-side epoch bump: returns the retirement epoch assigned to just-unlinked objects.
    /// Any object retired at `retire_epoch` may be reclaimed once `safe_reclaim_epoch() > retire_epoch`.
    #[inline]
    pub fn advance_epoch(&self) -> u64 {
        let prev = self.header.global_epoch.fetch_add(1, Ordering::AcqRel) & EPOCH_VALUE_MASK;
        fence(Ordering::SeqCst);
        prev
    }

    /// Compute the highest epoch strictly safe for reclamation: every object with
    /// `retire_epoch < safe_reclaim_epoch()` is guaranteed invisible to all active readers.
    #[inline]
    #[must_use]
    pub fn safe_reclaim_epoch(&self) -> u64 {
        fence(Ordering::SeqCst);
        let cur = self.header.global_epoch.load(Ordering::Acquire) & EPOCH_VALUE_MASK;
        let mut min_active = cur;
        let mut i = 0usize;
        while i < WORKERS {
            let v = self.workers[i].pinned.load(Ordering::Acquire);
            if (v & EPOCH_ACTIVE_BIT) != 0 {
                let e = v & EPOCH_VALUE_MASK;
                if e < min_active {
                    min_active = e;
                }
            }
            i += 1;
        }
        min_active
    }

    /// True iff an object retired at `retire_epoch` has passed all active reader grace periods.
    #[inline]
    #[must_use]
    pub fn can_reclaim(&self, retire_epoch: u64) -> bool {
        retire_epoch < self.safe_reclaim_epoch()
    }

    /// Advance global reclamation epoch and return the new epoch (used for deferred thread/object drains).
    #[inline(always)]
    pub fn advance_global_epoch(&self) -> u64 {
        (self.header.global_epoch.fetch_add(1, Ordering::AcqRel) & EPOCH_VALUE_MASK)
            .saturating_add(1)
    }

    /// Record that `cpu_id` passed through a quiescent state (writes strictly its own 64 B line).
    #[inline(always)]
    pub fn enter_quiescent(&self, cpu_id: u16) -> Result<u64, KernelErrorCode> {
        let idx = usize::from(cpu_id);
        if idx >= WORKERS {
            return Err(KernelErrorCode::InvalidField);
        }
        let g = self.header.global_epoch.load(Ordering::Acquire) & EPOCH_VALUE_MASK;
        self.workers[idx]
            .quiescent_epoch
            .store(g, Ordering::Release);
        Ok(g)
    }

    /// Minimum observed quiescent epoch across all CPUs set in `online_mask` (zero false sharing).
    #[inline]
    #[must_use]
    pub fn min_active_epoch(&self, mut online_mask: u64) -> u64 {
        if online_mask == 0 {
            return self.current_epoch();
        }
        let mut min_ep = u64::MAX;
        while online_mask != 0 {
            let idx = online_mask.trailing_zeros() as usize;
            online_mask &= online_mask - 1;
            if idx < WORKERS {
                let ep = self.workers[idx].quiescent_epoch.load(Ordering::Acquire);
                if ep < min_ep {
                    min_ep = ep;
                }
            }
        }
        if min_ep == u64::MAX {
            self.current_epoch()
        } else {
            min_ep
        }
    }
}

// ── Consolidated Submodule: `mpsc_ring` ─────────────────────────────────────
/// Lock-free Vyukov sequence-stamped bounded MPSC batch ring (`MpscBatchRing`) with
/// exact 64 B atomic slots (0 false sharing, 0 `unsafe`, 0 heap) and StoreLoad-safe adaptive
/// doorbell suppression (`consumer_sleeping`) to eliminate steady-state wakeup IPIs.
pub mod mpsc_ring {
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

    use crate::batch_ipc::BatchSqe;
    use crate::error::KernelErrorCode;

    /// Maximum supported MPSC ring capacity (`4096` slots = 256 KiB pinned DMA/SHM region).
    pub const MPSC_MAX_CAPACITY: usize = 4096;

    /// Single 64-byte cache-line-isolated atomic MPSC slot (`seq` + 7×`u64` packed `BatchSqe`).
    #[repr(C, align(64))]
    #[derive(Debug)]
    struct MpscSlot {
        seq: AtomicU64,
        data: [AtomicU64; 7],
    }

    const _: () = {
        assert!(core::mem::size_of::<MpscSlot>() == 64);
        assert!(core::mem::align_of::<MpscSlot>() == 64);
    };

    impl MpscSlot {
        const fn new(init_seq: u64) -> Self {
            Self {
                seq: AtomicU64::new(init_seq),
                data: [
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                ],
            }
        }
    }

    #[repr(C, align(64))]
    #[derive(Debug)]
    struct MpscProducerLine {
        enqueue_ticket: AtomicU64,
        wakeups_emitted: AtomicU64,
        wakeups_suppressed: AtomicU64,
        _pad: [u64; 5],
    }

    const CONSUMER_AWAKE: u32 = 0;
    const CONSUMER_SLEEPING: u32 = 1;
    const CONSUMER_ACTIVE_POLL: u32 = 2;

    #[repr(C, align(64))]
    #[derive(Debug)]
    struct MpscConsumerLine {
        dequeue_pos: AtomicU64,
        consumer_state: AtomicU32,
        closed: AtomicU32,
        _pad: [u32; 12],
    }

    const _: () = {
        assert!(core::mem::align_of::<MpscProducerLine>() == 64);
        assert!(core::mem::size_of::<MpscProducerLine>() == 64);
        assert!(core::mem::align_of::<MpscConsumerLine>() == 64);
        assert!(core::mem::size_of::<MpscConsumerLine>() == 64);
    };

    /// Result of a lock-free MPSC enqueue / batch enqueue with doorbell suppression hint.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MpscEnqueueOutcome {
        pub enqueued: usize,
        /// `true` iff consumer was armed asleep and caller should emit a single doorbell/IPI.
        pub need_doorbell: bool,
    }

    /// Lock-free bounded Multi-Producer Single-Consumer ring (`CAP` power of two, `2 <= CAP <= 4096`).
    ///
    /// Multiple Ring 2/1 producers concurrently fan into a single Ring 1/0 service consumer with
    /// zero locks, zero `unsafe`, zero heap allocation, and automatic steady-state IPI suppression.
    #[repr(C, align(64))]
    #[derive(Debug)]
    pub struct MpscBatchRing<const CAP: usize = 64> {
        producer: MpscProducerLine,
        consumer: MpscConsumerLine,
        slots: [MpscSlot; CAP],
    }

    impl<const CAP: usize> Default for MpscBatchRing<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> MpscBatchRing<CAP> {
        const MASK: usize = {
            assert!(CAP >= 2 && CAP <= MPSC_MAX_CAPACITY && CAP.is_power_of_two());
            CAP - 1
        };

        #[must_use]
        pub const fn new() -> Self {
            let _ = Self::MASK;
            let mut slots = [const { MpscSlot::new(0) }; CAP];
            let mut i = 0usize;
            while i < CAP {
                slots[i] = MpscSlot::new(i as u64);
                i += 1;
            }
            Self {
                producer: MpscProducerLine {
                    enqueue_ticket: AtomicU64::new(0),
                    wakeups_emitted: AtomicU64::new(0),
                    wakeups_suppressed: AtomicU64::new(0),
                    _pad: [0; 5],
                },
                consumer: MpscConsumerLine {
                    dequeue_pos: AtomicU64::new(0),
                    consumer_state: AtomicU32::new(CONSUMER_AWAKE),
                    closed: AtomicU32::new(0),
                    _pad: [0; 12],
                },
                slots,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn capacity(&self) -> usize {
            CAP
        }

        #[inline(always)]
        #[must_use]
        pub fn is_closed(&self) -> bool {
            self.consumer.closed.load(Ordering::Acquire) != 0
        }

        /// Irreversibly close the ring (e.g. on service domain teardown / quarantine).
        pub fn close(&self) {
            self.consumer.closed.store(1, Ordering::Release);
        }

        #[inline]
        #[must_use]
        pub fn wakeups_emitted(&self) -> u64 {
            self.producer.wakeups_emitted.load(Ordering::Relaxed)
        }

        #[inline]
        #[must_use]
        pub fn wakeups_suppressed(&self) -> u64 {
            self.producer.wakeups_suppressed.load(Ordering::Relaxed)
        }

        #[inline]
        fn try_claim_and_write_one(&self, sqe: &BatchSqe) -> Result<(), KernelErrorCode> {
            let mut pos = self.producer.enqueue_ticket.load(Ordering::Relaxed);
            let mut spins = 0usize;
            loop {
                let slot = &self.slots[(pos as usize) & Self::MASK];
                let seq = slot.seq.load(Ordering::Acquire);
                let diff = seq.wrapping_sub(pos) as i64;
                if diff == 0 {
                    match self.producer.enqueue_ticket.compare_exchange_weak(
                        pos,
                        pos.wrapping_add(1),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => {
                            let words = sqe.pack_words7();
                            let mut w = 0usize;
                            while w < 7 {
                                slot.data[w].store(words[w], Ordering::Relaxed);
                                w += 1;
                            }
                            slot.seq.store(pos.wrapping_add(1), Ordering::Release);
                            return Ok(());
                        }
                        Err(observed) => pos = observed,
                    }
                } else if diff < 0 {
                    return Err(KernelErrorCode::BackpressureFull);
                } else {
                    pos = self.producer.enqueue_ticket.load(Ordering::Relaxed);
                }
                spins += 1;
                if spins > CAP.saturating_mul(4) {
                    return Err(KernelErrorCode::BackpressureFull);
                }
                core::hint::spin_loop();
            }
        }

        /// Lock-free multi-producer enqueue of a single `BatchSqe`.
        #[inline]
        pub fn try_enqueue(&self, sqe: &BatchSqe) -> Result<bool, KernelErrorCode> {
            if self.is_closed() {
                return Err(KernelErrorCode::CapRetired);
            }
            self.try_claim_and_write_one(sqe)?;
            Ok(self.check_doorbell_needed())
        }

        /// Lock-free multi-producer batch enqueue: claims up to `sqes.len()` contiguous ring slots
        /// with ONE atomic ticket CAS (amortizing multi-producer cache-line contention by up to 16x)
        /// and emits at most ONE doorbell hint across the entire batch.
        pub fn try_enqueue_batch(
            &self,
            sqes: &[BatchSqe],
        ) -> Result<MpscEnqueueOutcome, KernelErrorCode> {
            if self.is_closed() {
                return Err(KernelErrorCode::CapRetired);
            }
            let want = sqes.len();
            if want == 0 {
                return Err(KernelErrorCode::InvalidLength);
            }
            // Fast path: claim contiguous batch range `[pos, pos + avail)` via ONE ticket CAS.
            let mut pos = self.producer.enqueue_ticket.load(Ordering::Relaxed);
            let mut spins = 0usize;
            let max_spins = CAP.saturating_mul(2);
            let (base_pos, claimed) = loop {
                let mut avail = 0usize;
                while avail < want {
                    let p = pos.wrapping_add(avail as u64);
                    let slot = &self.slots[(p as usize) & Self::MASK];
                    let seq = slot.seq.load(Ordering::Acquire);
                    let diff = seq.wrapping_sub(p) as i64;
                    if diff == 0 {
                        avail += 1;
                    } else {
                        break;
                    }
                }
                if avail > 0 {
                    match self.producer.enqueue_ticket.compare_exchange_weak(
                        pos,
                        pos.wrapping_add(avail as u64),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break (pos, avail),
                        Err(observed) => pos = observed,
                    }
                } else {
                    let head_slot = &self.slots[(pos as usize) & Self::MASK];
                    let seq = head_slot.seq.load(Ordering::Acquire);
                    let diff = seq.wrapping_sub(pos) as i64;
                    if diff < 0 {
                        return Err(KernelErrorCode::BackpressureFull);
                    }
                    pos = self.producer.enqueue_ticket.load(Ordering::Relaxed);
                }
                spins += 1;
                if spins > max_spins {
                    return Err(KernelErrorCode::BackpressureFull);
                }
                core::hint::spin_loop();
            };

            let mut i = 0usize;
            while i < claimed {
                let p = base_pos.wrapping_add(i as u64);
                let slot = &self.slots[(p as usize) & Self::MASK];
                let words = sqes[i].pack_words7();
                slot.data[0].store(words[0], Ordering::Relaxed);
                slot.data[1].store(words[1], Ordering::Relaxed);
                slot.data[2].store(words[2], Ordering::Relaxed);
                slot.data[3].store(words[3], Ordering::Relaxed);
                slot.data[4].store(words[4], Ordering::Relaxed);
                slot.data[5].store(words[5], Ordering::Relaxed);
                slot.data[6].store(words[6], Ordering::Relaxed);
                slot.seq.store(p.wrapping_add(1), Ordering::Release);
                i += 1;
            }
            let need_doorbell = self.check_doorbell_needed();
            Ok(MpscEnqueueOutcome {
                enqueued: claimed,
                need_doorbell,
            })
        }

        #[inline(always)]
        fn check_doorbell_needed(&self) -> bool {
            // Active-poll fast path: single relaxed load skips `SeqCst` barrier while consumer actively polls.
            if self.consumer.consumer_state.load(Ordering::Relaxed) == CONSUMER_ACTIVE_POLL {
                self.producer
                    .wakeups_suppressed
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            // StoreLoad fence pairs with consumer's `arm_sleep_if_empty()` to guarantee zero lost wakeups.
            fence(Ordering::SeqCst);
            if self.consumer.consumer_state.load(Ordering::Acquire) == CONSUMER_SLEEPING {
                self.producer
                    .wakeups_emitted
                    .fetch_add(1, Ordering::Relaxed);
                true
            } else {
                self.producer
                    .wakeups_suppressed
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
        }

        /// Enter active-poll mode (`SQPOLL`-style busy/UMWAIT drain): allows producers to skip
        /// `SeqCst` doorbell checks while polling is active.
        #[inline(always)]
        pub fn enter_active_poll(&self) {
            self.consumer
                .consumer_state
                .store(CONSUMER_ACTIVE_POLL, Ordering::Release);
        }

        /// Leave active-poll mode prior to calling `arm_sleep_if_empty()`.
        #[inline(always)]
        pub fn leave_active_poll(&self) {
            self.consumer
                .consumer_state
                .store(CONSUMER_AWAKE, Ordering::Release);
        }

        #[inline(always)]
        #[must_use]
        pub fn is_active_poll(&self) -> bool {
            self.consumer.consumer_state.load(Ordering::Acquire) == CONSUMER_ACTIVE_POLL
        }

        /// Single-consumer lock-free batch drain into `out`, returning count drained (`0..=out.len()`).
        #[inline]
        pub fn drain_batch(&self, out: &mut [BatchSqe]) -> usize {
            if out.is_empty() {
                return 0;
            }
            if self.consumer.consumer_state.load(Ordering::Relaxed) == CONSUMER_SLEEPING {
                self.consumer
                    .consumer_state
                    .store(CONSUMER_AWAKE, Ordering::Release);
            }
            let mut pos = self.consumer.dequeue_pos.load(Ordering::Relaxed);
            let mut taken = 0usize;
            while taken < out.len() {
                let slot = &self.slots[(pos as usize) & Self::MASK];
                let seq = slot.seq.load(Ordering::Acquire);
                if seq != pos.wrapping_add(1) {
                    break;
                }
                let words = [
                    slot.data[0].load(Ordering::Relaxed),
                    slot.data[1].load(Ordering::Relaxed),
                    slot.data[2].load(Ordering::Relaxed),
                    slot.data[3].load(Ordering::Relaxed),
                    slot.data[4].load(Ordering::Relaxed),
                    slot.data[5].load(Ordering::Relaxed),
                    slot.data[6].load(Ordering::Relaxed),
                ];
                out[taken] = BatchSqe::unpack_words7(words);
                slot.seq
                    .store(pos.wrapping_add(CAP as u64), Ordering::Release);
                pos = pos.wrapping_add(1);
                taken += 1;
            }
            if taken > 0 {
                self.consumer.dequeue_pos.store(pos, Ordering::Relaxed);
            }
            taken
        }

        /// Check whether a single-line `arm_sleep_if_empty()` race can happen with an in-flight ticket:
        /// checks both the head slot publication AND whether any producer has already claimed `pos`.
        pub fn arm_sleep_if_empty(&self) -> bool {
            self.consumer
                .consumer_state
                .store(CONSUMER_SLEEPING, Ordering::Release);
            fence(Ordering::SeqCst);
            let pos = self.consumer.dequeue_pos.load(Ordering::Relaxed);
            let slot = &self.slots[(pos as usize) & Self::MASK];
            if slot.seq.load(Ordering::Acquire) == pos.wrapping_add(1)
                || self.producer.enqueue_ticket.load(Ordering::Acquire) != pos
            {
                self.consumer
                    .consumer_state
                    .store(CONSUMER_AWAKE, Ordering::Release);
                return false;
            }
            true
        }

        /// Disarm sleep flag upon waking from IPI/notification.
        #[inline(always)]
        pub fn disarm_sleep(&self) {
            self.consumer
                .consumer_state
                .store(CONSUMER_AWAKE, Ordering::Release);
        }
    }
}

// ── Consolidated Submodule: `state_machine` ─────────────────────────────────────
/// Declarative compile-time finite state machine transition tables (`ConstFsm`).
///
/// Replaces ad-hoc scattered `if`/`match` state checks with branch-free 16-bit adjacency
/// masks (`(allowed_next[from] >> to) & 1 != 0`) verified by Kani for terminal absorption.
pub mod state_machine {
    use crate::constants::{
        DRV_LOOP_ARMED, DRV_LOOP_FAULTED, DRV_LOOP_QUIESCING, DRV_LOOP_RUNNING, DRV_LOOP_STOPPED,
        SVC_APPROVAL_APPROVED, SVC_APPROVAL_CANCELLED, SVC_APPROVAL_CONSUMED, SVC_APPROVAL_DENIED,
        SVC_APPROVAL_EXPIRED, SVC_CIRCUIT_CLOSED, SVC_CIRCUIT_HALF_OPEN, SVC_CIRCUIT_OPEN,
        SVC_CIRCUIT_QUARANTINED, SVC_DEV_STATE_ADMITTED, SVC_DEV_STATE_BINDING,
        SVC_DEV_STATE_DEGRADED, SVC_DEV_STATE_DETACHED, SVC_DEV_STATE_MATCHED,
        SVC_DEV_STATE_ONLINE, SVC_DEV_STATE_QUARANTINED,
    };
    use crate::error::KernelErrorCode;

    /// Compile-time state transition matrix supporting up to 32 states (`O(1)`, 0 heap, 0 branches).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ConstFsm<const STATES: usize> {
        allowed_next: [u32; STATES],
        terminal_mask: u32,
    }

    impl<const STATES: usize> ConstFsm<STATES> {
        #[must_use]
        pub const fn new(allowed_next: [u32; STATES], terminal_mask: u32) -> Self {
            assert!(STATES > 0 && STATES <= 32);
            let mut s = 0usize;
            while s < STATES {
                if ((terminal_mask >> s) & 1) != 0 {
                    // Terminal/absorbing states MUST have zero outgoing transitions.
                    assert!(allowed_next[s] == 0);
                }
                s += 1;
            }
            Self {
                allowed_next,
                terminal_mask,
            }
        }

        /// True iff transitioning directly from `from` to `to` is permitted by the FSM table.
        #[inline(always)]
        #[must_use]
        pub const fn can_transition(&self, from: u8, to: u8) -> bool {
            let f = from as usize;
            let t = to as usize;
            f < STATES && t < STATES && ((self.allowed_next[f] >> t) & 1) != 0
        }

        /// Validate a transition `from -> to`, returning `Ok(to)` or `Err(KernelErrorCode::InvalidRequest)`.
        #[inline(always)]
        pub const fn transition(&self, from: u8, to: u8) -> Result<u8, KernelErrorCode> {
            if self.can_transition(from, to) {
                Ok(to)
            } else {
                Err(KernelErrorCode::InvalidRequest)
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_terminal(&self, state: u8) -> bool {
            let s = state as usize;
            s < STATES && ((self.terminal_mask >> s) & 1) != 0
        }

        #[inline(always)]
        #[must_use]
        pub const fn allowed_mask(&self, from: u8) -> u32 {
            let f = from as usize;
            if f < STATES { self.allowed_next[f] } else { 0 }
        }
    }

    const fn bit(s: u8) -> u32 {
        1u32 << s
    }

    /// Canonical 9-state Thread/TCB lifecycle FSM (`ThreadState`):
    /// `0=Free, 1=Ready, 2=Running, 3=BlockedIpc, 4=BlockedSleep, 5=Depleted, 6=Draining, 7=Zombie, 8=Retired`.
    pub const THREAD_FSM: ConstFsm<9> = ConstFsm::new(
        [
            bit(1),                                     // 0: Free -> Ready
            bit(2) | bit(6),                            // 1: Ready -> Running | Draining
            bit(1) | bit(3) | bit(4) | bit(5) | bit(6), // 2: Running -> Ready | Blocked* | Depleted | Draining
            bit(1) | bit(2) | bit(6), // 3: BlockedIpc -> Ready | Running (DirectIPC) | Draining
            bit(1) | bit(6),          // 4: BlockedSleep -> Ready | Draining
            bit(1) | bit(6),          // 5: Depleted -> Ready | Draining
            bit(7),                   // 6: Draining -> Zombie (after QSBR epoch)
            bit(0) | bit(8),          // 7: Zombie -> Free | Retired (u32::MAX)
            0,                        // 8: Retired (absorbing)
        ],
        bit(8),
    );

    /// Canonical 6-state Process lifecycle FSM:
    /// `0=Free, 1=Active, 2=Draining, 3=Zombie, 4=Reaped, 5=Retired`.
    pub const PROCESS_FSM: ConstFsm<6> = ConstFsm::new(
        [
            bit(1),          // 0: Free -> Active
            bit(2),          // 1: Active -> Draining
            bit(3),          // 2: Draining -> Zombie
            bit(4),          // 3: Zombie -> Reaped
            bit(0) | bit(5), // 4: Reaped -> Free | Retired
            0,               // 5: Retired (absorbing)
        ],
        bit(5),
    );

    /// Canonical 7-state Ring 1 Service Supervisor FSM (`ServiceState`):
    /// `0=Unregistered, 1=Starting, 2=Running, 3=Degraded, 4=Draining, 5=Quarantined, 6=Stopped`.
    pub const SERVICE_FSM: ConstFsm<7> = ConstFsm::new(
        [
            bit(1),                            // 0: Unregistered -> Starting
            bit(2) | bit(5) | bit(6),          // 1: Starting -> Running | Quarantined | Stopped
            bit(3) | bit(4) | bit(5) | bit(6), // 2: Running -> Degraded | Draining | Quarantined | Stopped
            bit(2) | bit(4) | bit(5) | bit(6), // 3: Degraded -> Running | Draining | Quarantined | Stopped
            bit(6) | bit(5),                   // 4: Draining -> Stopped | Quarantined
            bit(1) | bit(6), // 5: Quarantined -> Starting (manual rescue) | Stopped
            bit(1) | bit(0), // 6: Stopped -> Starting | Unregistered
        ],
        0,
    );

    /// Canonical 6-state Governance Approval FSM (`RING0_APPROVAL_*`):
    /// `Pending -> Approved|Denied|Expired|Cancelled`; `Approved -> Consumed|Expired|Cancelled`;
    /// `Denied`, `Expired`, `Cancelled`, `Consumed` are strictly absorbing terminal states.
    pub const APPROVAL_FSM: ConstFsm<6> = ConstFsm::new(
        [
            bit(SVC_APPROVAL_APPROVED)
                | bit(SVC_APPROVAL_DENIED)
                | bit(SVC_APPROVAL_EXPIRED)
                | bit(SVC_APPROVAL_CANCELLED),
            bit(SVC_APPROVAL_CONSUMED) | bit(SVC_APPROVAL_EXPIRED) | bit(SVC_APPROVAL_CANCELLED),
            0,
            0,
            0,
            0,
        ],
        bit(SVC_APPROVAL_DENIED)
            | bit(SVC_APPROVAL_EXPIRED)
            | bit(SVC_APPROVAL_CANCELLED)
            | bit(SVC_APPROVAL_CONSUMED),
    );

    /// Canonical 8-state Device Lifecycle FSM (`DeviceLifecycleState`):
    /// `Discovered -> Matched|Detached`, `Matched -> Admitted|Quarantined`, `Admitted -> Binding|Quarantined`,
    /// `Binding -> Online|Quarantined`, `Online -> Degraded|Quarantined|Detached`,
    /// `Degraded -> Online|Quarantined|Detached`, `Quarantined -> Matched|Detached`, `Detached` absorbing.
    pub const DEVICE_FSM: ConstFsm<8> = ConstFsm::new(
        [
            bit(SVC_DEV_STATE_MATCHED) | bit(SVC_DEV_STATE_DETACHED),
            bit(SVC_DEV_STATE_ADMITTED) | bit(SVC_DEV_STATE_QUARANTINED),
            bit(SVC_DEV_STATE_BINDING) | bit(SVC_DEV_STATE_QUARANTINED),
            bit(SVC_DEV_STATE_ONLINE) | bit(SVC_DEV_STATE_QUARANTINED),
            bit(SVC_DEV_STATE_DEGRADED)
                | bit(SVC_DEV_STATE_QUARANTINED)
                | bit(SVC_DEV_STATE_DETACHED),
            bit(SVC_DEV_STATE_ONLINE)
                | bit(SVC_DEV_STATE_QUARANTINED)
                | bit(SVC_DEV_STATE_DETACHED),
            bit(SVC_DEV_STATE_MATCHED) | bit(SVC_DEV_STATE_DETACHED),
            0,
        ],
        bit(SVC_DEV_STATE_DETACHED),
    );

    /// Canonical 4-state Circuit Breaker FSM (`Closed <-> Open <-> HalfOpen -> Quarantined`).
    pub const CIRCUIT_FSM: ConstFsm<4> = ConstFsm::new(
        [
            bit(SVC_CIRCUIT_OPEN) | bit(SVC_CIRCUIT_QUARANTINED),
            bit(SVC_CIRCUIT_HALF_OPEN) | bit(SVC_CIRCUIT_QUARANTINED),
            bit(SVC_CIRCUIT_CLOSED) | bit(SVC_CIRCUIT_OPEN) | bit(SVC_CIRCUIT_QUARANTINED),
            bit(SVC_CIRCUIT_CLOSED),
        ],
        0,
    );

    /// Canonical 6-state CPL3 Driver Domain Loop FSM (`Init -> Armed -> Running -> Quiescing|Faulted -> Stopped`).
    pub const DRIVER_LOOP_FSM: ConstFsm<6> = ConstFsm::new(
        [
            bit(DRV_LOOP_ARMED) | bit(DRV_LOOP_FAULTED),
            bit(DRV_LOOP_RUNNING) | bit(DRV_LOOP_FAULTED),
            bit(DRV_LOOP_QUIESCING) | bit(DRV_LOOP_FAULTED),
            bit(DRV_LOOP_STOPPED) | bit(DRV_LOOP_FAULTED),
            bit(DRV_LOOP_STOPPED),
            0,
        ],
        bit(DRV_LOOP_STOPPED),
    );
}
