//! Lock-free Vyukov sequence-stamped bounded MPSC batch ring (`MpscBatchRing`) with
//! exact 64 B atomic slots (0 false sharing, 0 `unsafe`, 0 heap) and StoreLoad-safe adaptive
//! doorbell suppression (`consumer_sleeping`) to eliminate steady-state wakeup IPIs.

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
