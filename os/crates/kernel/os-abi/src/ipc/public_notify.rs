//! Lock-free WNF-style public asynchronous system notification ring (`PublicNotificationRing<8>`,
//! exact 576 B in Domain D Page 5 at `20608..21184`, `R1:RW | R2:RO`, `+0 B` extra SHM RAM).
//!
//! Strictly isolated from `KernelTrustedAlertChannel` (which uses Ring 1 `TrustedOverlaySurface`
//! and unforgeable `TrustedPalette` `240..=246`):
//! - Ring 1 publishes rate-limited, dismissible user-facing notices (async T2 pending count,
//!   background job completion, persisted settings/storage updates).
//! - Ring 2 reads active notices lock-free with zero syscalls and hardware-enforced read-only
//!   mapping, so Ring 2 can never forge or spoof system notifications.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::constants::KERN_CONSOLE_SHM_NOTIFY_RING_OFF;

/// Maximum concurrent active slots in `PublicNotificationRing`.
pub const PUBLIC_NOTIFY_RING_SLOTS: usize = 8;

/// Category of a public asynchronous system notification (client palette `0..=20` only).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicNotificationKind {
    Info = 0,
    AsyncApprovalPending = 1,
    JobCompleted = 2,
    StoragePersisted = 3,
    DeviceEvent = 4,
    StorageError = 5,
}

impl PublicNotificationKind {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::AsyncApprovalPending,
            2 => Self::JobCompleted,
            3 => Self::StoragePersisted,
            4 => Self::DeviceEvent,
            5 => Self::StorageError,
            _ => Self::Info,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::AsyncApprovalPending => "async-t2",
            Self::JobCompleted => "job-done",
            Self::StoragePersisted => "persisted",
            Self::DeviceEvent => "device",
            Self::StorageError => "storage-err",
        }
    }
}

/// 64-byte cache-line-aligned public async system notification record (`0` implicit padding).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemNotificationRecord {
    pub id: u32,
    pub source_domain_id: u16,
    pub kind: u8,
    pub dismissed: u8,
    pub tick: u64,
    pub ref_id: u64,
    pub ttl_ticks: u32,
    pub msg_len: u8,
    pub reserved: [u8; 3],
    pub msg: [u8; 32],
}

const _: () = {
    assert!(core::mem::size_of::<SystemNotificationRecord>() == 64);
    assert!(core::mem::align_of::<SystemNotificationRecord>() == 64);
};

impl SystemNotificationRecord {
    pub const EMPTY: Self = Self {
        id: 0,
        source_domain_id: 0,
        kind: 0,
        dismissed: 0,
        tick: 0,
        ref_id: 0,
        ttl_ticks: 0,
        msg_len: 0,
        reserved: [0; 3],
        msg: [0; 32],
    };

    #[inline]
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.id != 0 && self.dismissed == 0
    }

    #[must_use]
    pub fn message_str(&self) -> &str {
        let len = usize::from(self.msg_len).min(self.msg.len());
        core::str::from_utf8(&self.msg[..len]).unwrap_or("")
    }
}

/// 576-byte Domain D lock-free broadcast notification ring (`R1:RW | R2:RO`, `+0 B` RAM).
#[repr(C, align(64))]
pub struct PublicNotificationRing<const N: usize = PUBLIC_NOTIFY_RING_SLOTS> {
    seq: AtomicU32,
    next_id: AtomicU32,
    write_idx: AtomicU32,
    active_count: AtomicU32,
    pending_async_approvals: AtomicU32,
    published_total: AtomicU32,
    dropped_rate_limited: AtomicU32,
    last_publish_tick_lo: AtomicU32,
    reserved_hdr: [u32; 8],
    slots: [SystemNotificationRecord; N],
}

const _: () = {
    assert!(core::mem::size_of::<PublicNotificationRing<PUBLIC_NOTIFY_RING_SLOTS>>() == 576);
    assert!(core::mem::align_of::<PublicNotificationRing<PUBLIC_NOTIFY_RING_SLOTS>>() == 64);
    assert!(KERN_CONSOLE_SHM_NOTIFY_RING_OFF + 576 <= 23_680);
};

impl<const N: usize> Default for PublicNotificationRing<N> {
    fn default() -> Self {
        Self::new_zeroed()
    }
}

impl<const N: usize> PublicNotificationRing<N> {
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            seq: AtomicU32::new(0),
            next_id: AtomicU32::new(0),
            write_idx: AtomicU32::new(0),
            active_count: AtomicU32::new(0),
            pending_async_approvals: AtomicU32::new(0),
            published_total: AtomicU32::new(0),
            dropped_rate_limited: AtomicU32::new(0),
            last_publish_tick_lo: AtomicU32::new(0),
            reserved_hdr: [0; 8],
            slots: [SystemNotificationRecord::EMPTY; N],
        }
    }

    #[inline]
    #[must_use]
    pub fn sequence(&self) -> u32 {
        self.seq.load(Ordering::Acquire)
    }

    #[inline]
    #[must_use]
    pub fn pending_async_approvals(&self) -> u32 {
        self.pending_async_approvals.load(Ordering::Acquire)
    }

    /// Ring 1 updates the mirrored pending async T2 approval badge count.
    pub fn set_pending_async_approvals(&mut self, count: u16) {
        self.pending_async_approvals
            .store(u32::from(count), Ordering::Relaxed);
        self.seq.fetch_add(1, Ordering::Release);
    }

    /// Ring 1 publishes a new public notification (sanitized ASCII, zero heap).
    pub fn publish(
        &mut self,
        kind: PublicNotificationKind,
        source_domain_id: u16,
        ref_id: u64,
        msg: &[u8],
        now_tick: u64,
        ttl_ticks: u32,
    ) -> u32 {
        let id = self.next_id.load(Ordering::Relaxed).wrapping_add(1).max(1);
        self.next_id.store(id, Ordering::Relaxed);
        let idx = (self.write_idx.load(Ordering::Relaxed) as usize) % N;
        let mut rec = SystemNotificationRecord {
            id,
            source_domain_id,
            kind: kind as u8,
            dismissed: 0,
            tick: now_tick,
            ref_id,
            ttl_ticks,
            msg_len: 0,
            reserved: [0; 3],
            msg: [0; 32],
        };
        let n = msg.len().min(rec.msg.len());
        let mut i = 0usize;
        while i < n {
            rec.msg[i] = crate::color_abi::sanitize_display_byte(msg[i]);
            i += 1;
        }
        rec.msg_len = n as u8;
        self.slots[idx] = rec;
        self.write_idx
            .store(((idx + 1) % N) as u32, Ordering::Relaxed);
        self.published_total.fetch_add(1, Ordering::Relaxed);
        self.last_publish_tick_lo
            .store(now_tick as u32, Ordering::Relaxed);
        self.recount_active();
        self.seq.fetch_add(1, Ordering::Release);
        id
    }

    /// Ring 1 dismisses one notification (`id > 0`) or all active notifications (`id == 0`).
    pub fn dismiss(&mut self, id: u32) -> usize {
        let mut count = 0usize;
        for slot in &mut self.slots {
            if slot.is_active() && (id == 0 || slot.id == id) {
                slot.dismissed = 1;
                count += 1;
            }
        }
        if count > 0 {
            self.recount_active();
            self.seq.fetch_add(1, Ordering::Release);
        }
        count
    }

    fn recount_active(&self) {
        let mut active = 0u32;
        for slot in &self.slots {
            if slot.is_active() {
                active += 1;
            }
        }
        self.active_count.store(active, Ordering::Relaxed);
    }

    /// Fast O(1)-when-unchanged newest active toast poll for lightweight Ring 2 shells.
    /// Returns `Some(msg_len)` when `seq` advanced (`0` if cleared), or `None` when unchanged.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn poll_latest_msg(&self, last_seq: &mut u32, dst: &mut [u8; 32]) -> Option<u8> {
        let s = self.seq.load(Ordering::Acquire);
        if s == *last_seq {
            return None;
        }
        *last_seq = s;
        let mut best_id = 0u32;
        let mut best: Option<&SystemNotificationRecord> = None;
        for slot in &self.slots {
            if slot.is_active() && (best.is_none() || slot.id > best_id) {
                best_id = slot.id;
                best = Some(slot);
            }
        }
        if let Some(rec) = best {
            *dst = rec.msg;
            Some(rec.msg_len)
        } else {
            Some(0)
        }
    }

    /// Ring 2 / Ring 1 lock-free snapshot of active notifications (newest first by `id`).
    pub fn snapshot_active(&self, out: &mut [SystemNotificationRecord]) -> (usize, u32) {
        let s = self.seq.load(Ordering::Acquire);
        let mut n = 0usize;
        for slot in &self.slots {
            if slot.is_active() && n < out.len() {
                out[n] = *slot;
                n += 1;
            }
        }
        // Compact insertion sort descending by `id` (N <= 8, O(N^2) <= 28 ops).
        let mut i = 1usize;
        while i < n {
            let key = out[i];
            let mut j = i;
            while j > 0 && out[j - 1].id < key.id {
                out[j] = out[j - 1];
                j -= 1;
            }
            out[j] = key;
            i += 1;
        }
        (n, s)
    }
}
