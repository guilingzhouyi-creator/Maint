//! Pluggable bus discovery prober (`DeviceProber<MAX_DEVS>`, `#![no_std]`, 0 heap).
//!
//! Features O(1) `current_epoch()` unchanged-tick fast skip (0 stack copy, 0 CRC on idle ticks)
//! and single-pass authoritative CRC32C validation across arbitrary `BusEnumeratorPort` backends.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::{BUS_KIND_ACPI_PLATFORM, SVC_MAX_DEVMGR_PROBES};
use os_abi::device_abi::{BusEnumeratorPort, BusKind, DeviceDesc};
use os_abi::error::KernelErrorCode;

const MAX_TRACKED_BUS_EPOCHS: usize = 8;
const UID_LUT_EMPTY: u8 = u8::MAX;

#[inline(always)]
const fn uid_hash(uid: u32) -> usize {
    ((uid.wrapping_mul(0x9E37_79B1)) >> 26) as usize & 63
}

/// Lock-free bus enumerator reading directly from Ring 0's `HardwareInventorySnapshot<MAX_DEVS>`.
///
/// Features O(1) epoch skip via `HardwareInventorySnapshot::topology_epoch()` and zero-copy
/// bus-filtered snapshots into `DeviceProber`.
pub struct SnapshotBusEnumerator<'a, const MAX_DEVS: usize = 32> {
    bus_kind: BusKind,
    snapshot: &'a os_abi::HardwareInventorySnapshot<MAX_DEVS>,
}

impl<'a, const MAX_DEVS: usize> SnapshotBusEnumerator<'a, MAX_DEVS> {
    #[must_use]
    pub const fn new(
        bus_kind: BusKind,
        snapshot: &'a os_abi::HardwareInventorySnapshot<MAX_DEVS>,
    ) -> Self {
        Self { bus_kind, snapshot }
    }
}

impl<const MAX_DEVS: usize> BusEnumeratorPort for SnapshotBusEnumerator<'_, MAX_DEVS> {
    fn bus_kind(&self) -> BusKind {
        self.bus_kind
    }

    fn display_name(&self) -> &'static str {
        self.bus_kind.default_label()
    }

    fn current_epoch(&self) -> u64 {
        u64::from(self.snapshot.topology_epoch())
    }

    fn enumerate(&mut self, out: &mut [DeviceDesc]) -> Result<usize, KernelErrorCode> {
        let (n, _) = self.snapshot.read_consistent(Some(self.bus_kind), out)?;
        Ok(n)
    }
}

/// Read-only bus enumerator wrapping a snapshot slice exported from Ring 0 `DeviceInventoryQuery`.
#[derive(Debug, Clone, Copy)]
pub struct SliceBusEnumerator<'a> {
    bus_kind: BusKind,
    snapshot: &'a [DeviceDesc],
    epoch: u64,
}

impl<'a> SliceBusEnumerator<'a> {
    #[must_use]
    pub const fn new(bus_kind: BusKind, snapshot: &'a [DeviceDesc]) -> Self {
        Self {
            bus_kind,
            snapshot,
            epoch: 0,
        }
    }

    /// Construct an epoch-tagged snapshot enumerator enabling O(1) unchanged-tick skips in `DeviceProber`.
    #[must_use]
    pub const fn with_epoch(bus_kind: BusKind, snapshot: &'a [DeviceDesc], epoch: u64) -> Self {
        Self {
            bus_kind,
            snapshot,
            epoch,
        }
    }
}

impl BusEnumeratorPort for SliceBusEnumerator<'_> {
    fn bus_kind(&self) -> BusKind {
        self.bus_kind
    }

    fn display_name(&self) -> &'static str {
        self.bus_kind.default_label()
    }

    fn current_epoch(&self) -> u64 {
        self.epoch
    }

    fn enumerate(&mut self, out: &mut [DeviceDesc]) -> Result<usize, KernelErrorCode> {
        // Single-pass CRC validation is performed authoritatively once inside `DeviceProber::probe_bus`.
        let mut written = 0usize;
        for dev in self.snapshot {
            if written >= out.len() {
                break;
            }
            if dev.bus_kind == self.bus_kind.0 {
                out[written] = *dev;
                written += 1;
            }
        }
        Ok(written)
    }
}

/// Fixed-capacity ACPI/VirtIO-MMIO/Firmware platform bus enumerator (`0` heap, monotonic epoch).
#[derive(Debug, Clone)]
pub struct PlatformBusEnumerator<const N: usize = 16> {
    bus_kind: BusKind,
    entries: [DeviceDesc; N],
    count: usize,
    epoch: u64,
}

impl<const N: usize> Default for PlatformBusEnumerator<N> {
    fn default() -> Self {
        Self::new(BusKind(BUS_KIND_ACPI_PLATFORM))
    }
}

impl<const N: usize> PlatformBusEnumerator<N> {
    #[must_use]
    pub const fn new(bus_kind: BusKind) -> Self {
        Self {
            bus_kind,
            entries: [DeviceDesc::empty(); N],
            count: 0,
            epoch: 1,
        }
    }

    pub fn push_device(&mut self, desc: DeviceDesc) -> Result<(), KernelErrorCode> {
        desc.validate()?;
        if desc.bus_kind != self.bus_kind.0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.count >= N {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.entries[self.count] = desc;
        self.count += 1;
        self.epoch = self.epoch.saturating_add(1);
        Ok(())
    }

    pub fn remove_device(&mut self, device_uid: u32) -> Result<(), KernelErrorCode> {
        let mut idx = 0usize;
        while idx < self.count {
            if self.entries[idx].device_uid == device_uid {
                let mut shift = idx;
                while shift + 1 < self.count {
                    self.entries[shift] = self.entries[shift + 1];
                    shift += 1;
                }
                self.count -= 1;
                self.entries[self.count] = DeviceDesc::empty();
                self.epoch = self.epoch.saturating_add(1);
                return Ok(());
            }
            idx += 1;
        }
        Err(KernelErrorCode::ResourceNotFound)
    }
}

impl<const N: usize> BusEnumeratorPort for PlatformBusEnumerator<N> {
    fn bus_kind(&self) -> BusKind {
        self.bus_kind
    }

    fn display_name(&self) -> &'static str {
        self.bus_kind.default_label()
    }

    fn current_epoch(&self) -> u64 {
        self.epoch
    }

    fn enumerate(&mut self, out: &mut [DeviceDesc]) -> Result<usize, KernelErrorCode> {
        let take = self.count.min(out.len());
        out[..take].copy_from_slice(&self.entries[..take]);
        Ok(take)
    }
}

/// Summary of newly discovered and hot-unplugged devices detected during one bus probe pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbeDeltaReport {
    pub scanned: usize,
    pub added_count: usize,
    pub removed_count: usize,
    pub added_uids: [u32; SVC_MAX_DEVMGR_PROBES],
    pub removed_uids: [u32; SVC_MAX_DEVMGR_PROBES],
}

/// Zero-heap stateful device discovery tracker with O(1) per-bus epoch fast skip.
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct DeviceProber<const MAX_DEVS: usize = 32> {
    live_mask: u64,
    epoch_skips: u64,
    last_epochs: [(u16, u64); MAX_TRACKED_BUS_EPOCHS],
    uid_lut: [u8; 64],
    uids: [u32; MAX_DEVS],
    bus_kinds: [u16; MAX_DEVS],
    descs: [DeviceDesc; MAX_DEVS],
}

impl<const MAX_DEVS: usize> Default for DeviceProber<MAX_DEVS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_DEVS: usize> DeviceProber<MAX_DEVS> {
    const VALID_MASK: u64 = {
        assert!(MAX_DEVS > 0 && MAX_DEVS <= 64);
        valid_mask_u64(MAX_DEVS)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            epoch_skips: 0,
            last_epochs: [(0u16, 0u64); MAX_TRACKED_BUS_EPOCHS],
            uid_lut: [UID_LUT_EMPTY; 64],
            uids: [0u32; MAX_DEVS],
            bus_kinds: [0u16; MAX_DEVS],
            descs: [DeviceDesc::empty(); MAX_DEVS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn epoch_skips(&self) -> u64 {
        self.epoch_skips
    }

    #[inline]
    fn cached_epoch(&self, bus_kind: u16) -> u64 {
        let mut i = 0usize;
        while i < MAX_TRACKED_BUS_EPOCHS {
            if self.last_epochs[i].0 == bus_kind {
                return self.last_epochs[i].1;
            }
            i += 1;
        }
        0
    }

    #[inline]
    fn record_epoch(&mut self, bus_kind: u16, epoch: u64) {
        if epoch == 0 {
            return;
        }
        let mut empty_slot = MAX_TRACKED_BUS_EPOCHS;
        let mut i = 0usize;
        while i < MAX_TRACKED_BUS_EPOCHS {
            if self.last_epochs[i].0 == bus_kind {
                self.last_epochs[i].1 = epoch;
                return;
            }
            if self.last_epochs[i].0 == 0 && empty_slot == MAX_TRACKED_BUS_EPOCHS {
                empty_slot = i;
            }
            i += 1;
        }
        if empty_slot < MAX_TRACKED_BUS_EPOCHS {
            self.last_epochs[empty_slot] = (bus_kind, epoch);
        }
    }

    #[must_use]
    pub fn get(&self, device_uid: u32) -> Option<&DeviceDesc> {
        let idx = self.find_slot(device_uid)?;
        Some(&self.descs[idx])
    }

    /// Probe one open `BusEnumeratorPort`, skipping in O(1) when `current_epoch()` is unchanged
    /// and performing exactly one authoritative CRC32C validation per discovered descriptor.
    pub fn probe_bus<E: BusEnumeratorPort + ?Sized>(
        &mut self,
        enumerator: &mut E,
    ) -> Result<ProbeDeltaReport, KernelErrorCode> {
        let bus = enumerator.bus_kind();
        if !bus.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        let cur_epoch = enumerator.current_epoch();
        if cur_epoch != 0 && self.cached_epoch(bus.0) == cur_epoch {
            self.epoch_skips = self.epoch_skips.saturating_add(1);
            return Ok(ProbeDeltaReport::default());
        }

        let mut buf = [DeviceDesc::empty(); SVC_MAX_DEVMGR_PROBES];
        let count = enumerator.enumerate(&mut buf)?;
        let mut report = ProbeDeltaReport {
            scanned: count,
            ..ProbeDeltaReport::default()
        };
        let mut seen_mask = 0u64;

        for dev in &buf[..count] {
            dev.validate()?;
            if dev.bus_kind != bus.0 {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            if let Some(existing) = self.find_slot(dev.device_uid) {
                self.descs[existing] = *dev;
                seen_mask |= 1u64 << existing;
            } else {
                let free = (!self.live_mask) & Self::VALID_MASK;
                if free == 0 {
                    return Err(KernelErrorCode::QuotaExceeded);
                }
                let slot = free.trailing_zeros() as usize;
                self.live_mask |= 1u64 << slot;
                self.uids[slot] = dev.device_uid;
                self.bus_kinds[slot] = bus.0;
                self.descs[slot] = *dev;
                self.insert_uid_lut(dev.device_uid, slot);
                seen_mask |= 1u64 << slot;
                if report.added_count < SVC_MAX_DEVMGR_PROBES {
                    report.added_uids[report.added_count] = dev.device_uid;
                    report.added_count += 1;
                }
            }
        }

        // Any previously tracked device on this bus that disappeared is flagged as removed.
        let mut removed_any = false;
        let mut scan = self.live_mask;
        while scan != 0 {
            let slot = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.bus_kinds[slot] == bus.0 && ((seen_mask >> slot) & 1) == 0 {
                let uid = self.uids[slot];
                self.live_mask &= !(1u64 << slot);
                self.uids[slot] = 0;
                self.bus_kinds[slot] = 0;
                removed_any = true;
                if report.removed_count < SVC_MAX_DEVMGR_PROBES {
                    report.removed_uids[report.removed_count] = uid;
                    report.removed_count += 1;
                }
            }
        }
        if removed_any {
            self.rebuild_uid_lut();
        }

        self.record_epoch(bus.0, cur_epoch);
        Ok(report)
    }

    #[inline]
    fn insert_uid_lut(&mut self, uid: u32, slot: usize) {
        let start = uid_hash(uid);
        for step in 0..64usize {
            let b = (start + step) & 63;
            if self.uid_lut[b] == UID_LUT_EMPTY {
                self.uid_lut[b] = slot as u8;
                return;
            }
        }
    }

    fn rebuild_uid_lut(&mut self) {
        self.uid_lut.fill(UID_LUT_EMPTY);
        let mut m = self.live_mask;
        while m != 0 {
            let slot = m.trailing_zeros() as usize;
            m &= m - 1;
            self.insert_uid_lut(self.uids[slot], slot);
        }
    }

    #[inline]
    fn find_slot(&self, uid: u32) -> Option<usize> {
        if uid == 0 || self.live_mask == 0 {
            return None;
        }
        let start = uid_hash(uid);
        for step in 0..64usize {
            let s = self.uid_lut[(start + step) & 63];
            if s == UID_LUT_EMPTY {
                return None;
            }
            let idx = usize::from(s);
            if idx < MAX_DEVS && ((self.live_mask >> idx) & 1) != 0 && self.uids[idx] == uid {
                return Some(idx);
            }
        }
        None
    }
}
