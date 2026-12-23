//! Lock-free Seqlock hardware inventory snapshot (`HardwareInventorySnapshot`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, zero `.data` static initialization).
//!
//! Bridges Ring 0 boot/hotplug bus discovery directly into Ring 1 `DeviceProber` / `DriverOrchestrator`
//! via deterministic `stable_device_uid` hashing and monotonic `topology_epoch` versioning.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::device_abi::{BusKind, DeviceDesc};
use crate::error::KernelErrorCode;
use crate::ports::HardwareEnumeratorPort;

/// Maximum devices exported in the default lock-free hardware inventory snapshot.
pub const HW_INVENTORY_DEFAULT_MAX_DEVS: usize = 32;

/// Compute a deterministic, non-zero 32-bit device UID from stable hardware coordinates.
///
/// Guarantees identical UIDs across cold reboots and hotplug rescans for the same physical
/// bus/segment/BDF/vendor/device/revision tuple without relying on enumeration order.
#[inline]
#[must_use]
pub const fn stable_device_uid(
    bus_kind: u16,
    segment: u16,
    bus_addr_bdf: u32,
    vendor_id: u16,
    device_id: u16,
    revision: u8,
) -> u32 {
    let h = ((bus_kind as u32) << 16)
        ^ (segment as u32).wrapping_mul(0x85EB_CA6B)
        ^ bus_addr_bdf.wrapping_mul(0x9E37_79B1)
        ^ (((vendor_id as u32) << 16) | (device_id as u32)).wrapping_mul(0xC2B2_AE35)
        ^ (revision as u32).wrapping_mul(0x27D4_EB2F);
    let m = (h ^ (h >> 16)).wrapping_mul(0x85EB_CA6B);
    (m ^ (m >> 13)) | 1
}

/// Lock-free Seqlock hardware inventory snapshot published by Ring 0 and read RO by Ring 1.
///
/// All-zero `ZERO` initializer guarantees `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
#[repr(C, align(64))]
pub struct HardwareInventorySnapshot<const MAX_DEVS: usize = HW_INVENTORY_DEFAULT_MAX_DEVS> {
    /// Even = stable snapshot; odd = writer update in progress.
    seqlock: AtomicU32,
    /// Monotonic topology epoch bumped on every inventory publication or hotplug delta.
    topology_epoch: AtomicU32,
    /// Number of valid populated `DeviceDesc` entries (`<= MAX_DEVS`).
    device_count: AtomicU32,
    /// Number of active hardware IOMMU remapping units discovered via firmware.
    iommu_unit_count: AtomicU32,
    /// Padding to keep `devices` cleanly 64-byte aligned.
    _pad: [u32; 12],
    devices: [DeviceDesc; MAX_DEVS],
}

impl<const MAX_DEVS: usize> HardwareInventorySnapshot<MAX_DEVS> {
    /// All-zero constant constructor guaranteeing `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            seqlock: AtomicU32::new(0),
            topology_epoch: AtomicU32::new(0),
            device_count: AtomicU32::new(0),
            iommu_unit_count: AtomicU32::new(0),
            _pad: [0; 12],
            devices: [DeviceDesc::empty(); MAX_DEVS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn topology_epoch(&self) -> u32 {
        self.topology_epoch.load(Ordering::Acquire)
    }

    #[inline(always)]
    #[must_use]
    pub fn device_count(&self) -> usize {
        (self.device_count.load(Ordering::Acquire) as usize).min(MAX_DEVS)
    }

    #[inline(always)]
    #[must_use]
    pub fn iommu_unit_count(&self) -> u8 {
        self.iommu_unit_count.load(Ordering::Acquire) as u8
    }

    /// Publish a validated batch of `DeviceDesc` entries atomically under Seqlock ordering.
    /// Returns the new monotonic `topology_epoch`.
    pub fn publish_batch(
        &mut self,
        entries: &[DeviceDesc],
        iommu_units: u8,
    ) -> Result<u32, KernelErrorCode> {
        if entries.len() > MAX_DEVS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        for d in entries {
            d.validate()?;
        }
        let s0 = self.seqlock.load(Ordering::Relaxed);
        self.seqlock.store(s0.wrapping_add(1), Ordering::Release);
        let n = entries.len();
        self.devices[..n].copy_from_slice(entries);
        let mut i = n;
        while i < MAX_DEVS {
            self.devices[i] = DeviceDesc::empty();
            i += 1;
        }
        self.device_count.store(n as u32, Ordering::Relaxed);
        self.iommu_unit_count
            .store(u32::from(iommu_units), Ordering::Relaxed);
        let next_epoch = self.topology_epoch.load(Ordering::Relaxed).wrapping_add(1);
        self.topology_epoch.store(next_epoch, Ordering::Relaxed);
        self.seqlock.store(s0.wrapping_add(2), Ordering::Release);
        Ok(next_epoch)
    }

    /// Reserve and zero-initialize the next boot device slot in place (zero 64 B stack staging).
    #[cold]
    pub fn alloc_boot_slot(&mut self) -> Option<&mut DeviceDesc> {
        let cur = self.device_count.load(Ordering::Relaxed) as usize;
        if cur >= MAX_DEVS {
            return None;
        }
        self.device_count.store((cur + 1) as u32, Ordering::Relaxed);
        self.devices[cur] = DeviceDesc::empty();
        Some(&mut self.devices[cur])
    }

    /// Append an already-sealed `DeviceDesc` directly during boot discovery (single-writer Ring 0).
    /// Zero CRC re-validation overhead on the cold boot path since callers pass `.seal()`.
    #[cold]
    pub fn push_sealed_boot_device(&mut self, desc: DeviceDesc) -> bool {
        if let Some(slot) = self.alloc_boot_slot() {
            *slot = desc;
            true
        } else {
            false
        }
    }

    /// Finalize boot discovery by publishing the IOMMU unit count and bumping `topology_epoch`.
    pub fn seal_boot_epoch(&mut self, iommu_units: u8) -> u32 {
        let s0 = self.seqlock.load(Ordering::Relaxed);
        self.seqlock.store(s0.wrapping_add(1), Ordering::Release);
        self.iommu_unit_count
            .store(u32::from(iommu_units), Ordering::Relaxed);
        let next = self.topology_epoch.load(Ordering::Relaxed).wrapping_add(1);
        self.topology_epoch.store(next, Ordering::Relaxed);
        self.seqlock.store(s0.wrapping_add(2), Ordering::Release);
        next
    }

    /// Lock-free consistent read of all entries matching `bus_filter` (`None` = all buses).
    /// Returns `(copied_count, topology_epoch)` or `Err(Busy)` if bounded retries exhausted.
    pub fn read_consistent(
        &self,
        bus_filter: Option<BusKind>,
        out: &mut [DeviceDesc],
    ) -> Result<(usize, u32), KernelErrorCode> {
        for _ in 0..8 {
            let s1 = self.seqlock.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let cnt = (self.device_count.load(Ordering::Acquire) as usize).min(MAX_DEVS);
            let epoch = self.topology_epoch.load(Ordering::Acquire);
            let mut written = 0usize;
            for dev in &self.devices[..cnt] {
                if written >= out.len() {
                    break;
                }
                if bus_filter.is_none_or(|b| b.0 == dev.bus_kind) {
                    out[written] = *dev;
                    written += 1;
                }
            }
            let s2 = self.seqlock.load(Ordering::Acquire);
            if s1 == s2 {
                return Ok((written, epoch));
            }
        }
        Err(KernelErrorCode::Busy)
    }
}

impl<const MAX_DEVS: usize> HardwareEnumeratorPort for HardwareInventorySnapshot<MAX_DEVS> {
    fn bus_kind(&self) -> BusKind {
        BusKind::PCIE_ECAM
    }

    fn topology_epoch(&self) -> u32 {
        self.topology_epoch()
    }

    fn enumerate_devices(&self, out: &mut [DeviceDesc]) -> usize {
        self.read_consistent(None, out).map_or(0, |(n, _)| n)
    }
}
