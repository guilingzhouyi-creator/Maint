//! Unified DMAR-bound PCIe ECAM hardware enumerator (`EcamTopologyEnumerator`, `0` unsafe,
//! `#![no_std]`, zero heap).
//!
//! Combines bridge-pruned ECAM discovery with ACPI DMAR DRHD scope resolution and deterministic
//! `stable_device_uid` assignment, implementing `os_abi::ports::HardwareEnumeratorPort`.

use os_abi::constants::{BUS_KIND_PCIE_ECAM, SVC_DEV_FLAG_IOMMU_PROTECTED};
use os_abi::device_abi::{BusKind, DeviceDesc};
use os_abi::error::KernelErrorCode;
use os_abi::hw_inventory_snapshot::stable_device_uid;
use os_abi::ports::HardwareEnumeratorPort;

use crate::acpi::{DmarInfo, McfgSegment};
use crate::pci::ecam::{PciEcamReadPort, scan_mcfg_segment_readonly};

/// DMAR-aware bridge-pruned PCIe segment scan assigning deterministic `stable_device_uid`s and
/// authoritative per-BDF `iommu_unit_idx` + `SVC_DEV_FLAG_IOMMU_PROTECTED` flags (`0` unsafe).
#[cold]
#[inline(never)]
pub fn scan_mcfg_segment_with_dmar<R: PciEcamReadPort>(
    reader: &R,
    segment: McfgSegment,
    dmar: Option<&DmarInfo>,
    out: &mut [DeviceDesc],
) -> Result<usize, KernelErrorCode> {
    let count = scan_mcfg_segment_readonly(reader, segment, 0, false, 1, out)?;
    for desc in &mut out[..count] {
        let bdf = desc.bus_addr_bdf as u16;
        let bus = (bdf >> 8) as u8;
        let dev = ((bdf >> 3) & 0x1F) as u8;
        let func = (bdf & 0x07) as u8;
        desc.device_uid = stable_device_uid(
            BUS_KIND_PCIE_ECAM,
            segment.segment_group,
            desc.bus_addr_bdf,
            desc.vendor_id,
            desc.device_id,
            desc.revision,
        );
        if let Some(unit_idx) =
            dmar.and_then(|d| d.resolve_iommu_unit_for_bdf(segment.segment_group, bus, dev, func))
        {
            desc.iommu_unit_idx = unit_idx;
            desc.flags |= SVC_DEV_FLAG_IOMMU_PROTECTED;
        } else {
            desc.iommu_unit_idx = 0;
            desc.flags &= !SVC_DEV_FLAG_IOMMU_PROTECTED;
        }
        *desc = desc.seal();
    }
    Ok(count)
}

/// Unified `HardwareEnumeratorPort` adapter binding an `MCFG` ECAM window and optional `DMAR` info.
pub struct EcamTopologyEnumerator<'a, R: PciEcamReadPort> {
    pub reader: &'a R,
    pub segment: McfgSegment,
    pub dmar: Option<&'a DmarInfo>,
    pub epoch: u32,
}

impl<'a, R: PciEcamReadPort> EcamTopologyEnumerator<'a, R> {
    #[must_use]
    pub const fn new(
        reader: &'a R,
        segment: McfgSegment,
        dmar: Option<&'a DmarInfo>,
        epoch: u32,
    ) -> Self {
        Self {
            reader,
            segment,
            dmar,
            epoch,
        }
    }
}

impl<R: PciEcamReadPort> HardwareEnumeratorPort for EcamTopologyEnumerator<'_, R> {
    fn bus_kind(&self) -> BusKind {
        BusKind::PCIE_ECAM
    }

    fn topology_epoch(&self) -> u32 {
        self.epoch
    }

    fn enumerate_devices(&self, out: &mut [DeviceDesc]) -> usize {
        scan_mcfg_segment_with_dmar(self.reader, self.segment, self.dmar, out).unwrap_or(0)
    }
}
