//! Intel VT-d (`DMAR`) / AMD-Vi (`IVRS`) default-deny IOMMU domain & second-level page table manager.

pub mod pasid;
pub mod vtd;
pub mod vtd_hw;

pub use pasid::{
    PASID_ENTRY_AW_48BIT, PASID_ENTRY_PGTT_SL_ONLY, PASID_ENTRY_PRESENT, PasidTable,
    ScalablePasidEntry, encode_pasid_iotlb_inv_desc,
};
pub use vtd::{IommuBackendKind, IommuMappingEntry, VtdHardwareUnit};
pub use vtd_hw::{VtdAddressWidth, VtdHwController};
