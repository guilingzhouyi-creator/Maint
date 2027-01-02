//! Intel VT-d (`DMAR`) / AMD-Vi (`IVRS`) default-deny IOMMU domain & second-level page table manager.

pub use vtd::multi_drhd;
pub use vtd::pasid;
pub mod vtd;
pub mod vtd_hw;

pub use multi_drhd::{
    DomainInvalidationPlan, RoutedDevTlbInv, VTD_DEV_TLB_GLOBAL_ADDR_MASK, VTD_DEV_TLB_SIZE_BIT,
    VTD_QI_TYPE_DEV_TLB_INV, VTD_QI_TYPE_INV_WAIT, VtdDevTlbInvDesc, VtdMultiDrhdRouter,
    VtdQiWaitDesc,
};
pub use pasid::{
    PASID_ENTRY_AW_48BIT, PASID_ENTRY_PGTT_SL_ONLY, PASID_ENTRY_PRESENT, PasidTable,
    ScalablePasidEntry, encode_pasid_iotlb_inv_desc,
};
pub use vtd::{IommuBackendKind, IommuMappingEntry, VtdHardwareUnit};
pub use vtd_hw::{VtdAddressWidth, VtdHwController};
