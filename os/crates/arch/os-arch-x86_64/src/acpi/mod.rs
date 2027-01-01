//! ACPI static table parsers (`MADT`, `MCFG`, `DMAR`, `SRAT`, `FADT`, `HPET`, `TPM2`) and
//! bounded HHDM `RSDP -> XSDT` hardware discovery walker.

pub use hhdm_walk::firmware;
pub mod hhdm_walk;
pub mod tables;

pub use firmware::{
    FadtInfo, HpetInfo, Tpm2Info, emit_firmware_nodes, parse_fadt, parse_hpet, parse_tpm2,
};
pub use hhdm_walk::{
    AcpiDiscoveryReport, BOOT_ACPI_MAX_DRHD, BootAcpiSummary, BootDmarUnit, HhdmPhysReader,
    PhysMemReader, discover_acpi_boot_tables_hhdm, discover_acpi_tables, discover_acpi_tables_hhdm,
};
pub use tables::{
    ACPI_SIG_SLIT, CoreTopologyEntry, CoreTopologyTable, DmarDeviceScope, DmarDrhdUnit, DmarInfo,
    HybridCoreClass, MAX_NUMA_DOMAINS, MadtInfo, McfgSegment, SLIT_DEFAULT_REMOTE_DISTANCE,
    SLIT_SELF_DISTANCE, SlitDistanceTable, SratCpuAffinity, SratInfo, SratMemAffinity, parse_dmar,
    parse_madt, parse_mcfg, parse_slit, parse_srat,
};
