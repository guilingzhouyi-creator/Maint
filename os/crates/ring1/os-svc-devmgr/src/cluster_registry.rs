//! 6-Cluster Declarative Driver Classification, Admission, Mount & Quarantine Registry
//! (`DriverClusterRegistry<N>`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Replaces scattered `is_virtio_blk` hardcoding in Ring 1 `os-sysd-bin` with centralized
//! classification across all 6 canonical clusters (`BootCore`, `InputHid`, `DisplayGpu`,
//! `StorageBlock`, `PlatformBus`, `AccelNet`) backed by `os_abi::device_abi::classify_device`.

use os_abi::constants::{
    BUS_KIND_ACPI_PLATFORM, BUS_KIND_PCIE_ECAM, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_DEVICE,
    SVC_MATCH_VENDOR, VIRTIO_SPEC_DEV_BLK_MODERN, VIRTIO_SPEC_DEV_BLK_TRANSITIONAL,
    VIRTIO_SPEC_DEV_GPU, VIRTIO_SPEC_DEV_INPUT, VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::device_abi::{
    DeviceDesc, DeviceLifecycleState, DriverClassCluster, DriverClassId, DriverIsolationTier,
    DriverMatchRule, DriverMountPolicy, PeripheralActivationPolicy, PeripheralClass,
};
use os_abi::error::KernelErrorCode;
use os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot;

use crate::matcher::DriverMatchTable;

/// Compact per-device runtime classification & binding entry (`0` heap, `.bss` zero-compatible).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverClusterEntry {
    pub active: bool,
    pub device_uid: u32,
    pub bus_kind: u16,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub cluster: DriverClassCluster,
    pub peripheral_class: PeripheralClass,
    pub activation_policy: PeripheralActivationPolicy,
    pub mount_policy: DriverMountPolicy,
    pub isolation_tier: DriverIsolationTier,
    pub state: DeviceLifecycleState,
    pub grant_epoch: u32,
    pub restart_count: u16,
    pub quarantined: bool,
}

impl DriverClusterEntry {
    pub const ZERO: Self = Self {
        active: false,
        device_uid: 0,
        bus_kind: 0,
        vendor_id: 0,
        device_id: 0,
        class_code: 0,
        subclass: 0,
        cluster: DriverClassCluster::BootCore,
        peripheral_class: PeripheralClass::PlatformAux,
        activation_policy: PeripheralActivationPolicy::BootCore,
        mount_policy: DriverMountPolicy::BootRequired,
        isolation_tier: DriverIsolationTier::Tier0EmergencyRing0,
        state: DeviceLifecycleState::Discovered,
        grant_epoch: 0,
        restart_count: 0,
        quarantined: false,
    };

    /// Human-readable driver binding label derived purely from cluster/tier/state (zero hardcoding).
    #[must_use]
    pub const fn driver_label(&self) -> &'static str {
        if self.quarantined || matches!(self.state, DeviceLifecycleState::Quarantined) {
            return "quarantined";
        }
        if self.bus_kind == BUS_KIND_ACPI_PLATFORM {
            return match self.class_code {
                0x07 => "r0.uart",
                0x03 => "r0.gop_wc",
                _ => "r0.plat",
            };
        }
        match self.cluster {
            DriverClassCluster::BootCore => "core.kernel",
            DriverClassCluster::DisplayGpu => "drv.gpu",
            DriverClassCluster::StorageBlock => {
                if self.grant_epoch > 0 || matches!(self.state, DeviceLifecycleState::Online) {
                    "drv.block"
                } else {
                    "blk.ready"
                }
            }
            DriverClassCluster::InputHid => {
                if self.grant_epoch > 0 || matches!(self.state, DeviceLifecycleState::Online) {
                    "drv.input"
                } else {
                    "input.ready"
                }
            }
            DriverClassCluster::PlatformBus => "pcie.root",
            DriverClassCluster::AccelNet => "net.ready",
        }
    }

    #[must_use]
    pub const fn state_label(&self) -> &'static str {
        if self.quarantined {
            return "quarantined";
        }
        match self.state {
            DeviceLifecycleState::Online => {
                if self.grant_epoch > 0 {
                    "bound"
                } else {
                    "online"
                }
            }
            DeviceLifecycleState::Matched | DeviceLifecycleState::Admitted => "ready",
            DeviceLifecycleState::Binding => "binding",
            DeviceLifecycleState::Quarantined => "quarantined",
            DeviceLifecycleState::Detached => "detached",
            DeviceLifecycleState::Degraded => "degraded",
            DeviceLifecycleState::Discovered => {
                if self.class_code == 0x06 {
                    "bridge"
                } else {
                    "unbound"
                }
            }
        }
    }

    #[must_use]
    pub const fn is_bound(&self) -> bool {
        !self.quarantined
            && (matches!(self.state, DeviceLifecycleState::Online) || self.class_code == 0x06)
    }
}

/// Derive canonical `(cluster, mount_policy, isolation_tier)` for a discovered hardware device.
#[must_use]
pub const fn classify_device_policy(
    dev: &DeviceDesc,
) -> (DriverClassCluster, DriverMountPolicy, DriverIsolationTier) {
    let cluster = DriverClassCluster::classify_device(dev);
    if dev.bus_kind == BUS_KIND_ACPI_PLATFORM {
        return (
            cluster,
            DriverMountPolicy::BootRequired,
            DriverIsolationTier::Tier0EmergencyRing0,
        );
    }
    match cluster {
        DriverClassCluster::BootCore => (
            cluster,
            DriverMountPolicy::BootRequired,
            DriverIsolationTier::Tier0EmergencyRing0,
        ),
        DriverClassCluster::StorageBlock | DriverClassCluster::InputHid => (
            cluster,
            DriverMountPolicy::BootRequired,
            DriverIsolationTier::Tier1IsolatedCpl3,
        ),
        DriverClassCluster::DisplayGpu | DriverClassCluster::AccelNet => (
            cluster,
            DriverMountPolicy::HotplugAuto,
            DriverIsolationTier::Tier1IsolatedCpl3,
        ),
        DriverClassCluster::PlatformBus => (
            cluster,
            DriverMountPolicy::OnDemand,
            DriverIsolationTier::Tier2ServiceProxy,
        ),
    }
}

/// Centralized 6-cluster Ring 1 device/driver state table (`<= 24` live devices, `.bss` zero-init).
pub struct DriverClusterRegistry<const N: usize = 24> {
    pub entries: [DriverClusterEntry; N],
    pub count: u8,
    pub last_epoch: u32,
}

impl<const N: usize> Default for DriverClusterRegistry<N> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> DriverClusterRegistry<N> {
    pub const ZERO: Self = Self {
        entries: [DriverClusterEntry::ZERO; N],
        count: 0,
        last_epoch: 0,
    };

    /// Synchronize Domain A `HardwareInventorySnapshot` devices into the 6-cluster registry,
    /// preserving any operator-issued quarantine or dynamic bind transitions by `device_uid`.
    pub fn sync_from_inventory(
        &mut self,
        devices: &[DeviceDesc],
        hw_epoch: u32,
        rt: &KernelRuntimeTelemetrySnapshot,
        disks_online: u16,
    ) {
        let mut next_count = 0usize;
        let mut virtio_input_seen = 0u8;
        let ptr_hw_active = (rt.input_transport_flags
            & (os_abi::constants::INPUT_TRANSPORT_FLAG_VIRTIO_TABLET_ABS
                | os_abi::constants::INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE))
            != 0;
        for dev in devices.iter().take(N) {
            if dev.device_uid == 0 {
                continue;
            }
            let (cluster, policy, tier) = classify_device_policy(dev);
            let mut pclass = PeripheralClass::classify_device(dev);
            if dev.vendor_id == VIRTIO_SPEC_PCI_VENDOR_ID && dev.device_id == VIRTIO_SPEC_DEV_INPUT
            {
                if virtio_input_seen > 0 && ptr_hw_active {
                    pclass = PeripheralClass::GuiPointer;
                }
                virtio_input_seen = virtio_input_seen.saturating_add(1);
            }
            let act_pol = pclass.activation_policy();
            let prev = self.lookup(dev.device_uid).copied();
            let quarantined = prev.is_some_and(|p| p.quarantined);
            let (state, grant_epoch) = if quarantined {
                (DeviceLifecycleState::Quarantined, 0)
            } else if cluster == DriverClassCluster::StorageBlock
                && (rt.blk_grant_epoch > 0 || disks_online > 0)
            {
                (
                    DeviceLifecycleState::Online,
                    rt.blk_grant_epoch
                        .max(1)
                        .max(prev.map_or(0, |p| p.grant_epoch)),
                )
            } else if cluster == DriverClassCluster::InputHid
                && ((rt.input_transport_flags & os_abi::constants::INPUT_TRANSPORT_FLAG_VIRTIO_KBD)
                    != 0
                    || ptr_hw_active)
            {
                (
                    DeviceLifecycleState::Online,
                    prev.map_or(1, |p| p.grant_epoch.max(1)),
                )
            } else if prev.is_some_and(|p| p.grant_epoch > 0) {
                (
                    DeviceLifecycleState::Online,
                    prev.map_or(1, |p| p.grant_epoch),
                )
            } else if matches!(tier, DriverIsolationTier::Tier0EmergencyRing0) {
                (DeviceLifecycleState::Online, 0)
            } else if dev.class_code == 0x06 {
                (DeviceLifecycleState::Discovered, 0)
            } else {
                (DeviceLifecycleState::Matched, 0)
            };
            self.entries[next_count] = DriverClusterEntry {
                active: true,
                device_uid: dev.device_uid,
                bus_kind: dev.bus_kind,
                vendor_id: dev.vendor_id,
                device_id: dev.device_id,
                class_code: dev.class_code,
                subclass: dev.subclass,
                cluster,
                peripheral_class: pclass,
                activation_policy: act_pol,
                mount_policy: policy,
                isolation_tier: tier,
                state,
                grant_epoch,
                restart_count: if cluster == DriverClassCluster::StorageBlock {
                    rt.driver_restarts.min(u32::from(u16::MAX)) as u16
                } else {
                    prev.map_or(0, |p| p.restart_count)
                },
                quarantined,
            };
            next_count += 1;
        }
        for slot in &mut self.entries[next_count..] {
            *slot = DriverClusterEntry::ZERO;
        }
        self.count = next_count as u8;
        self.last_epoch = hw_epoch;
    }

    #[must_use]
    pub fn active_slice(&self) -> &[DriverClusterEntry] {
        &self.entries[..usize::from(self.count).min(N)]
    }

    #[must_use]
    pub fn lookup(&self, device_uid: u32) -> Option<&DriverClusterEntry> {
        self.active_slice()
            .iter()
            .find(|e| e.active && e.device_uid == device_uid)
    }

    fn find_mut_non_tier0(
        &mut self,
        device_uid: u32,
        tier0_err: KernelErrorCode,
    ) -> Result<&mut DriverClusterEntry, KernelErrorCode> {
        let n = usize::from(self.count).min(N);
        let ent = self.entries[..n]
            .iter_mut()
            .find(|e| e.active && e.device_uid == device_uid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if matches!(ent.isolation_tier, DriverIsolationTier::Tier0EmergencyRing0) {
            return Err(tier0_err);
        }
        Ok(ent)
    }

    /// Manually bind (or clear quarantine and rebind) a discovered device by `device_uid`.
    pub fn bind_device(&mut self, device_uid: u32) -> Result<u32, KernelErrorCode> {
        let ent = self.find_mut_non_tier0(device_uid, KernelErrorCode::InvalidRequest)?;
        ent.quarantined = false;
        ent.state = DeviceLifecycleState::Online;
        ent.grant_epoch = ent.grant_epoch.saturating_add(1).max(1);
        Ok(ent.grant_epoch)
    }

    /// Quarantine a non-core driver device by `device_uid`, revoking its active grant epoch.
    pub fn quarantine_device(&mut self, device_uid: u32) -> Result<(), KernelErrorCode> {
        let ent = self.find_mut_non_tier0(device_uid, KernelErrorCode::PermissionDenied)?;
        ent.quarantined = true;
        ent.state = DeviceLifecycleState::Quarantined;
        ent.grant_epoch = 0;
        Ok(())
    }
}

const fn pcie_vid_did_rule(
    rule_id: u32,
    class_id: DriverClassId,
    priority: u16,
    vendor_id: u16,
    device_id: u16,
    hash_prefix: u64,
) -> DriverMatchRule {
    DriverMatchRule {
        rule_id,
        class_id: class_id.0,
        bus_kind: BUS_KIND_PCIE_ECAM,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
        vendor_id,
        device_id,
        priority,
        driver_image_hash_prefix: hash_prefix,
        ..DriverMatchRule::empty()
    }
    .seal()
}

/// Seed a declarative `DriverMatchTable` with standard 6-cluster match rules (shared by unit tests & `DriverOrchestrator`).
pub fn seed_default_cluster_rules<const R: usize>(
    table: &mut DriverMatchTable<R>,
) -> Result<usize, KernelErrorCode> {
    let rules = [
        pcie_vid_did_rule(
            1,
            DriverClassId::BLOCK,
            100,
            VIRTIO_SPEC_PCI_VENDOR_ID,
            VIRTIO_SPEC_DEV_BLK_MODERN,
            0x424C_4B31,
        ),
        pcie_vid_did_rule(
            2,
            DriverClassId::BLOCK,
            95,
            VIRTIO_SPEC_PCI_VENDOR_ID,
            VIRTIO_SPEC_DEV_BLK_TRANSITIONAL,
            0x424C_4B30,
        ),
        pcie_vid_did_rule(
            3,
            DriverClassId::INPUT,
            100,
            VIRTIO_SPEC_PCI_VENDOR_ID,
            VIRTIO_SPEC_DEV_INPUT,
            0x494E_5054,
        ),
        pcie_vid_did_rule(
            4,
            DriverClassId::DISPLAY,
            90,
            VIRTIO_SPEC_PCI_VENDOR_ID,
            VIRTIO_SPEC_DEV_GPU,
            0x4750_5531,
        ),
        DriverMatchRule {
            rule_id: 5,
            priority: 50,
            bus_kind: BUS_KIND_PCIE_ECAM,
            class_id: DriverClassId::DISPLAY.0,
            match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
            class_code: 0x03,
            driver_image_hash_prefix: 0x4449_5350,
            ..DriverMatchRule::empty()
        }
        .seal(),
        DriverMatchRule {
            rule_id: 6,
            priority: 40,
            bus_kind: BUS_KIND_ACPI_PLATFORM,
            class_id: DriverClassId::FIRMWARE_PLATFORM.0,
            match_mask: SVC_MATCH_BUS,
            driver_image_hash_prefix: 0x504C_4154,
            ..DriverMatchRule::empty()
        }
        .seal(),
    ];
    let mut added = 0usize;
    for r in rules {
        table.register_rule(r)?;
        added += 1;
    }
    Ok(added)
}
