//! Canonical 6-cluster architectural driver taxonomy, mount policy, and isolation tier ABI
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use crate::constants::{
    BUS_KIND_FIRMWARE_TABLE, BUS_KIND_USB_XHCI_HID, VIRTIO_SPEC_DEV_BLK_MODERN,
    VIRTIO_SPEC_DEV_BLK_TRANSITIONAL, VIRTIO_SPEC_DEV_GPU, VIRTIO_SPEC_DEV_INPUT,
    VIRTIO_SPEC_PCI_VENDOR_ID,
};
use crate::device_abi::DeviceDesc;

/// Strict hardware peripheral class governing activation policy and isolation boundaries.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PeripheralClass {
    #[default]
    PlatformAux = 0,
    /// Console keyboards & serial rescue input (`AlwaysActive` across GUI and non-GUI).
    ConsoleTextInput = 1,
    /// Mice, tablets, touchpads (`Ring2GuiOnly` — strictly quiesced outside Ring 2 GUI!).
    GuiPointer = 2,
    /// Display scanout & GPU acceleration (`AlwaysActive`; hardware cursor plane GUI-gated).
    DisplayScanout = 3,
    /// Persistent block & storage devices (`AlwaysActive`).
    BlockStorage = 4,
    /// Network interfaces (`OnDemandLinkEvent`).
    NetworkNic = 5,
}

impl PeripheralClass {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ConsoleTextInput,
            2 => Self::GuiPointer,
            3 => Self::DisplayScanout,
            4 => Self::BlockStorage,
            5 => Self::NetworkNic,
            _ => Self::PlatformAux,
        }
    }

    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PlatformAux => "platform-aux",
            Self::ConsoleTextInput => "console-kbd",
            Self::GuiPointer => "gui-pointer",
            Self::DisplayScanout => "display-gpu",
            Self::BlockStorage => "block-storage",
            Self::NetworkNic => "network-nic",
        }
    }

    #[inline]
    #[must_use]
    pub const fn activation_policy(self) -> PeripheralActivationPolicy {
        match self {
            Self::GuiPointer => PeripheralActivationPolicy::Ring2GuiOnly,
            Self::NetworkNic => PeripheralActivationPolicy::OnDemandLinkEvent,
            Self::PlatformAux => PeripheralActivationPolicy::BootCore,
            Self::ConsoleTextInput | Self::DisplayScanout | Self::BlockStorage => {
                PeripheralActivationPolicy::AlwaysActive
            }
        }
    }

    /// Classify a discovered device into its strict peripheral class.
    #[inline]
    #[must_use]
    pub const fn classify_device(desc: &DeviceDesc) -> Self {
        match DriverClassCluster::classify_device(desc) {
            DriverClassCluster::StorageBlock => Self::BlockStorage,
            DriverClassCluster::DisplayGpu => Self::DisplayScanout,
            DriverClassCluster::AccelNet => Self::NetworkNic,
            DriverClassCluster::InputHid => {
                if desc.class_code == 0x09 && desc.subclass == 0x02 {
                    Self::GuiPointer
                } else {
                    Self::ConsoleTextInput
                }
            }
            DriverClassCluster::BootCore | DriverClassCluster::PlatformBus => Self::PlatformAux,
        }
    }

    /// Classify a VirtIO-Input device by its verified hardware capability bits `(has_key, has_rel, has_abs)`.
    #[inline]
    #[must_use]
    pub const fn classify_virtio_input_caps(has_key: bool, has_rel: bool, has_abs: bool) -> Self {
        if has_abs || (has_rel && !has_key) {
            Self::GuiPointer
        } else {
            Self::ConsoleTextInput
        }
    }
}

/// Strict runtime activation policy bound to each [`PeripheralClass`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PeripheralActivationPolicy {
    #[default]
    BootCore = 0,
    AlwaysActive = 1,
    /// Hardware driver MUST ONLY be driven while Ring 2 GUI rendering is active.
    Ring2GuiOnly = 2,
    OnDemandLinkEvent = 3,
}

impl PeripheralActivationPolicy {
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::BootCore => "boot-core",
            Self::AlwaysActive => "always-on",
            Self::Ring2GuiOnly => "ring2-gui-only",
            Self::OnDemandLinkEvent => "link-event",
        }
    }
}

/// Canonical 6-cluster architectural driver taxonomy for centralized Ring 1 management.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DriverClassCluster {
    /// Ring 0 early boot/platform core (ACPI, APIC, IOMMU, HPET).
    #[default]
    BootCore = 0,
    /// Human input & HID devices (VirtIO-Input, xHCI HID, Tier-0 PS/2 fallback).
    InputHid = 1,
    /// Graphics, display scanout, and GPU acceleration (GOP, Bochs, VirtIO-GPU).
    DisplayGpu = 2,
    /// Persistent block & storage controllers (VirtIO-Blk, NVMe, AHCI).
    StorageBlock = 3,
    /// PCIe bridges, host controllers, and serial/platform management buses.
    PlatformBus = 4,
    /// Network interfaces & offloaded compute/crypto accelerators.
    AccelNet = 5,
}

impl DriverClassCluster {
    #[inline]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::BootCore),
            1 => Some(Self::InputHid),
            2 => Some(Self::DisplayGpu),
            3 => Some(Self::StorageBlock),
            4 => Some(Self::PlatformBus),
            5 => Some(Self::AccelNet),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::BootCore => "boot-core",
            Self::InputHid => "input-hid",
            Self::DisplayGpu => "display-gpu",
            Self::StorageBlock => "storage-blk",
            Self::PlatformBus => "platform-bus",
            Self::AccelNet => "accel-net",
        }
    }

    /// Classify a discovered hardware device into its canonical architectural cluster.
    #[inline]
    #[must_use]
    pub const fn classify_device(desc: &DeviceDesc) -> Self {
        if desc.vendor_id == VIRTIO_SPEC_PCI_VENDOR_ID {
            return match desc.device_id {
                VIRTIO_SPEC_DEV_INPUT => Self::InputHid,
                VIRTIO_SPEC_DEV_GPU => Self::DisplayGpu,
                VIRTIO_SPEC_DEV_BLK_MODERN | VIRTIO_SPEC_DEV_BLK_TRANSITIONAL => Self::StorageBlock,
                _ => Self::AccelNet,
            };
        }
        if desc.bus_kind == BUS_KIND_USB_XHCI_HID {
            return Self::InputHid;
        }
        if desc.bus_kind == BUS_KIND_FIRMWARE_TABLE {
            return Self::BootCore;
        }
        match desc.class_code {
            0x01 => Self::StorageBlock,
            0x02 | 0x0B | 0x10 | 0x12 => Self::AccelNet,
            0x03 => Self::DisplayGpu,
            0x09 => Self::InputHid,
            0x0C if desc.subclass == 0x03 => Self::InputHid,
            0x06..=0x08 => Self::PlatformBus,
            _ => Self::BootCore,
        }
    }
}

/// Centralized Ring 1 driver mount policy.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriverMountPolicy {
    #[default]
    BootRequired = 0,
    HotplugAuto = 1,
    OnDemand = 2,
    ManualAdmin = 3,
}

impl DriverMountPolicy {
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::BootRequired => "boot-req",
            Self::HotplugAuto => "hotplug",
            Self::OnDemand => "on-demand",
            Self::ManualAdmin => "manual",
        }
    }
}

/// Hardware isolation tier governing where a driver executes.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriverIsolationTier {
    #[default]
    Tier0EmergencyRing0 = 0,
    Tier1IsolatedCpl3 = 1,
    Tier2ServiceProxy = 2,
}

impl DriverIsolationTier {
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Tier0EmergencyRing0 => "T0:R0",
            Self::Tier1IsolatedCpl3 => "T1:CPL3",
            Self::Tier2ServiceProxy => "T2:R1",
        }
    }
}
