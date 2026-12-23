//! Open bus kinds, open driver class IDs, managed unit kinds, match flags, and FSM state IDs.

/// Well-known open bus kind identifiers (`0x8000..=0xFFFF` reserved for external buses).
pub const BUS_KIND_PCIE_ECAM: u16 = 1;
pub const BUS_KIND_ACPI_PLATFORM: u16 = 2;
pub const BUS_KIND_VIRTIO_MMIO: u16 = 3;
pub const BUS_KIND_VIRTUAL_SYNTH: u16 = 4;
pub const BUS_KIND_FIRMWARE_TABLE: u16 = 5;
pub const BUS_KIND_USB_XHCI_HID: u16 = 6;
pub const BUS_KIND_EXT_BASE: u16 = 0x8000;

/// Well-known open driver class identifiers (`0x8000..=0xFFFF` reserved for external classes).
pub const DRV_CLASS_BLOCK: u16 = 1;
pub const DRV_CLASS_ACCEL: u16 = 2;
pub const DRV_CLASS_NET: u16 = 3;
pub const DRV_CLASS_DISPLAY: u16 = 4;
pub const DRV_CLASS_INPUT: u16 = 5;
pub const DRV_CLASS_SERIAL_RESCUE: u16 = 6;
pub const DRV_CLASS_FIRMWARE_PLATFORM: u16 = 7;
pub const DRV_CLASS_EXT_BASE: u16 = 0x8000;

/// Well-known open managed unit kinds for Ring 1 `ProcessManager`.
pub const SVC_UNIT_KIND_CONTROL_PLANE: u16 = 1;
pub const SVC_UNIT_KIND_SERVICE: u16 = 2;
pub const SVC_UNIT_KIND_DRIVER: u16 = 3;
pub const SVC_UNIT_KIND_RESCUE: u16 = 4;
pub const SVC_UNIT_KIND_EXT_BASE: u16 = 0x8000;

/// Declarative driver match predicate bitmask (`DriverMatchRule::match_mask`).
pub const SVC_MATCH_BUS: u16 = 1 << 0;
pub const SVC_MATCH_VENDOR: u16 = 1 << 1;
pub const SVC_MATCH_DEVICE: u16 = 1 << 2;
pub const SVC_MATCH_CLASS: u16 = 1 << 3;
pub const SVC_MATCH_SUBCLASS: u16 = 1 << 4;
pub const SVC_MATCH_PROGIF: u16 = 1 << 5;
pub const SVC_MATCH_COMPAT_HASH: u16 = 1 << 6;
pub const SVC_MATCH_REQUIRE_ACS: u16 = 1 << 7;
pub const SVC_MATCH_ALL: u16 = 0x00FF;

/// Hardware device descriptor flags (`DeviceDesc::flags`).
pub const SVC_DEV_FLAG_ACS_ISOLATED: u16 = 1 << 0;
pub const SVC_DEV_FLAG_MSIX_CAPABLE: u16 = 1 << 1;
pub const SVC_DEV_FLAG_IOMMU_PROTECTED: u16 = 1 << 2;
pub const SVC_DEV_FLAG_HOTPLUGGABLE: u16 = 1 << 3;
pub const SVC_DEV_FLAG_PASID_CAPABLE: u16 = 1 << 4;
pub const SVC_DEV_FLAG_SRIOV_CAPABLE: u16 = 1 << 5;
pub const SVC_DEV_FLAG_ALL: u16 = 0x003F;

/// Ring 0 <-> Ring 1 driver data-plane passthrough modes (`DriverPassthroughGrant::mode`).
pub const SVC_PASSTHROUGH_MODE_ZERO_SYSCALL_DOORBELL: u8 = 1;
pub const SVC_PASSTHROUGH_MODE_PREAUTH_BATCH: u8 = 2;
pub const SVC_PASSTHROUGH_MODE_KERNEL_MEDIATED: u8 = 3;

/// Driver passthrough grant flags (`DriverPassthroughGrant::flags`).
pub const SVC_PASSTHROUGH_FLAG_PRE_PINNED_IOVA: u16 = 1 << 0;
pub const SVC_PASSTHROUGH_FLAG_FENCE_ENABLED: u16 = 1 << 1;
pub const SVC_PASSTHROUGH_FLAG_PASID_BOUND: u16 = 1 << 2;
pub const SVC_PASSTHROUGH_FLAG_ALL: u16 = 0x0007;

/// Deterministic governance admission deny reason codes (`DeviceAdmissionVerdict::deny_reason`).
pub const SVC_DENY_REASON_NONE: u8 = 0;
pub const SVC_DENY_REASON_NO_POLICY_RULE: u8 = 1;
pub const SVC_DENY_REASON_ACS_REQUIRED: u8 = 2;
pub const SVC_DENY_REASON_DMA_BUDGET_EXCEEDED: u8 = 3;
pub const SVC_DENY_REASON_PASID_DENIED: u8 = 4;
pub const SVC_DENY_REASON_IMAGE_HASH_DENIED: u8 = 5;
pub const SVC_DENY_REASON_STALE_POLICY_EPOCH: u8 = 6;

/// Device lifecycle states aligned 1:1 with `state_machine::DEVICE_FSM`.
pub const SVC_DEV_STATE_DISCOVERED: u8 = 0;
pub const SVC_DEV_STATE_MATCHED: u8 = 1;
pub const SVC_DEV_STATE_ADMITTED: u8 = 2;
pub const SVC_DEV_STATE_BINDING: u8 = 3;
pub const SVC_DEV_STATE_ONLINE: u8 = 4;
pub const SVC_DEV_STATE_DEGRADED: u8 = 5;
pub const SVC_DEV_STATE_QUARANTINED: u8 = 6;
pub const SVC_DEV_STATE_DETACHED: u8 = 7;

/// Circuit breaker states aligned 1:1 with `state_machine::CIRCUIT_FSM`.
pub const SVC_CIRCUIT_CLOSED: u8 = 0;
pub const SVC_CIRCUIT_OPEN: u8 = 1;
pub const SVC_CIRCUIT_HALF_OPEN: u8 = 2;
pub const SVC_CIRCUIT_QUARANTINED: u8 = 3;
pub const SVC_DEFAULT_CB_QUARANTINE_TRIP_LIMIT: u8 = 5;

/// Isolated CPL3 driver domain loop states aligned 1:1 with `state_machine::DRIVER_LOOP_FSM`.
pub const DRV_LOOP_INIT: u8 = 0;
pub const DRV_LOOP_ARMED: u8 = 1;
pub const DRV_LOOP_RUNNING: u8 = 2;
pub const DRV_LOOP_QUIESCING: u8 = 3;
pub const DRV_LOOP_FAULTED: u8 = 4;
pub const DRV_LOOP_STOPPED: u8 = 5;
