//! Contracts for Ring 1 `os-svc-governance`: declarative `DevicePolicyAdmission`
//! (ACS / DMA / PASID / image hash / anti-downgrade epoch) and 5-stage `GovAuditLoop`.

use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::audit::MacAuditEntry;
use os_abi::constants::*;
use os_abi::device_abi::{BusKind, DriverClassId};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{DeviceAdmissionReqV2, DeviceAdmissionVerdictV2};
use os_abi::service_channel::SoftDigestAccel;
use os_svc_governance::audit_seal::AuditBatchSealer;
use os_svc_governance::{
    DENY_REASON_ACS_REQUIRED, DENY_REASON_DMA_BUDGET_EXCEEDED, DENY_REASON_PASID_DENIED,
    DeviceClassPolicyRule, DevicePolicyAdmission, GovAuditLoop,
};

#[derive(Default)]
struct StubArch {
    pcr_extends: usize,
}

impl ArchPort for StubArch {
    type Error = KernelErrorCode;
    fn zero_frame(&mut self, _: FrameId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn map_frame(
        &mut self,
        _: VSpaceId,
        _: u64,
        _: FrameId,
        _: u8,
        _: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn unmap_range(&mut self, _: VSpaceId, _: u64, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn tlb_invalidate_range(
        &mut self,
        _: VSpaceId,
        _: u16,
        _: u64,
        _: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn asid_assign(&mut self, _: VSpaceId, _: AsidPoolId) -> Result<u16, Self::Error> {
        Ok(1)
    }
    fn iommu_map(
        &mut self,
        _: IommuDomainId,
        _: u64,
        _: FrameId,
        _: u64,
        _: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_unmap(&mut self, _: IommuDomainId, _: u64, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_invalidate(&mut self, _: IommuDomainId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_mask(&mut self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_ack(&mut self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn smp_fence_acquire(&mut self) {}
    fn smp_fence_release(&mut self) {}
    fn ipi_send(&mut self, _: u16) {}
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        out.fill(0xA5);
        Ok(())
    }
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn monotonic_ticks(&mut self) -> u64 {
        1
    }
    fn audit_root_extend(&mut self, _: &[u8; 32]) -> Result<(), Self::Error> {
        self.pcr_extends += 1;
        Ok(())
    }
}

#[test]
fn gov_audit_loop_enforces_declarative_device_policy_and_seals_audit_batch() {
    let mut policy = DevicePolicyAdmission::<16>::new(1);
    assert!(
        policy
            .add_rule(DeviceClassPolicyRule {
                active: true,
                bus_kind: BusKind::PCIE_ECAM,
                class_id: DriverClassId::BLOCK,
                require_acs: true,
                allow_dma: true,
                allow_pasid: false,
                max_dma_mb: 64,
                required_image_hash_prefix: 0xAA00_0001,
            })
            .is_ok()
    );
    assert!(
        policy
            .add_rule(DeviceClassPolicyRule {
                active: true,
                bus_kind: BusKind::PCIE_ECAM,
                class_id: DriverClassId::ACCEL,
                require_acs: true,
                allow_dma: true,
                allow_pasid: true,
                max_dma_mb: 512,
                required_image_hash_prefix: 0,
            })
            .is_ok()
    );

    let req_ok = DeviceAdmissionReqV2 {
        device_uid: 1,
        rule_id: 10,
        bus_kind: BUS_KIND_PCIE_ECAM,
        class_id: DRV_CLASS_BLOCK,
        driver_image_hash_prefix: 0xAA00_0001,
        requested_dma_bytes: 32 * 1024 * 1024,
        policy_epoch: 1,
        dev_flags: SVC_DEV_FLAG_ACS_ISOLATED,
        ..DeviceAdmissionReqV2::default()
    }
    .seal();
    let req_no_acs = DeviceAdmissionReqV2 {
        device_uid: 2,
        rule_id: 10,
        bus_kind: BUS_KIND_PCIE_ECAM,
        class_id: DRV_CLASS_BLOCK,
        driver_image_hash_prefix: 0xAA00_0001,
        requested_dma_bytes: 16 * 1024 * 1024,
        policy_epoch: 1,
        dev_flags: 0,
        ..DeviceAdmissionReqV2::default()
    }
    .seal();
    let req_over_dma = DeviceAdmissionReqV2 {
        device_uid: 3,
        rule_id: 10,
        bus_kind: BUS_KIND_PCIE_ECAM,
        class_id: DRV_CLASS_BLOCK,
        driver_image_hash_prefix: 0xAA00_0001,
        requested_dma_bytes: 128 * 1024 * 1024,
        policy_epoch: 1,
        dev_flags: SVC_DEV_FLAG_ACS_ISOLATED,
        ..DeviceAdmissionReqV2::default()
    }
    .seal();
    let req_pasid_denied = DeviceAdmissionReqV2 {
        device_uid: 4,
        rule_id: 10,
        bus_kind: BUS_KIND_PCIE_ECAM,
        class_id: DRV_CLASS_BLOCK,
        driver_image_hash_prefix: 0xAA00_0001,
        requested_dma_bytes: 16 * 1024 * 1024,
        policy_epoch: 1,
        requested_pasid: 7,
        dev_flags: SVC_DEV_FLAG_ACS_ISOLATED,
        ..DeviceAdmissionReqV2::default()
    }
    .seal();

    let mut verdicts = [DeviceAdmissionVerdictV2::default(); 4];
    let mut sealer = AuditBatchSealer::new();
    let mut arch = StubArch::default();
    let mut gov_loop = GovAuditLoop::new();
    let audit_entry = MacAuditEntry {
        seq: 1,
        domain_id: DOMAIN_DEVMGR,
        tool_id: OP_GOV_DEVICE_ADMIT,
        decision: 1,
        reserved: [0; 7],
        error_code: 0,
        policy_epoch: 1,
        args_sha256_prefix: [1; 16],
        uri_sha256_prefix: [2; 16],
        prev_mac: [0; 16],
        mac: [3; 16],
    };

    let rep = gov_loop.step_tick(
        &mut policy,
        &mut sealer,
        &mut arch,
        &SoftDigestAccel,
        &[req_ok, req_no_acs, req_over_dma, req_pasid_denied],
        &mut verdicts,
        &[audit_entry],
    );
    assert!(rep.is_ok());
    if let Ok(r) = rep {
        assert_eq!(r.admitted, 1);
        assert_eq!(r.denied, 3);
        assert_eq!(r.audit_entries_sealed, 1);
        assert_eq!(r.acked_last_seq, 1);
    }
    assert!(verdicts[0].is_admitted());
    assert_eq!(verdicts[1].deny_reason, DENY_REASON_ACS_REQUIRED);
    assert_eq!(verdicts[2].deny_reason, DENY_REASON_DMA_BUDGET_EXCEEDED);
    assert_eq!(verdicts[3].deny_reason, DENY_REASON_PASID_DENIED);
    assert_eq!(arch.pcr_extends, 1);
}

#[test]
fn dev_policy_admits_zero_dma_for_input_and_external_classes() {
    use os_abi::constants::{BUS_KIND_ACPI_PLATFORM, DRV_CLASS_EXT_BASE, DRV_CLASS_INPUT};
    use os_abi::device_abi::DeviceAdmissionPort;

    let mut policy = DevicePolicyAdmission::<8>::new(1);
    let ext_class = DriverClassId(DRV_CLASS_EXT_BASE + 7);
    assert!(
        policy
            .add_rule(DeviceClassPolicyRule {
                active: true,
                bus_kind: BusKind::ACPI_PLATFORM,
                class_id: DriverClassId::INPUT,
                require_acs: false,
                allow_dma: false,
                allow_pasid: false,
                max_dma_mb: 0,
                required_image_hash_prefix: 0,
            })
            .is_ok()
    );
    assert!(
        policy
            .add_rule(DeviceClassPolicyRule {
                active: true,
                bus_kind: BusKind(0),
                class_id: ext_class,
                require_acs: false,
                allow_dma: false,
                allow_pasid: false,
                max_dma_mb: 0,
                required_image_hash_prefix: 0,
            })
            .is_ok()
    );
    // Inconsistent rules MUST fail closed.
    assert_eq!(
        policy.add_rule(DeviceClassPolicyRule {
            active: true,
            bus_kind: BusKind(0),
            class_id: DriverClassId::INPUT,
            require_acs: false,
            allow_dma: true,
            allow_pasid: false,
            max_dma_mb: 0,
            required_image_hash_prefix: 0,
        }),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        policy.add_rule(DeviceClassPolicyRule {
            active: true,
            bus_kind: BusKind(0),
            class_id: DriverClassId::INPUT,
            require_acs: false,
            allow_dma: false,
            allow_pasid: false,
            max_dma_mb: 4,
            required_image_hash_prefix: 0,
        }),
        Err(KernelErrorCode::InvalidField)
    );
    let ok_req = DeviceAdmissionReqV2 {
        device_uid: 77,
        rule_id: 1,
        bus_kind: BUS_KIND_ACPI_PLATFORM,
        class_id: DRV_CLASS_INPUT,
        requested_dma_bytes: 0,
        policy_epoch: 1,
        ..DeviceAdmissionReqV2::default()
    }
    .seal();
    let Ok(v_ok) = policy.evaluate_device_admission(&ok_req) else {
        std::process::exit(101);
    };
    assert!(v_ok.is_admitted());
    assert_eq!(v_ok.approved_dma_mb, 0);

    let dma_req = DeviceAdmissionReqV2 {
        device_uid: 78,
        rule_id: 2,
        bus_kind: BUS_KIND_ACPI_PLATFORM,
        class_id: ext_class.0,
        requested_dma_bytes: 4096,
        policy_epoch: 1,
        ..DeviceAdmissionReqV2::default()
    }
    .seal();
    let Ok(v_deny) = policy.evaluate_device_admission(&dma_req) else {
        std::process::exit(101);
    };
    assert!(!v_deny.is_admitted());
    assert_eq!(v_deny.deny_reason, DENY_REASON_DMA_BUDGET_EXCEEDED);
}
