//! Boot-time kernel state initialization helpers (CSPRNG key derivation, default budget/TCB).

use os_abi::arch_port::ArchPort;
use os_abi::boot_info::KernelBootInfo;
use os_abi::bus_frame::OperationManifest;
use os_abi::constants::{ABI_DOM_AUDIT_KEY1, ABI_DOM_BOOT_GEN1};
use os_abi::crypto::{domain_hash, is_entropy_healthy};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};
use os_abi::policy_desc::StaticPolicyDesc;

use crate::cspace::CapSpace;
use crate::endpoint_ctx::{EndpointRegistry, EndpointRole, IsolatedEventQueue, RegisteredEndpoint};
use crate::governance::AuditRing;
use crate::governance::approval::ApprovalQueue;
use crate::governance::receipt::ReceiptTable;
use crate::governance::static_policy::PolicyState;
use crate::ipc::ReplyTable;
use crate::manifest::ManifestTable;
use crate::objects::budget::BudgetContext;
use crate::state::KernelState;

const fn default_boot_budget() -> BudgetContext {
    BudgetContext {
        id: 1,
        generation: 1,
        owner_domain_id: 1,
        parent_id: 0,
        parent_generation: 0,
        epoch: 0,
        max_targets: 1024,
        max_bytes: 1 << 30,
        max_deletes: 1024,
        max_subprocesses: 0,
        consumed_targets: 0,
        consumed_bytes: 0,
        consumed_deletes: 0,
        consumed_subprocesses: 0,
        delegated_targets: 0,
        delegated_bytes: 0,
        delegated_deletes: 0,
        revoked: false,
        reclaimed: false,
    }
}

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
    KernelState<P, CAPS, AUDIT, APPROVALS>
{
    /// Strict boot initialization returning `Result`: validates boot info, policy, manifests,
    /// and derives the audit MAC key from arch CSPRNG + boot entropy seed (weak entropy fails).
    pub fn from_boot_info(
        boot: &KernelBootInfo,
        policy_desc: StaticPolicyDesc,
        manifests: &'static [OperationManifest],
        mut arch: P,
        approval_endpoint_badge: u64,
    ) -> Result<Self, KernelErrorCode> {
        boot.validate()?;
        let policy = PolicyState::from_desc(policy_desc, 1)?;
        let manifest_table = ManifestTable::new(manifests)?;
        let mut random = [0u8; 32];
        if arch.fill_random(&mut random).is_err() || !is_entropy_healthy(&random) {
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        let mut key_input = [0u8; 64];
        key_input[..32].copy_from_slice(&boot.entropy_seed);
        key_input[32..].copy_from_slice(&random);
        let mut audit_key = domain_hash(ABI_DOM_AUDIT_KEY1, &key_input);
        let gen_hash = domain_hash(ABI_DOM_BOOT_GEN1, &key_input);
        let raw_gen = u64::from_le_bytes([
            gen_hash[0],
            gen_hash[1],
            gen_hash[2],
            gen_hash[3],
            gen_hash[4],
            gen_hash[5],
            gen_hash[6],
            gen_hash[7],
        ]);
        let boot_generation = raw_gen.max(1);
        let audit = AuditRing::new_configured(
            audit_key,
            boot_generation,
            1,
            if AUDIT >= 8 { 2 } else { 0 },
        );
        audit_key.fill(0);
        random.fill(0);
        key_input.fill(0);
        let mut endpoints = EndpointRegistry::new();
        let approver_handle_value = if approval_endpoint_badge != 0 {
            Some(endpoints.register(RegisteredEndpoint {
                session_badge: approval_endpoint_badge,
                owner_domain_id: 1,
                role: EndpointRole::Approver,
                principal_role: NativePrincipalRole::Human,
                frontend: FrontendKind::Gui,
                approval_authority: ApprovalAuthority::HumanSupervisor,
            })?)
        } else {
            None
        };
        Ok(Self {
            arch,
            tick: boot.boot_epoch_secs,
            boot_generation,
            policy,
            approvals: ApprovalQueue::new(approval_endpoint_badge),
            audit,
            budget: default_boot_budget(),
            cspace: CapSpace::new(),
            manifests: manifest_table,
            next_permit_id: 1,
            approval_endpoint_badge_value: approval_endpoint_badge,
            approver_handle_value,
            endpoints,
            caller_events: IsolatedEventQueue::new(),
            approval_events: IsolatedEventQueue::new(),
            receipts: ReceiptTable::new(),
            replies: ReplyTable::new(),
        })
    }
}
