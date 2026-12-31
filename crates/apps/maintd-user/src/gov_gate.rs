//! Zero-allocation `#![no_std]` numeric OCap PEP gate for `maintd-user` background mutations.

use maint_core::config::Policy;
use maint_core::logging::{LogLevel, MaintEvent, new_op_id};
use maint_governance_core::{
    AccessTier, ApprovalFlags, BlastRadiusBudget, FixedRingNumericLedger, KernelGovernancePdp,
    KernelPolicyDenial, KernelPolicyPort, MonotonicClockPort, NumericKernelRequest,
    NumericOcapMeta, PrincipalKind,
};
use maint_primitives::{GovernancePolicyDenial, GovernancePolicyPort};
use maint_win32::os_env::write_maint_event;
use std::borrow::Cow;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const OP_USER_PROXY_CASCADE: u16 = 0x2001;
pub(crate) const OP_USER_COMPANION_EXEC: u16 = 0x2002;
pub(crate) const OP_USER_TASK_RESTART: u16 = 0x2003;
pub(crate) const OP_USER_DEFERRED_GC: u16 = 0x2004;

const USER_DOMAIN_ID: u32 = 0x5553_5201;
const USER_PRINCIPAL_HASH: u64 = 0x6D61_696E_7464_5553;

static USER_SEQ: AtomicU64 = AtomicU64::new(1);
static USER_LEDGER: Mutex<FixedRingNumericLedger<64>> = Mutex::new(FixedRingNumericLedger::new());

struct UserPolicyAdapter<'a> {
    policy: &'a Policy,
    epoch: u64,
}

impl KernelPolicyPort for UserPolicyAdapter<'_> {
    fn policy_fingerprint(&self) -> String {
        self.policy.policy_fingerprint()
    }

    fn policy_fingerprint_cow(&self) -> Cow<'_, str> {
        self.policy.policy_fingerprint_cow()
    }

    fn policy_epoch(&self) -> u64 {
        self.epoch
    }

    fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial> {
        GovernancePolicyPort::require_mutation_safelist(self.policy).map_err(|d| match d {
            GovernancePolicyDenial::SafelistMissing(m) => KernelPolicyDenial::SafelistMissing(m),
            GovernancePolicyDenial::ProtectedPath { path } => {
                KernelPolicyDenial::ProtectedTarget { uri: path }
            }
            GovernancePolicyDenial::InvalidPolicy(m) => KernelPolicyDenial::InvalidPolicy(m),
        })
    }

    fn check_target_allowed(
        &self,
        uri: &str,
        _destructive: bool,
    ) -> Result<(), KernelPolicyDenial> {
        GovernancePolicyPort::check_unprotected(self.policy, Path::new(uri)).map_err(|d| match d {
            GovernancePolicyDenial::SafelistMissing(m) => KernelPolicyDenial::SafelistMissing(m),
            GovernancePolicyDenial::ProtectedPath { path } => {
                KernelPolicyDenial::ProtectedTarget { uri: path }
            }
            GovernancePolicyDenial::InvalidPolicy(m) => KernelPolicyDenial::InvalidPolicy(m),
        })
    }
}

struct UserClock;

impl MonotonicClockPort for UserClock {
    fn now_epoch_secs(&self) -> i64 {
        maint_core::platform_ports().clock.now_utc().timestamp()
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Mint and consume a zero-allocation [`maint_governance_core::NumericKernelPermit`] before
/// executing a background `maintd-user` mutation, emitting a structured JSONL audit event.
pub(crate) fn authorize_user_numeric_op(
    policy: &Policy,
    main_dir: &Path,
    out_dir: &Path,
    op_code: u16,
    action_name: &str,
    target_uri: &str,
    allow_subprocess: bool,
) -> bool {
    let seq = USER_SEQ.fetch_add(1, Ordering::Relaxed);
    let uri_hash = fnv1a_64(target_uri.as_bytes()).max(1);
    let mut args_hash = [0u8; 32];
    args_hash[0..2].copy_from_slice(&op_code.to_le_bytes());
    args_hash[2..10].copy_from_slice(&uri_hash.to_le_bytes());

    let adapter = UserPolicyAdapter { policy, epoch: 0 };
    let mut budget = BlastRadiusBudget::bounded(8, 0, 0);
    if allow_subprocess {
        budget.max_subprocesses = 1;
    }
    let req = NumericKernelRequest {
        seq,
        domain_id: USER_DOMAIN_ID,
        op_code,
        required_tier: AccessTier::ReversibleLocal,
        session_max_tier: AccessTier::ReversibleLocal,
        req_flags: ApprovalFlags {
            dry_run: false,
            approve: true,
        },
        session_flags: ApprovalFlags {
            dry_run: false,
            approve: true,
        },
        target_uri: Some(target_uri),
        target_uri_hash: uri_hash,
        target_count: 1,
        destructive: false,
        requires_safelist: false,
    };
    let meta = NumericOcapMeta {
        principal_id_hash: USER_PRINCIPAL_HASH,
        principal_kind: PrincipalKind::DaemonUser,
        budget,
        args_sha256: args_hash,
        precondition_etag_hash: 0,
        actual_etag_hash: 0,
        estimated_bytes: 0,
        estimated_deletes: 0,
        requested_subprocesses: u32::from(allow_subprocess),
        deny_agent_subprocesses: true,
        allow_empty_targets: false,
        cap_binding: None,
        permit_ttl_secs: Some(30),
        policy_epoch: 0,
        manifest_id: 0,
    };

    let outcome = USER_LEDGER.lock().ok().map(|mut ledger| {
        let permit = KernelGovernancePdp::authorize_numeric(
            &adapter,
            &mut *ledger,
            &UserClock,
            &req,
            &meta,
        )?;
        permit.consume_checked(
            op_code,
            &args_hash,
            uri_hash,
            USER_DOMAIN_ID,
            0,
            0,
            &UserClock,
            None,
        )
    });

    let op_id = new_op_id("usrgov");
    let (allowed, receipt_hex, err_code) = match outcome {
        Some(Ok(head)) => {
            let mut hex = String::with_capacity(32);
            for b in head {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            (true, hex, 0u16)
        }
        Some(Err(code)) => (false, String::new(), code.as_u16()),
        None => (false, String::new(), 1019u16),
    };
    let data = serde_json::json!({
        "seq": seq,
        "opCode": op_code,
        "action": action_name,
        "target": target_uri,
        "outcome": if allowed { "ALLOW" } else { "DENY" },
        "errorCode": err_code,
        "receiptHead": receipt_hex,
    });
    let msg = format!(
        "[USER_GOV] action={action_name} seq={seq} outcome={}",
        if allowed { "ALLOW" } else { "DENY" }
    );
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(out_dir),
        main_dir,
        component: "maintd-user",
        event: "user_gov_decision",
        message: &msg,
        level: if allowed {
            LogLevel::Info
        } else {
            LogLevel::Warn
        },
        op_id: &op_id,
        data: Some(&data),
    });
    allowed
}
