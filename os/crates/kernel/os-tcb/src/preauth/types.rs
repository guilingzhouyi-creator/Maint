//! Cache-line-aligned descriptor and handle types for [`crate::preauth::PreAuthLaneTable`].

pub const PREAUTH_FLAG_ALLOW_MUTATING: u8 = 1 << 0;
pub const PREAUTH_FLAG_ALLOW_FIXED_BUF: u8 = 1 << 1;

/// Generation- and epoch-sealed handle returned to an authorized domain on `open_lane`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PreAuthHandle {
    pub lane_id: u16,
    pub generation: u32,
    pub seal_epoch: u64,
}

/// Control-plane parameters for opening a pre-authorized locked pass-through lane.
#[derive(Debug, Clone, Copy)]
pub struct PreAuthOpenSpec {
    pub cap_slot: u32,
    pub cap_generation: u32,
    pub domain_id: u16,
    pub object_kind: u16,
    pub required_rights: u32,
    pub allow_mutating: bool,
    pub allow_fixed_buf: bool,
    pub quota_ops: u64,
    pub quota_bytes: u64,
}

/// Summary returned by [`crate::preauth::PreAuthLaneTable::execute_preauth_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PreAuthBatchSummary {
    pub total_submitted: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub mutating_succeeded: usize,
    pub audit_seq: u64,
}

/// Exact 64-byte cache-line-aligned hot pass-through lane descriptor (`1` per 64 B L1d line).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotPreAuthLane {
    pub bound_seal_epoch: u64,
    pub remaining_ops: u64,
    pub remaining_bytes: u64,
    pub object_ref: u64,
    pub badge: u64,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub allowed_rights: u32,
    pub cap_slot: u32,
    pub domain_id: u16,
    pub object_kind: u16,
    pub max_tier: u8,
    pub flags: u8,
    pub _pad: u16,
}

const _: () = {
    assert!(core::mem::size_of::<HotPreAuthLane>() == 64);
    assert!(core::mem::align_of::<HotPreAuthLane>() == 64);
};

impl HotPreAuthLane {
    pub(crate) const fn empty() -> Self {
        Self {
            bound_seal_epoch: 0,
            remaining_ops: 0,
            remaining_bytes: 0,
            object_ref: 0,
            badge: 0,
            generation: 1,
            owner_domain_id: 0,
            allowed_rights: 0,
            cap_slot: 0,
            domain_id: 0,
            object_kind: 0,
            max_tier: 0,
            flags: 0,
            _pad: 0,
        }
    }
}
