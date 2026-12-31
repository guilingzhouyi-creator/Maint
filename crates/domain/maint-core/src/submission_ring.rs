//! Fixed-width ABI layout structs for typed submission/completion ring contracts.
//!
//! Retained for `layoutBudgets` ABI stability (`TypedIoSqe` = 48 B, `TypedIoCqe` = 24 B);
//! host-side execution uses `ExecutionContext` + `StreamSink` rather than an unused PAL port.

/// Fixed-width typed submission queue entry (exact 48 bytes, zero POSIX `fd`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedIoSqe {
    pub op_code: u16,
    pub flags: u16,
    pub byte_len: u32,
    pub target_cap_id: u64,
    pub object_uri_hash: u64,
    pub byte_offset: u64,
    pub user_data: u64,
    pub domain_id: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(core::mem::size_of::<TypedIoSqe>() == 48);
    assert!(core::mem::align_of::<TypedIoSqe>() == 8);
};

/// Fixed-width typed completion queue entry (exact 24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedIoCqe {
    pub user_data: u64,
    pub status_code: u16,
    pub flags: u16,
    pub bytes_transferred: u32,
    pub completion_tick: u64,
}

const _: () = {
    assert!(core::mem::size_of::<TypedIoCqe>() == 24);
    assert!(core::mem::align_of::<TypedIoCqe>() == 8);
};
