//! Kernel-authoritative trusted endpoint registry and role-isolated event queues.
//!
//! Enforces strict separation between:
//! - Principal identity (`NativePrincipalRole`)
//! - Presentation frontend (`FrontendKind`)
//! - Approval authority (`ApprovalAuthority` — held exclusively by `EndpointRole::Approver`)
//!
//! Wire headers can never escalate role or claim approval authority; the kernel binds every
//! invocation exclusively from its registered endpoint record.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};

/// Kernel endpoint privilege role.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointRole {
    Caller = 1,
    Service = 2,
    Approver = 3,
    ControlPlane = 4,
}

/// Unforgeable handle (zero-ABA `(slot, generation)`) referencing a registered kernel endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TrustedEndpointHandle {
    pub slot: u16,
    pub generation: u32,
}

/// Kernel-registered endpoint metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisteredEndpoint {
    pub session_badge: u64,
    pub owner_domain_id: u32,
    pub role: EndpointRole,
    pub principal_role: NativePrincipalRole,
    pub frontend: FrontendKind,
    pub approval_authority: ApprovalAuthority,
}

impl RegisteredEndpoint {
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.session_badge == 0 || self.owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        match self.role {
            EndpointRole::Approver => {
                if self.approval_authority == ApprovalAuthority::None {
                    return Err(KernelErrorCode::PermissionDenied);
                }
            }
            EndpointRole::Caller | EndpointRole::Service | EndpointRole::ControlPlane => {
                if self.approval_authority != ApprovalAuthority::None {
                    return Err(KernelErrorCode::PermissionDenied);
                }
            }
        }
        Ok(())
    }

    /// Strict policy principal mapping: returns `PrincipalDenied` for unmapped roles
    /// (`UserApp` / `Automation` never silently alias `DAEMON_USER` or borrow `KERNEL_SERVICE`).
    pub const fn policy_principal_kind(&self) -> Result<u8, KernelErrorCode> {
        match self.principal_role.policy_principal_kind() {
            Some(kind) => Ok(kind),
            None => Err(KernelErrorCode::PrincipalDenied),
        }
    }

    #[must_use]
    pub const fn can_approve(&self) -> bool {
        matches!(self.role, EndpointRole::Approver)
            && !matches!(self.approval_authority, ApprovalAuthority::None)
    }
}

const fn empty_endpoint() -> RegisteredEndpoint {
    RegisteredEndpoint {
        session_badge: 0,
        owner_domain_id: 0,
        role: EndpointRole::Caller,
        principal_role: NativePrincipalRole::AiAgent,
        frontend: FrontendKind::AgentRuntime,
        approval_authority: ApprovalAuthority::None,
    }
}

/// Fixed-capacity SoA kernel endpoint registry (`N <= 64`, zero heap, O(1) bitset alloc).
#[derive(Debug, Clone)]
pub struct EndpointRegistry<const N: usize> {
    badges: [u64; N],
    generations: [u32; N],
    live_mask: u64,
    retired_mask: u64,
    endpoints: [RegisteredEndpoint; N],
}

impl<const N: usize> Default for EndpointRegistry<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> EndpointRegistry<N> {
    const VALID_MASK: u64 = valid_mask_u64(N);

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            badges: [0u64; N],
            generations: [0u32; N],
            live_mask: 0,
            retired_mask: 0,
            endpoints: [const { empty_endpoint() }; N],
        }
    }

    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    /// Register a new trusted endpoint; rejects duplicate badges across live endpoints so
    /// an ordinary caller badge can never collide with an approver or service badge.
    pub fn register(
        &mut self,
        endpoint: RegisteredEndpoint,
    ) -> Result<TrustedEndpointHandle, KernelErrorCode> {
        endpoint.validate()?;
        if self.find_by_badge(endpoint.session_badge).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        loop {
            let free = (!(self.live_mask | self.retired_mask)) & Self::VALID_MASK;
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let idx = free.trailing_zeros() as usize;
            let bit = 1u64 << idx;
            let Some(next_gen) = self.generations[idx].checked_add(1) else {
                self.retired_mask |= bit;
                continue;
            };
            let Ok(slot_u16) = u16::try_from(idx + 1) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            self.badges[idx] = endpoint.session_badge;
            self.generations[idx] = next_gen;
            self.endpoints[idx] = endpoint;
            self.live_mask |= bit;
            return Ok(TrustedEndpointHandle {
                slot: slot_u16,
                generation: next_gen,
            });
        }
    }

    /// Authenticate an invocation by kernel-issued endpoint handle.
    #[inline]
    pub fn authenticate(
        &self,
        handle: TrustedEndpointHandle,
    ) -> Result<&RegisteredEndpoint, KernelErrorCode> {
        if handle.slot == 0 || handle.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(handle.slot - 1);
        if idx >= N {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let bit = 1u64 << idx;
        if (self.retired_mask & bit) != 0 {
            return Err(KernelErrorCode::CapRetired);
        }
        if (self.live_mask & bit) == 0 || self.generations[idx] != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(&self.endpoints[idx])
    }

    /// Lookup a live registered endpoint strictly by its kernel-bound badge (hot SoA scan).
    #[inline]
    #[must_use]
    pub fn find_by_badge(&self, session_badge: u64) -> Option<&RegisteredEndpoint> {
        if session_badge == 0 {
            return None;
        }
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.badges[idx] == session_badge {
                return Some(&self.endpoints[idx]);
            }
        }
        None
    }

    /// Revoke an endpoint handle; slot generation advances on next reuse (zero ABA).
    pub fn revoke(&mut self, handle: TrustedEndpointHandle) -> Result<(), KernelErrorCode> {
        if handle.slot == 0 || handle.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(handle.slot - 1);
        if idx >= N {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let bit = 1u64 << idx;
        if (self.live_mask & bit) == 0 || self.generations[idx] != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.live_mask &= !bit;
        self.badges[idx] = 0;
        if self.generations[idx] == u32::MAX {
            self.retired_mask |= bit;
        }
        Ok(())
    }
}

/// Fixed encoded event frame size (`16 B`, matching `KernelEventV2` wire layout).
pub const KERNEL_EVENT_FRAME_BYTES: usize = 16;

/// Exact 16-byte typed kernel event (4 events / 64 B cache line; replaces 128 B raw byte buffers).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelEventV2 {
    pub kind: u16,
    pub flags: u16,
    pub detail: u32,
    pub subject_id: u64,
}

const _: () = {
    assert!(core::mem::size_of::<KernelEventV2>() == KERNEL_EVENT_FRAME_BYTES);
    assert!(core::mem::align_of::<KernelEventV2>() == 8);
};

impl KernelEventV2 {
    #[inline(always)]
    #[must_use]
    pub const fn new(kind: u16, flags: u16, detail: u32, subject_id: u64) -> Self {
        Self {
            kind,
            flags,
            detail,
            subject_id,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; KERNEL_EVENT_FRAME_BYTES] {
        let k = self.kind.to_le_bytes();
        let f = self.flags.to_le_bytes();
        let d = self.detail.to_le_bytes();
        let s = self.subject_id.to_le_bytes();
        [
            k[0], k[1], f[0], f[1], d[0], d[1], d[2], d[3], s[0], s[1], s[2], s[3], s[4], s[5],
            s[6], s[7],
        ]
    }

    #[inline(always)]
    #[must_use]
    pub const fn from_le_bytes(raw: &[u8; KERNEL_EVENT_FRAME_BYTES]) -> Self {
        Self {
            kind: u16::from_le_bytes([raw[0], raw[1]]),
            flags: u16::from_le_bytes([raw[2], raw[3]]),
            detail: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            subject_id: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        }
    }
}

/// Bounded zero-alloc FIFO typed event queue (`16 B/slot`, power-of-two mask wrap).
/// Short output buffers fail closed with `BufferTooSmall` without dropping items.
#[derive(Debug, Clone)]
pub struct IsolatedEventQueue<const N: usize> {
    ring: FixedRing<KernelEventV2, N>,
}

impl<const N: usize> Default for IsolatedEventQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> IsolatedEventQueue<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ring: FixedRing::new_filled(KernelEventV2::new(0, 0, 0, 0)),
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.ring.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    #[inline]
    pub fn push_event(&mut self, event: KernelEventV2) -> Result<(), KernelErrorCode> {
        self.ring.push(event)
    }

    pub fn push_bytes(&mut self, frame: &[u8]) -> Result<(), KernelErrorCode> {
        if frame.len() != KERNEL_EVENT_FRAME_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let mut raw = [0u8; KERNEL_EVENT_FRAME_BYTES];
        raw.copy_from_slice(frame);
        self.push_event(KernelEventV2::from_le_bytes(&raw))
    }

    /// Pop the next 16 B event into `out_frame`; if `out_frame.len() < 16`, returns
    /// `BufferTooSmall` WITHOUT popping or discarding the event.
    pub fn pop_into(&mut self, out_frame: &mut [u8]) -> Result<Option<usize>, KernelErrorCode> {
        if self.ring.is_empty() {
            return Ok(None);
        }
        if out_frame.len() < KERNEL_EVENT_FRAME_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let Some(ev) = self.ring.pop_scrub(KernelEventV2::new(0, 0, 0, 0)) else {
            return Ok(None);
        };
        let bytes = ev.to_le_bytes();
        out_frame[..KERNEL_EVENT_FRAME_BYTES].copy_from_slice(&bytes);
        Ok(Some(KERNEL_EVENT_FRAME_BYTES))
    }
}
