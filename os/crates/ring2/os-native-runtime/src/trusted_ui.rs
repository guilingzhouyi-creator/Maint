//! Trusted Path anti-enter-trap approval dialog, Focus-Free parallel edit locks, and
//! zero-heap fixed-ring GOP rescue frontend (`trusted_ui`).

use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::rescue_port::{RESCUE_MAX_FRAME_BYTES, RescueTransportPort};
use os_svc_compositor::FocusLeaseTable;

/// Minimum human deliberation window (600 ms) rejecting accidental Enter/Space keystrokes.
pub const ANTI_ENTER_TRAP_COOLDOWN_MS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalGesture {
    /// Accidental/ambient keyboard Enter or Space while typing in another window — ALWAYS rejected.
    AccidentalEnterOrSpace,
    /// Explicit non-auto-focused Trusted Path button/hotkey gesture bound to exact summary digest.
    ExplicitTrustedConfirm([u8; 32]),
    /// Explicit human rejection.
    ExplicitDeny,
}

/// Trusted Path approval dialog enforcing anti-enter-trap and digest binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedApprovalDialog {
    pub approval_id: u64,
    pub shown_at_ms: u64,
    pub summary_digest: [u8; 32],
    pub decided: Option<bool>,
}

impl TrustedApprovalDialog {
    #[must_use]
    pub const fn present(approval_id: u64, shown_at_ms: u64, summary_digest: [u8; 32]) -> Self {
        Self {
            approval_id,
            shown_at_ms,
            summary_digest,
            decided: None,
        }
    }

    /// Evaluate a human input gesture against anti-enter-trap cooldown & immutable digest binding.
    pub fn handle_gesture(
        &mut self,
        now_ms: u64,
        gesture: ApprovalGesture,
    ) -> Result<bool, KernelErrorCode> {
        if self.decided.is_some() {
            return Err(KernelErrorCode::ApprovalConsumed);
        }
        match gesture {
            ApprovalGesture::AccidentalEnterOrSpace => Err(KernelErrorCode::PermissionDenied),
            ApprovalGesture::ExplicitDeny => {
                self.decided = Some(false);
                Ok(false)
            }
            ApprovalGesture::ExplicitTrustedConfirm(digest) => {
                if now_ms.saturating_sub(self.shown_at_ms) < ANTI_ENTER_TRAP_COOLDOWN_MS {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                if !os_abi::crypto::ct_eq(&digest, &self.summary_digest) {
                    return Err(KernelErrorCode::IdentityMismatch);
                }
                self.decided = Some(true);
                Ok(true)
            }
        }
    }
}

/// Focus-Free workspace delegating to zero-alloc Ring 1 `FocusLeaseTable`.
#[derive(Debug, Clone, Default)]
pub struct FocusFreeWorkspace {
    leases: FocusLeaseTable<32>,
}

impl FocusFreeWorkspace {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_human_focus(&mut self, window_id: u32) {
        self.leases.set_human_focus(window_id);
    }

    #[must_use]
    pub const fn human_focused_window(&self) -> Option<u32> {
        self.leases.human_focused_window()
    }

    /// Acquire a background agent edit lease on `object_id` WITHOUT touching `human_focused_window`.
    pub fn acquire_background_agent_edit(
        &mut self,
        agent_id: u32,
        object_id: u64,
    ) -> Result<(), KernelErrorCode> {
        self.leases
            .acquire_background_agent_edit(agent_id, object_id)
    }

    pub fn release_background_agent_edit(&mut self, agent_id: u32, object_id: u64) {
        self.leases
            .release_background_agent_edit(agent_id, object_id);
    }
}

#[derive(Debug, Clone, Copy)]
struct RescueFrameSlot {
    buf: [u8; RESCUE_MAX_FRAME_BYTES],
    len: u16,
}

impl RescueFrameSlot {
    const fn empty() -> Self {
        Self {
            buf: [0u8; RESCUE_MAX_FRAME_BYTES],
            len: 0,
        }
    }
}

/// Zero-heap fixed-capacity rescue frame ring (`CAP` power of two) backed by `os_abi::FixedRing`.
#[derive(Debug, Clone)]
struct FixedFrameRing<const CAP: usize> {
    ring: FixedRing<RescueFrameSlot, CAP>,
}

impl<const CAP: usize> Default for FixedFrameRing<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> FixedFrameRing<CAP> {
    const fn new() -> Self {
        Self {
            ring: FixedRing::new_filled(RescueFrameSlot::empty()),
        }
    }

    fn push(&mut self, frame: &[u8]) -> Result<(), KernelErrorCode> {
        if frame.is_empty() || frame.len() > RESCUE_MAX_FRAME_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let mut slot = RescueFrameSlot::empty();
        slot.buf[..frame.len()].copy_from_slice(frame);
        slot.len = frame.len() as u16;
        self.ring.push(slot)
    }

    fn pop_into(&mut self, out: &mut [u8]) -> Result<Option<usize>, KernelErrorCode> {
        let Some(front) = self.ring.peek() else {
            return Ok(None);
        };
        let len = usize::from(front.len);
        if len > out.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let Some(slot) = self.ring.pop() else {
            return Ok(None);
        };
        out[..len].copy_from_slice(&slot.buf[..len]);
        Ok(Some(len))
    }
}

/// UEFI GOP rescue frontend adapter implementing arch-neutral `RescueTransportPort` (0 heap on I/O).
#[derive(Debug, Default)]
pub struct GopRescueTransport {
    framebuffer_width: u32,
    framebuffer_height: u32,
    inbound: FixedFrameRing<4>,
    outbound: FixedFrameRing<4>,
}

impl GopRescueTransport {
    #[must_use]
    pub const fn new(width: u32, height: u32) -> Self {
        Self {
            framebuffer_width: width,
            framebuffer_height: height,
            inbound: FixedFrameRing::new(),
            outbound: FixedFrameRing::new(),
        }
    }

    #[must_use]
    pub const fn resolution(&self) -> (u32, u32) {
        (self.framebuffer_width, self.framebuffer_height)
    }

    pub fn enqueue_user_frame(&mut self, encoded_frame: &[u8]) {
        let _ = self.inbound.push(encoded_frame);
    }

    pub fn dequeue_rendered_reply_into(
        &mut self,
        out: &mut [u8],
    ) -> Result<Option<usize>, KernelErrorCode> {
        self.outbound.pop_into(out)
    }

    pub fn dequeue_rendered_reply(&mut self) -> Option<Vec<u8>> {
        let mut tmp = [0u8; RESCUE_MAX_FRAME_BYTES];
        let n = self.outbound.pop_into(&mut tmp).ok()??;
        Some(tmp[..n].to_vec())
    }
}

impl RescueTransportPort for GopRescueTransport {
    type Error = KernelErrorCode;

    fn write_frame(&mut self, encoded_frame: &[u8]) -> Result<(), Self::Error> {
        self.outbound.push(encoded_frame)
    }

    fn read_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, Self::Error> {
        self.inbound.pop_into(out)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}
