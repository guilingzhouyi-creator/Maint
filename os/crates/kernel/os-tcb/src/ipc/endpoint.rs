//! Bounded kernel endpoint with kernel-stamped sender badges (never caller-supplied).

use super::{KERN_IPC_MAX_CAPS, KERN_IPC_MAX_WORDS};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::ipc::{EndpointDescV2, MsgTagV2};

/// Fixed-size IPC message body (no heap; cap ids are kernel object references).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageV2 {
    pub tag: MsgTagV2,
    pub words: [u64; KERN_IPC_MAX_WORDS],
    pub cap_ids: [u32; KERN_IPC_MAX_CAPS],
    pub cap_generations: [u32; KERN_IPC_MAX_CAPS],
    pub cap_count: u8,
    pub sender_badge: u64,
}

impl MessageV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            tag: MsgTagV2(0),
            words: [0; KERN_IPC_MAX_WORDS],
            cap_ids: [0; KERN_IPC_MAX_CAPS],
            cap_generations: [0; KERN_IPC_MAX_CAPS],
            cap_count: 0,
            sender_badge: 0,
        }
    }
}

impl Default for MessageV2 {
    fn default() -> Self {
        Self::empty()
    }
}

/// Fixed-depth power-of-two ring queue used by an [`Endpoint`] (zero runtime `%` division).
#[derive(Debug, Clone)]
pub struct EndpointQueue<const CAP: usize> {
    ring: FixedRing<MessageV2, CAP>,
}

impl<const CAP: usize> Default for EndpointQueue<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> EndpointQueue<CAP> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ring: FixedRing::new_filled(MessageV2::empty()),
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

    pub fn push(&mut self, msg: MessageV2) -> Result<(), KernelErrorCode> {
        self.ring.push(msg)
    }

    pub fn pop(&mut self) -> Option<MessageV2> {
        self.ring.pop_scrub(MessageV2::empty())
    }
}

/// Endpoint object bound to a validated ABI descriptor.
#[derive(Debug, Clone)]
pub struct Endpoint<const CAP: usize> {
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub max_queue_depth: u16,
    pub service_badge: u64,
    queue: EndpointQueue<CAP>,
}

impl<const CAP: usize> Endpoint<CAP> {
    /// Construct from an ABI `EndpointDescV2` (full structural + CRC validation).
    pub fn from_desc(desc: &EndpointDescV2) -> Result<Self, KernelErrorCode> {
        desc.validate()?;
        if desc.max_queue_depth == 0 || usize::from(desc.max_queue_depth) > CAP {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            cap_id: desc.cap_id,
            generation: desc.generation,
            owner_domain_id: desc.owner_domain_id,
            max_queue_depth: desc.max_queue_depth,
            service_badge: desc.badge,
            queue: EndpointQueue::new(),
        })
    }

    /// Construct an endpoint object directly from kernel-owned metadata.
    pub fn new(
        cap_id: u32,
        generation: u32,
        owner_domain_id: u32,
        max_queue_depth: u16,
        service_badge: u64,
    ) -> Result<Self, KernelErrorCode> {
        if cap_id == 0
            || generation == 0
            || owner_domain_id == 0
            || max_queue_depth == 0
            || usize::from(max_queue_depth) > CAP
        {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            cap_id,
            generation,
            owner_domain_id,
            max_queue_depth,
            service_badge,
            queue: EndpointQueue::new(),
        })
    }

    /// Send a message; the kernel stamps `sender_badge` authoritatively (caller value ignored).
    pub fn send(&mut self, sender_badge: u64, mut msg: MessageV2) -> Result<(), KernelErrorCode> {
        msg.tag.validate()?;
        if usize::from(msg.tag.caps_count()) != usize::from(msg.cap_count)
            || usize::from(msg.cap_count) > KERN_IPC_MAX_CAPS
            || usize::from(msg.tag.msg_words()) > KERN_IPC_MAX_WORDS
        {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        if self.queue.len() >= usize::from(self.max_queue_depth) {
            return Err(KernelErrorCode::BackpressureFull);
        }
        msg.sender_badge = sender_badge;
        self.queue.push(msg)
    }

    pub fn recv(&mut self) -> Result<MessageV2, KernelErrorCode> {
        self.queue.pop().ok_or(KernelErrorCode::ResourceNotFound)
    }

    #[must_use]
    pub const fn pending(&self) -> usize {
        self.queue.len()
    }
}
