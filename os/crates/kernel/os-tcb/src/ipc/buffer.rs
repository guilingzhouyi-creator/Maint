//! Bounds-checked IPC buffer (`#![no_std]`, zero heap).

use super::KERN_IPC_MAX_WORDS;
use os_abi::error::KernelErrorCode;
use os_abi::ipc::IpcBufferDesc;

/// Fixed word+cap buffer exposed to a TCB (bounded writes only).
#[derive(Debug, Clone)]
pub struct IpcBuffer<const WORDS: usize> {
    pub cap_id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub buffer_bytes: u32,
    pub vaddr: u64,
    words: [u64; WORDS],
    len: usize,
}

impl<const WORDS: usize> IpcBuffer<WORDS> {
    pub fn new(
        cap_id: u32,
        generation: u32,
        owner_domain_id: u32,
        buffer_bytes: u32,
        vaddr: u64,
    ) -> Result<Self, KernelErrorCode> {
        if cap_id == 0 || generation == 0 || owner_domain_id == 0 || buffer_bytes == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            cap_id,
            generation,
            owner_domain_id,
            buffer_bytes,
            vaddr,
            words: [0; WORDS],
            len: 0,
        })
    }

    pub fn from_desc(desc: &IpcBufferDesc) -> Result<Self, KernelErrorCode> {
        desc.validate()?;
        if desc.buffer_bytes == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            cap_id: desc.cap_id,
            generation: desc.generation,
            owner_domain_id: desc.owner_domain_id,
            buffer_bytes: desc.buffer_bytes,
            vaddr: desc.vaddr,
            words: [0; WORDS],
            len: 0,
        })
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn write_words(&mut self, words: &[u64]) -> Result<usize, KernelErrorCode> {
        if words.len() > KERN_IPC_MAX_WORDS {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        let required = words
            .len()
            .checked_mul(8)
            .ok_or(KernelErrorCode::InvalidLength)?;
        if required > self.buffer_bytes as usize {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        if words.len() > WORDS {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        self.words[..words.len()].copy_from_slice(words);
        self.len = words.len();
        Ok(self.len)
    }

    pub fn read_words(&self) -> &[u64] {
        &self.words[..self.len]
    }
}
