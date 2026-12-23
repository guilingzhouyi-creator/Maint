//! Capability-gated 16-64 KiB streaming data window for zero-copy multi-extent object
//! `open`/`read`/`write`/`commit`/`close` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::block_abi::BlockTransportPort;
use os_abi::error::KernelErrorCode;

use crate::contract::views::{STORAGE_CAP_CONTENT_READ, STORAGE_CAP_CONTENT_WRITE};
use crate::pool::extent_pool::MultiExtentPool;
use crate::pool::extent_record::ExtentManifestRecord;

/// Controlled streaming data window enforcing `StorageControlBus` content capability bits.
#[derive(Debug, Clone)]
pub struct StorageDataWindow<const WIN_BYTES: usize = 16_384> {
    object_id: u64,
    held_caps: u32,
    valid_len: usize,
    open: bool,
    buf: [u8; WIN_BYTES],
}

impl<const WIN_BYTES: usize> Default for StorageDataWindow<WIN_BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WIN_BYTES: usize> StorageDataWindow<WIN_BYTES> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            object_id: 0,
            held_caps: 0,
            valid_len: 0,
            open: false,
            buf: [0; WIN_BYTES],
        }
    }

    pub fn open_for_write(
        &mut self,
        object_id: u64,
        held_caps: u32,
    ) -> Result<(), KernelErrorCode> {
        if (held_caps & STORAGE_CAP_CONTENT_WRITE) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if object_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.object_id = object_id;
        self.held_caps = held_caps;
        self.valid_len = 0;
        self.open = true;
        Ok(())
    }

    pub fn open_for_read<B: BlockTransportPort, const N: usize>(
        &mut self,
        pool: &MultiExtentPool<N>,
        transport: &mut B,
        object_id: u64,
        held_caps: u32,
    ) -> Result<usize, KernelErrorCode> {
        if (held_caps & STORAGE_CAP_CONTENT_READ) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let n = pool.read_verified_streaming(transport, object_id, &mut self.buf)?;
        self.object_id = object_id;
        self.held_caps = held_caps;
        self.valid_len = n;
        self.open = true;
        Ok(n)
    }

    pub fn write_chunk(&mut self, data: &[u8]) -> Result<usize, KernelErrorCode> {
        if !self.open || (self.held_caps & STORAGE_CAP_CONTENT_WRITE) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.valid_len.saturating_add(data.len()) > WIN_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        self.buf[self.valid_len..self.valid_len + data.len()].copy_from_slice(data);
        self.valid_len += data.len();
        Ok(self.valid_len)
    }

    pub fn read_slice(&self, offset: usize, dst: &mut [u8]) -> Result<usize, KernelErrorCode> {
        if !self.open || (self.held_caps & STORAGE_CAP_CONTENT_READ) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if offset >= self.valid_len {
            return Ok(0);
        }
        let n = (self.valid_len - offset).min(dst.len());
        dst[..n].copy_from_slice(&self.buf[offset..offset + n]);
        Ok(n)
    }

    pub fn commit_cow<B: BlockTransportPort, const N: usize>(
        &mut self,
        pool: &mut MultiExtentPool<N>,
        transport: &mut B,
    ) -> Result<ExtentManifestRecord, KernelErrorCode> {
        if !self.open || (self.held_caps & STORAGE_CAP_CONTENT_WRITE) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        pool.put_streaming_object(transport, self.object_id, &self.buf[..self.valid_len])
    }

    pub fn close(&mut self) {
        self.open = false;
        self.object_id = 0;
        self.valid_len = 0;
        self.held_caps = 0;
    }
}
