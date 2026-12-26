//! Canonical process-slot, PID, and client-portal geometry SSOT constants (`#![no_std]`).

/// Fixed Ring 1 Governance & System Daemon PID (`SYSD.ELF`).
pub const RING1_SYSD_PID: u16 = 1;
/// Fixed initial Ring 2 console/desktop boot PID (`CONSOLE.ELF` / `DESKTOP.ELF`).
pub const RING2_INITIAL_CLIENT_PID: u16 = 2;
/// Fixed Tier 1 isolated block driver host PID (`BLKDRV.ELF`).
pub const TIER1_BLKDRV_PID: u16 = 3;
/// Minimum dynamically allocated PID assigned to on-demand spawned Ring 2 processes.
pub const DYNAMIC_USER_PID_BASE: u16 = 16;

/// Byte offset between a Ring 2 client's virtual portal base and the start of its private pages
/// (Domain A + Domain B header occupy the first 2 x 4 KiB = 8 KiB).
pub const CLIENT_PORTAL_PRIV_BASE_OFFSET: u64 = 8_192;
/// Number of 4 KiB pages mapped for Ring 1's per-client portal alias window.
pub const RING1_CLIENT_PORTAL_ALIAS_PAGES: u16 = 16;
/// Number of fixed control/ring pages preceding the client framebuffer surface in a private portal.
pub const CLIENT_PORTAL_PRIV_HEADER_PAGES: usize = 14;
/// Default Ring 2 dynamic slot memory quota (pages) when no per-image override is set.
pub const DEFAULT_DYNAMIC_SLOT_QUOTA_PAGES: u32 = 512;

/// Proportional dynamic memory pool domain quota shares (permille of probed hardware RAM).
pub const MEM_POOL_CONSOLE_QUOTA_PERMILLE: u16 = 650;
pub const MEM_POOL_GOV_QUOTA_PERMILLE: u16 = 400;
pub const MEM_POOL_MIN_DOMAIN_QUOTA_PAGES: u32 = 512;
