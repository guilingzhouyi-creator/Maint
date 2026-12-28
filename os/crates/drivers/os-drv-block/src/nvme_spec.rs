//! NVM Express 1.4 / 2.0 PCIe Controller MMIO Register, Queue, and Command Constants
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

/// PCIe Class/Subclass/Prog-IF identifying a standard NVMe controller (`0x01_08_02`).
pub const NVME_PCI_CLASS_CODE: u32 = 0x0001_0802;

/// Controller MMIO register offsets (BAR0).
pub const NVME_REG_CAP: usize = 0x0000;
pub const NVME_REG_VS: usize = 0x0008;
pub const NVME_REG_INTMS: usize = 0x000C;
pub const NVME_REG_INTMC: usize = 0x0010;
pub const NVME_REG_CC: usize = 0x0014;
pub const NVME_REG_CSTS: usize = 0x001C;
pub const NVME_REG_AQA: usize = 0x0024;
pub const NVME_REG_ASQ: usize = 0x0028;
pub const NVME_REG_ACQ: usize = 0x0030;
pub const NVME_REG_DBL_BASE: usize = 0x1000;

/// Minimum BAR0 MMIO mapping length covering Admin + QID=1 doorbells (`16 KiB`).
pub const NVME_MIN_BAR_BYTES: usize = 0x4000;

/// Controller Configuration (`CC`) bits.
pub const NVME_CC_EN: u32 = 1 << 0;
pub const NVME_CC_CSS_NVM: u32 = 0 << 4;
pub const NVME_CC_MPS_4K: u32 = 0 << 7;
pub const NVME_CC_AMS_RR: u32 = 0 << 11;
pub const NVME_CC_SHN_NONE: u32 = 0 << 14;
/// I/O Submission Queue Entry Size = `2^6 = 64 B`.
pub const NVME_CC_IOSQES_64B: u32 = 6 << 16;
/// I/O Completion Queue Entry Size = `2^4 = 16 B`.
pub const NVME_CC_IOCQES_16B: u32 = 4 << 20;

/// Controller Status (`CSTS`) bits.
pub const NVME_CSTS_RDY: u32 = 1 << 0;
pub const NVME_CSTS_CFS: u32 = 1 << 1;

/// Admin Command Opcodes.
pub const NVME_ADMIN_CREATE_IOSQ: u8 = 0x01;
pub const NVME_ADMIN_CREATE_IOCQ: u8 = 0x05;
pub const NVME_ADMIN_IDENTIFY: u8 = 0x06;

/// Identify `CNS` values.
pub const NVME_IDENTIFY_CNS_NS: u32 = 0x00;

/// NVM Command Set Opcodes.
pub const NVME_NVM_FLUSH: u8 = 0x00;
pub const NVME_NVM_WRITE: u8 = 0x01;
pub const NVME_NVM_READ: u8 = 0x02;

/// NVM Write `CDW12` Force Unit Access (`FUA`) bit.
pub const NVME_NVM_CDW12_FUA: u32 = 1 << 30;

/// Bounded Admin / I/O queue depth (16 entries each; fits inside one 4 KiB page per queue).
pub const NVME_QUEUE_DEPTH: u16 = 16;
pub const NVME_SQE_BYTES: usize = 64;
pub const NVME_CQE_BYTES: usize = 16;

/// Contiguous 5-page (20 KiB) VT-d IOVA-aligned DMA layout (`ASQ`, `ACQ`, `IOSQ`, `IOCQ`, `DATA`).
pub const NVME_ASQ_OFF: usize = 0x0000;
pub const NVME_ACQ_OFF: usize = 0x1000;
pub const NVME_IOSQ_OFF: usize = 0x2000;
pub const NVME_IOCQ_OFF: usize = 0x3000;
pub const NVME_DATA_OFF: usize = 0x4000;
pub const NVME_MIN_DMA_BYTES: usize = 5 * 4096;

/// Default bounded poll spin budget for controller ready & command completion.
pub const NVME_DEFAULT_POLL_SPINS: u32 = 5_000_000;

/// Compute doorbell byte offset for queue `qid` (`is_cq = false` -> SQ tail, `true` -> CQ head).
#[inline]
#[must_use]
pub const fn nvme_doorbell_off(qid: u16, is_cq: bool, dstrd: u8) -> usize {
    let stride = 4usize << (dstrd & 0xF);
    let idx = (qid as usize) * 2 + if is_cq { 1 } else { 0 };
    NVME_REG_DBL_BASE + idx * stride
}

/// Encode a 64-byte NVMe Submission Queue Entry (`SQE`) into little-endian bytes.
#[inline]
#[must_use]
pub const fn encode_nvme_sqe(
    opcode: u8,
    cid: u16,
    nsid: u32,
    prp1: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
) -> [u8; NVME_SQE_BYTES] {
    let mut raw = [0u8; NVME_SQE_BYTES];
    let cdw0 = (opcode as u32) | ((cid as u32) << 16);
    let b0 = cdw0.to_le_bytes();
    let b1 = nsid.to_le_bytes();
    let b6 = prp1.to_le_bytes();
    let b10 = cdw10.to_le_bytes();
    let b11 = cdw11.to_le_bytes();
    let b12 = cdw12.to_le_bytes();
    raw[0] = b0[0];
    raw[1] = b0[1];
    raw[2] = b0[2];
    raw[3] = b0[3];
    raw[4] = b1[0];
    raw[5] = b1[1];
    raw[6] = b1[2];
    raw[7] = b1[3];
    raw[24] = b6[0];
    raw[25] = b6[1];
    raw[26] = b6[2];
    raw[27] = b6[3];
    raw[28] = b6[4];
    raw[29] = b6[5];
    raw[30] = b6[6];
    raw[31] = b6[7];
    raw[40] = b10[0];
    raw[41] = b10[1];
    raw[42] = b10[2];
    raw[43] = b10[3];
    raw[44] = b11[0];
    raw[45] = b11[1];
    raw[46] = b11[2];
    raw[47] = b11[3];
    raw[48] = b12[0];
    raw[49] = b12[1];
    raw[50] = b12[2];
    raw[51] = b12[3];
    raw
}
