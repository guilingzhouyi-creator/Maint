//! Per-CPU x86_64 GDT and 64-bit TSS with dedicated IST stacks (`#DF`, `#NMI`, `#MC`).
//!
//! Segment selector layout matches `SYSRET` hardware requirements:
//! - `0x08`: Kernel Code (64-bit, CPL0)
//! - `0x10`: Kernel Data (CPL0)
//! - `0x18 | 3`: User Data (CPL3)
//! - `0x20 | 3`: User Code (64-bit, CPL3)
//! - `0x28`: 16-byte 64-bit TSS descriptor

use os_abi::error::KernelErrorCode;

pub const KERNEL_CS_SEL: u16 = 0x08;
pub const KERNEL_DS_SEL: u16 = 0x10;
pub const USER_DS_SEL: u16 = 0x18 | 3;
pub const USER_CS_SEL: u16 = 0x20 | 3;
pub const TSS_SEL: u16 = 0x28;

/// Dedicated IST indices (1-based in IDT entries).
pub const IST_DOUBLE_FAULT: u8 = 1;
pub const IST_NMI: u8 = 2;
pub const IST_MACHINE_CHECK: u8 = 3;

/// Architectural 104-byte x86_64 Task State Segment (`#[repr(C, packed(4))]`).
#[repr(C, packed(4))]
#[derive(Debug, Clone, Copy)]
pub struct Tss64 {
    reserved0: u32,
    pub rsp: [u64; 3],
    reserved1: u64,
    pub ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    pub iomap_base: u16,
}

const _: () = {
    assert!(core::mem::size_of::<Tss64>() == 104);
};

impl Default for Tss64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Tss64 {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            reserved0: 0,
            rsp: [0; 3],
            reserved1: 0,
            ist: [0; 7],
            reserved2: 0,
            reserved3: 0,
            iomap_base: 104,
        }
    }

    /// Configure CPL0 kernel stack (`RSP0`) and dedicated 16-byte-aligned IST tops for `#DF/#NMI/#MC`.
    #[cold]
    pub fn configure_stacks(
        &mut self,
        rsp0: u64,
        ist_df: u64,
        ist_nmi: u64,
        ist_mc: u64,
    ) -> Result<(), KernelErrorCode> {
        if rsp0 == 0
            || ist_df == 0
            || ist_nmi == 0
            || ist_mc == 0
            || ((rsp0 | ist_df | ist_nmi | ist_mc) & 15) != 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.rsp[0] = rsp0;
        self.ist[(IST_DOUBLE_FAULT - 1) as usize] = ist_df;
        self.ist[(IST_NMI - 1) as usize] = ist_nmi;
        self.ist[(IST_MACHINE_CHECK - 1) as usize] = ist_mc;
        Ok(())
    }
}

/// 7-slot GDT holding null, Kernel CS/DS, User DS/CS, and 16-byte 64-bit TSS descriptor.
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy)]
pub struct GdtTable {
    entries: [u64; 7],
}

#[cfg(target_os = "none")]
#[repr(C, packed(2))]
struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

/// Static 64-bit GDT descriptor constants matching `SYSRET` selector ordering.
pub const GDT_DESC_KERNEL_CS: u64 = 0x00AF_9A00_0000_FFFF;
pub const GDT_DESC_KERNEL_DS: u64 = 0x00CF_9200_0000_FFFF;
pub const GDT_DESC_USER_DS: u64 = 0x00CF_F200_0000_FFFF;
pub const GDT_DESC_USER_CS: u64 = 0x00AF_FA00_0000_FFFF;

static GDT_STATIC_HEAD: [u64; 5] = [
    0,
    GDT_DESC_KERNEL_CS,
    GDT_DESC_KERNEL_DS,
    GDT_DESC_USER_DS,
    GDT_DESC_USER_CS,
];

impl GdtTable {
    /// Initialize a GDT in place from `.rodata` descriptor prefix + 64-bit TSS linear address.
    #[cold]
    pub fn init_for_tss_addr(&mut self, tss_addr: u64) {
        let mut i = 0usize;
        while i < 5 {
            self.entries[i] = GDT_STATIC_HEAD[i];
            i += 1;
        }
        let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;
        self.entries[5] = (tss_limit & 0xFFFF)
            | ((tss_addr & 0x00FF_FFFF) << 16)
            | (0x89u64 << 40)
            | (((tss_limit >> 16) & 0x0F) << 48)
            | (((tss_addr >> 24) & 0xFF) << 56);
        self.entries[6] = tss_addr >> 32;
    }

    /// Build a canonical 64-bit GDT embedding a known TSS linear address at compile time.
    #[must_use]
    pub const fn build_for_tss_addr(tss_addr: u64) -> Self {
        let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;
        let tss_lo = (tss_limit & 0xFFFF)
            | ((tss_addr & 0x00FF_FFFF) << 16)
            | (0x89u64 << 40)
            | (((tss_limit >> 16) & 0x0F) << 48)
            | (((tss_addr >> 24) & 0xFF) << 56);
        let tss_hi = tss_addr >> 32;

        Self {
            entries: [
                0,
                GDT_DESC_KERNEL_CS,
                GDT_DESC_KERNEL_DS,
                GDT_DESC_USER_DS,
                GDT_DESC_USER_CS,
                tss_lo,
                tss_hi,
            ],
        }
    }

    /// Build a canonical 64-bit GDT embedding the linear address of `tss`.
    #[must_use]
    pub fn build_for_tss(tss: &Tss64) -> Self {
        Self::build_for_tss_addr(core::ptr::from_ref(tss) as u64)
    }

    #[must_use]
    pub const fn entry(&self, idx: usize) -> Option<u64> {
        if idx < self.entries.len() {
            Some(self.entries[idx])
        } else {
            None
        }
    }

    /// Load this GDT (`lgdt`) and TSS selector (`ltr`) on bare-metal x86_64 CPL0.
    ///
    /// # Safety
    /// Caller must ensure `self` and its referenced `Tss64` live for `'static` at valid mapped
    /// kernel virtual addresses and that this runs at CPL0 on the target CPU.
    #[cfg(target_os = "none")]
    #[cold]
    pub unsafe fn load_gdt_and_tss(&'static self) {
        let ptr = DescriptorTablePointer {
            limit: (core::mem::size_of::<Self>() - 1) as u16,
            base: core::ptr::from_ref(self) as u64,
        };
        // SAFETY: `ptr` points to a `'static` 16-byte aligned GDT with valid 64-bit kernel CS/DS
        // and TSS entries; `retfq` reloads `CS` to `KERNEL_CS_SEL` before zeroing `FS`/`GS` and
        // loading `TR` via `ltr`. Caller guarantees CPL0 execution on a valid kernel stack.
        unsafe {
            core::arch::asm!(
                "lgdt [{gdtr}]",
                "push {kcs}",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ax, {kds}",
                "mov ds, ax",
                "mov es, ax",
                "mov ss, ax",
                "xor eax, eax",
                "mov fs, ax",
                "mov gs, ax",
                "ltr {tss:x}",
                gdtr = in(reg) &ptr,
                kcs = const KERNEL_CS_SEL as u64,
                kds = const KERNEL_DS_SEL,
                tss = in(reg) TSS_SEL,
                out("rax") _,
            );
        }
    }
}
