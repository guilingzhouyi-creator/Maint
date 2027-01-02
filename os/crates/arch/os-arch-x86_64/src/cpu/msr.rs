//! Centralized x86_64 architectural MSR, control-register, PAT, and legacy I/O port constants (`0` unsafe).
//!
//! Single source of truth for every raw x86_64 MSR index and legacy I/O port number across
//! `os-arch-x86_64` (enforced by `os-gates` `OS_ARCH_NO_RAW_MSR_OR_PORT_LITERALS`).

use super::syscall::{
    EFER_NXE, EFER_SCE, IA32_EFER, IA32_FMASK, IA32_GS_BASE, IA32_KERNEL_GS_BASE, IA32_LSTAR,
    IA32_STAR,
};

pub const X86_MSR_IA32_APIC_BASE: u32 = 0x0000_001B;
pub const X86_MSR_IA32_PAT: u32 = 0x0000_0277;
pub const X86_MSR_IA32_TSC_DEADLINE: u32 = 0x0000_06E0;
pub const X86_MSR_X2APIC_BASE: u32 = 0x0000_0800;
pub const X86_MSR_X2APIC_ID: u32 = 0x0000_0802;
pub const X86_MSR_X2APIC_EOI: u32 = 0x0000_080B;
pub const X86_MSR_X2APIC_SVR: u32 = 0x0000_080F;
pub const X86_MSR_X2APIC_ICR: u32 = 0x0000_0830;
pub const X86_MSR_X2APIC_LVT_TIMER: u32 = 0x0000_0832;
pub const X86_MSR_X2APIC_TIMER_INIT: u32 = 0x0000_0838;
pub const X86_MSR_X2APIC_TIMER_DIV: u32 = 0x0000_083E;

pub const X86_MSR_IA32_EFER: u32 = IA32_EFER;
pub const X86_MSR_IA32_STAR: u32 = IA32_STAR;
pub const X86_MSR_IA32_LSTAR: u32 = IA32_LSTAR;
pub const X86_MSR_IA32_FMASK: u32 = IA32_FMASK;
pub const X86_MSR_IA32_FS_BASE: u32 = 0xC000_0100;
pub const X86_MSR_IA32_GS_BASE: u32 = IA32_GS_BASE;
pub const X86_MSR_IA32_KERNEL_GS_BASE: u32 = IA32_KERNEL_GS_BASE;

/// `CR0.WP` (Write Protect): prevents Ring 0 writes to read-only pages.
pub const X86_CR0_WP: u64 = 1 << 16;
/// `CR4.OSFXSR` / `CR4.OSXMMEXCPT` (enables CPL3 FXSAVE/SSE state while Ring 0 stays integer-only).
pub const X86_CR4_OSFXSR: u64 = 1 << 9;
pub const X86_CR4_OSXMMEXCPT: u64 = 1 << 10;
/// `CR4.UMIP` (User-Mode Instruction Prevention: blocks CPL3 SGDT/SIDT/SLDT/SMSW/STR).
pub const X86_CR4_UMIP: u64 = 1 << 11;
/// `CR4.PCIDE` (Process-Context Identifier Enable: unlocks 12-bit CR3 PCID + bit-63 NOFLUSH).
pub const X86_CR4_PCIDE: u64 = 1 << 17;
/// `CR4.OSXSAVE` (enables CPL3 `XGETBV`/`XSAVE`/`XRSTOR` & AVX/YMM state when supported).
pub const X86_CR4_OSXSAVE: u64 = 1 << 18;
/// `CR4.SMEP` (Supervisor Mode Execution Prevention).
pub const X86_CR4_SMEP: u64 = 1 << 20;
/// `CR4.SMAP` (Supervisor Mode Access Prevention).
pub const X86_CR4_SMAP: u64 = 1 << 21;
/// `XCR0` feature bits (`X87 | SSE` baseline; `+ AVX` when CPU supports AVX2).
pub const X86_XCR0_X87_SSE: u64 = 0b011;
pub const X86_XCR0_AVX: u64 = 0b100;

/// `IA32_EFER.SCE` (System Call Extensions).
pub const X86_EFER_SCE: u64 = EFER_SCE;
/// `IA32_EFER.NXE` (No-Execute Enable): enforces W^X NX page-table bit.
pub const X86_EFER_NXE: u64 = EFER_NXE;

/// `IA32_APIC_BASE` control bits (xAPIC global enable & x2APIC MSR mode enable).
pub const X86_APIC_BASE_X2APIC_ENABLE: u64 = 1 << 10;
pub const X86_APIC_BASE_GLOBAL_ENABLE: u64 = 1 << 11;

/// Canonical Linux-compatible `IA32_PAT` (`0x277`) table placing Write-Combining (`WC = 0x01`)
/// at **Entry 1 (`PA1`, `PWT=1, PCD=0, PAT=0`)** so BOTH 4 KiB and 2 MiB huge pages select WC
/// identically via `PTE_PWT` without 4K bit-7 vs 2M bit-12 PAT ambiguity:
/// - PA0 = `0x06` (WB)  | PA1 = `0x01` (WC)  | PA2 = `0x07` (UC-) | PA3 = `0x00` (UC)
/// - PA4 = `0x06` (WB)  | PA5 = `0x05` (WP)  | PA6 = `0x07` (UC-) | PA7 = `0x00` (UC)
pub const X86_PAT_VALUE_WC_PA1: u64 = 0x0007_0506_0007_0106;

/// Legacy dual-8259 PIC I/O ports (remapped & masked permanently during early boot).
pub const X86_PORT_PIC1_CMD: u16 = 0x0020;
pub const X86_PORT_PIC1_DATA: u16 = 0x0021;
pub const X86_PORT_PIC2_CMD: u16 = 0x00A0;
pub const X86_PORT_PIC2_DATA: u16 = 0x00A1;

/// Legacy i8042 PS/2 keyboard controller I/O ports.
pub const X86_PORT_PS2_DATA: u16 = 0x0060;
pub const X86_PORT_PS2_STATUS: u16 = 0x0064;

// ── Consolidated Submodule: `fast_hw` ─────────────────────────────────────
/// Hardware `FSGSBASE` TLS switching & adaptive `PAUSE`/`WAITPKG` (`TPAUSE`) spin-wait
/// (`cpu` unsafe bucket: 5 audited bare-metal blocks, zero unsafe on host tests).
///
/// `WRFSBASE`/`WRGSBASE` replace ~25-cycle `WRMSR(IA32_FS_BASE)` with ~1-cycle user/kernel
/// register writes once `CR4.FSGSBASE` is enabled at boot. `adaptive_spin_wait` reduces SMT
/// sibling contention and power draw during lock-free ring polling.
pub mod fast_hw {
    use os_abi::error::KernelErrorCode;

    use super::super::features::CpuFeatures;
    use crate::paging::is_canonical_vaddr;

    /// Validate that a candidate `FSBASE`/`GSBASE` pointer is a canonical 48-bit x86_64 address.
    #[inline(always)]
    #[must_use]
    pub const fn is_valid_fsgs_base(addr: u64) -> bool {
        is_canonical_vaddr(addr)
    }

    /// Read `FSBASE` via hardware `RDFSBASE` on bare-metal (`CR4.FSGSBASE` enabled).
    #[inline]
    pub fn read_fs_base_hw() -> Result<u64, KernelErrorCode> {
        if !CpuFeatures::detect().has_fsgsbase() {
            return Err(KernelErrorCode::Unsupported);
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let val: u64;
            // SAFETY: `CpuFeatures::detect().has_fsgsbase()` verified `CPUID.07H:EBX[0]` and bare-metal
            // boot enables `CR4.FSGSBASE`; `rdfsbase` reads only the current CPU's FS base register.
            unsafe {
                core::arch::asm!(
                    "rdfsbase {}",
                    out(reg) val,
                    options(nomem, nostack, preserves_flags)
                );
            }
            Ok(val)
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            Err(KernelErrorCode::Unsupported)
        }
    }

    /// Write a validated canonical `FSBASE` via hardware `WRFSBASE` on bare-metal.
    #[inline]
    pub fn write_fs_base_hw(base: u64) -> Result<(), KernelErrorCode> {
        if !is_valid_fsgs_base(base) {
            return Err(KernelErrorCode::InvalidField);
        }
        if !CpuFeatures::detect().has_fsgsbase() {
            return Err(KernelErrorCode::Unsupported);
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            // SAFETY: `base` was verified 48-bit canonical (cannot #GP) and CPUID reported FSGSBASE.
            unsafe {
                core::arch::asm!(
                    "wrfsbase {}",
                    in(reg) base,
                    options(nomem, nostack, preserves_flags)
                );
            }
            Ok(())
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            Err(KernelErrorCode::Unsupported)
        }
    }

    /// Read `GSBASE` via hardware `RDGSBASE` on bare-metal (`CR4.FSGSBASE` enabled).
    #[inline]
    pub fn read_gs_base_hw() -> Result<u64, KernelErrorCode> {
        if !CpuFeatures::detect().has_fsgsbase() {
            return Err(KernelErrorCode::Unsupported);
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let val: u64;
            // SAFETY: `CpuFeatures::detect().has_fsgsbase()` verified `CPUID.07H:EBX[0]` and bare-metal
            // boot enables `CR4.FSGSBASE`; `rdgsbase` reads only the current CPU's GS base register.
            unsafe {
                core::arch::asm!(
                    "rdgsbase {}",
                    out(reg) val,
                    options(nomem, nostack, preserves_flags)
                );
            }
            Ok(val)
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            Err(KernelErrorCode::Unsupported)
        }
    }

    /// Write a validated canonical `GSBASE` via hardware `WRGSBASE` on bare-metal.
    #[inline]
    pub fn write_gs_base_hw(base: u64) -> Result<(), KernelErrorCode> {
        if !is_valid_fsgs_base(base) {
            return Err(KernelErrorCode::InvalidField);
        }
        if !CpuFeatures::detect().has_fsgsbase() {
            return Err(KernelErrorCode::Unsupported);
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            // SAFETY: `base` was verified 48-bit canonical (cannot #GP) and CPUID reported FSGSBASE.
            unsafe {
                core::arch::asm!(
                    "wrgsbase {}",
                    in(reg) base,
                    options(nomem, nostack, preserves_flags)
                );
            }
            Ok(())
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            Err(KernelErrorCode::Unsupported)
        }
    }

    /// Adaptive bounded backoff for lock-free ring polling: short exponential `PAUSE`, escalating
    /// to C0.2 `TPAUSE` on bare-metal CPUs advertising `WAITPKG` (`CPUID.07H:ECX[5]`).
    #[inline]
    pub fn adaptive_spin_wait(spin_iter: u32, max_tpause_cycles: u64) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            if spin_iter >= 16 && max_tpause_cycles > 0 && CpuFeatures::detect().has_waitpkg() {
                // SAFETY: CPUID verified WAITPKG support; RDTSC + TPAUSE C0.2 (`ctrl = 0`) parks only
                // until the bounded TSC deadline (`<= 100_000` cycles) without touching memory or stack.
                unsafe {
                    let now = core::arch::x86_64::_rdtsc();
                    let deadline = now.saturating_add(max_tpause_cycles.min(100_000));
                    let lo = deadline as u32;
                    let hi = (deadline >> 32) as u32;
                    core::arch::asm!(
                        "tpause {ctrl:e}",
                        ctrl = in(reg) 0u32,
                        in("eax") lo,
                        in("edx") hi,
                        options(nomem, nostack)
                    );
                }
                return;
            }
        }
        let _ = max_tpause_cycles;
        let pauses = 1u32 << spin_iter.min(4);
        for _ in 0..pauses {
            core::hint::spin_loop();
        }
    }

    /// Read current logical CPU ID / `IA32_TSC_AUX` in ~3 cycles via `RDPID` (`CPUID.07H:ECX[22]`),
    /// avoiding serializing `CPUID` on per-CPU scheduler / QSBR hot paths (`cpu` unsafe bucket: +1).
    #[inline]
    pub fn read_current_cpu_id_hw() -> Result<u32, KernelErrorCode> {
        if !CpuFeatures::detect().has_rdpid() {
            return Err(KernelErrorCode::Unsupported);
        }
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            let aux: u64;
            // SAFETY: `CpuFeatures::detect().has_rdpid()` verified CPUID.07H:ECX[22] support;
            // `rdpid` reads only the architectural `IA32_TSC_AUX` register with zero memory access.
            unsafe {
                core::arch::asm!(
                    "rdpid {}",
                    out(reg) aux,
                    options(nomem, nostack, preserves_flags)
                );
            }
            Ok(aux as u32)
        }
        #[cfg(not(all(target_arch = "x86_64", not(miri))))]
        {
            Err(KernelErrorCode::Unsupported)
        }
    }

    /// Power-efficient cache-line address monitor/wait (`UMONITOR` + `UMWAIT` C0.2 under `WAITPKG`)
    /// for idle Ring 0/1 MPSC consumers (`cpu` unsafe bucket: +1, bare-metal only).
    #[inline]
    pub fn umonitor_umwait_hw(
        watch_addr: *const u64,
        max_cycles: u64,
    ) -> Result<(), KernelErrorCode> {
        let raw = watch_addr as u64;
        if raw == 0 || !is_valid_fsgs_base(raw) || !raw.is_multiple_of(8) {
            return Err(KernelErrorCode::InvalidField);
        }
        if max_cycles == 0 || !CpuFeatures::detect().has_waitpkg() {
            return Err(KernelErrorCode::Unsupported);
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            // SAFETY: `watch_addr` is non-null, 8-byte aligned, canonical; CPUID verified WAITPKG;
            // `umonitor` arms the address monitor and `umwait` parks in C0.2 until write or TSC deadline.
            unsafe {
                let now = core::arch::x86_64::_rdtsc();
                let deadline = now.saturating_add(max_cycles.min(100_000));
                let lo = deadline as u32;
                let hi = (deadline >> 32) as u32;
                core::arch::asm!(
                    "umonitor {addr}",
                    "umwait {ctrl:e}",
                    addr = in(reg) raw,
                    ctrl = in(reg) 0u32,
                    in("eax") lo,
                    in("edx") hi,
                    options(nostack)
                );
            }
            Ok(())
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            Err(KernelErrorCode::Unsupported)
        }
    }
}

// ── Consolidated Submodule: `idt` ─────────────────────────────────────
/// 256-entry x86_64 64-bit Interrupt Descriptor Table (`IdtTable256`) with IST binding
/// and structured hardware exception -> `KernelErrorCode` / `FaultFrame` mapping.
pub mod idt {
    use os_abi::error::KernelErrorCode;
    use os_abi::ipc::FaultFrame;

    use super::super::gdt_tss::{IST_DOUBLE_FAULT, IST_MACHINE_CHECK, IST_NMI, KERNEL_CS_SEL};

    pub const VEC_DIVIDE_ERROR: u8 = 0;
    pub const VEC_NMI: u8 = 2;
    pub const VEC_INVALID_OPCODE: u8 = 6;
    pub const VEC_DEVICE_NOT_AVAILABLE: u8 = 7;
    pub const VEC_DOUBLE_FAULT: u8 = 8;
    pub const VEC_GENERAL_PROTECTION: u8 = 13;
    pub const VEC_PAGE_FAULT: u8 = 14;
    pub const VEC_MACHINE_CHECK: u8 = 18;
    pub const VEC_TLB_SHOOTDOWN_IPI: u8 = 0xFE;

    /// Architectural 16-byte x86_64 64-bit IDT interrupt/trap gate descriptor.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct IdtEntry64 {
        pub offset_low: u16,
        pub selector: u16,
        pub ist: u8,
        pub type_attr: u8,
        pub offset_mid: u16,
        pub offset_high: u32,
        pub reserved: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<IdtEntry64>() == 16);
    };

    impl IdtEntry64 {
        #[must_use]
        pub const fn absent() -> Self {
            Self {
                offset_low: 0,
                selector: 0,
                ist: 0,
                type_attr: 0,
                offset_mid: 0,
                offset_high: 0,
                reserved: 0,
            }
        }

        /// Encode an interrupt gate (`0x8E`, clears IF on entry) with optional 1..=7 IST stack index.
        pub const fn interrupt_gate(
            handler_addr: u64,
            ist_index: u8,
        ) -> Result<Self, KernelErrorCode> {
            if handler_addr == 0 || ist_index > 7 {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                offset_low: (handler_addr & 0xFFFF) as u16,
                selector: KERNEL_CS_SEL,
                ist: ist_index & 0x07,
                type_attr: 0x8E,
                offset_mid: ((handler_addr >> 16) & 0xFFFF) as u16,
                offset_high: ((handler_addr >> 32) & 0xFFFF_FFFF) as u32,
                reserved: 0,
            })
        }

        #[must_use]
        pub const fn handler_addr(&self) -> u64 {
            (self.offset_low as u64)
                | ((self.offset_mid as u64) << 16)
                | ((self.offset_high as u64) << 32)
        }

        #[must_use]
        pub const fn is_present(&self) -> bool {
            (self.type_attr & 0x80) != 0
        }
    }

    /// Complete 4 KiB-aligned 256-entry x86_64 IDT.
    #[repr(C, align(16))]
    #[derive(Debug, Clone)]
    pub struct IdtTable256 {
        entries: [IdtEntry64; 256],
    }

    #[cfg(target_os = "none")]
    #[repr(C, packed(2))]
    struct IdtPointer {
        limit: u16,
        base: u64,
    }

    impl Default for IdtTable256 {
        fn default() -> Self {
            Self::new()
        }
    }

    impl IdtTable256 {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                entries: [IdtEntry64::absent(); 256],
            }
        }

        /// Bind an interrupt handler for `vector`, enforcing dedicated IST stacks on `#DF/#NMI/#MC`.
        #[cold]
        pub fn set_handler(
            &mut self,
            vector: u8,
            handler_addr: u64,
        ) -> Result<(), KernelErrorCode> {
            let ist = match vector {
                VEC_DOUBLE_FAULT => IST_DOUBLE_FAULT,
                VEC_NMI => IST_NMI,
                VEC_MACHINE_CHECK => IST_MACHINE_CHECK,
                _ => 0,
            };
            self.entries[usize::from(vector)] = IdtEntry64::interrupt_gate(handler_addr, ist)?;
            Ok(())
        }

        #[must_use]
        pub const fn entry(&self, vector: u8) -> &IdtEntry64 {
            &self.entries[vector as usize]
        }

        /// Load this IDT via `lidt` on bare-metal x86_64 CPL0.
        ///
        /// # Safety
        /// Caller must ensure `self` is `'static` and every present gate points to a valid
        /// `extern "x86-interrupt"` or assembly ISR entry point.
        #[cfg(target_os = "none")]
        #[cold]
        pub unsafe fn load(&'static self) {
            let ptr = IdtPointer {
                limit: (core::mem::size_of::<Self>() - 1) as u16,
                base: core::ptr::from_ref(self) as u64,
            };
            // SAFETY: `ptr` references a `'static` 16-byte aligned 256-entry IDT at CPL0.
            unsafe {
                core::arch::asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
            }
        }
    }

    /// Map x86_64 CPU exception vector to canonical arch-neutral `KernelErrorCode`.
    #[must_use]
    pub const fn fault_vector_to_error_code(vector: u8) -> KernelErrorCode {
        match vector {
            VEC_PAGE_FAULT | VEC_GENERAL_PROTECTION => KernelErrorCode::PermissionDenied,
            VEC_INVALID_OPCODE | VEC_DIVIDE_ERROR => KernelErrorCode::InvalidRequest,
            VEC_DOUBLE_FAULT | VEC_MACHINE_CHECK => KernelErrorCode::InternalCorruption,
            _ => KernelErrorCode::Unsupported,
        }
    }

    /// Build an ABI-sealed `FaultFrame` from a trapped CPL3 CPU exception for Ring 1 supervisor
    /// delivery (hashes raw address/IP/error into `addr_or_detail_hash`, never exposing raw phys addrs).
    #[must_use]
    pub fn build_fault_frame(
        faulting_badge: u64,
        faulting_tcb_id: u32,
        policy_epoch: u64,
        vector: u8,
        fault_addr: u64,
        fault_ip: u64,
        error_bits: u64,
    ) -> FaultFrame {
        let mut raw_detail = [0u8; 24];
        raw_detail[0..8].copy_from_slice(&fault_addr.to_le_bytes());
        raw_detail[8..16].copy_from_slice(&fault_ip.to_le_bytes());
        raw_detail[16..24].copy_from_slice(&error_bits.to_le_bytes());
        let summary =
            os_abi::audit::fast_summary16(os_abi::constants::ABI_DOM_FAULT_DETAIL, &raw_detail);
        let addr_or_detail_hash = u64::from_le_bytes([
            summary[0], summary[1], summary[2], summary[3], summary[4], summary[5], summary[6],
            summary[7],
        ]);
        let mut frame = FaultFrame {
            magic: os_abi::constants::ABI_FAULT_MAGIC,
            abi_version: os_abi::constants::ABI_VERSION,
            fault_code: u16::from(vector).max(1),
            faulting_tcb_id,
            reserved0: 0,
            flags: 0,
            faulting_badge,
            addr_or_detail_hash,
            policy_epoch,
            reserved1: [0u8; 20],
            crc32c: 0,
        };
        let wire = frame.to_le_bytes();
        frame.crc32c = os_abi::codec::crc32c_abi(&wire[..60]);
        frame
    }
}

// ── Consolidated Submodule: `topology` ─────────────────────────────────────
/// x86_64 heterogeneous P-core / E-core / LP-E / SMT / LLC / NUMA hardware topology discovery
/// (`CPUID.1AH`, `CPUID.1FH` / `0x0B`, `CPUID.06H`, `#![no_std]`, ZERO `unsafe`).
pub mod topology {
    use os_abi::constants::{
        ABI_HW_TOPO_MAGIC, ABI_VERSION, KERN_ARCH_X86_64, KERN_HW_CAP_HFI, KERN_HW_CAP_HYBRID,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::topology::{
        CPU_CORE_FLAG_HAS_HFI, CPU_CORE_FLAG_HAS_WAITPKG, CPU_CORE_FLAG_ONLINE, CoreTopologyTable,
        CpuCoreClass, CpuCoreDesc, FULL_CORE_CAPACITY_1024, HwTopologyDesc, MAX_LLC_CLUSTERS,
        MAX_NUMA_NODES, MAX_TOPOLOGY_CPUS,
    };

    use super::super::features::CpuFeatures;

    /// Intel `CPUID.1AH:EAX[31:24]` core type byte for Performance (Golden/Raptor/Lion Cove) cores.
    pub const CPUID_CORE_TYPE_P_CORE: u8 = 0x40;
    /// Intel `CPUID.1AH:EAX[31:24]` core type byte for Efficiency (Gracemont/Crestmont/Skymont) cores.
    pub const CPUID_CORE_TYPE_E_CORE: u8 = 0x20;
    /// Synthetic / explicit LP-E island core type marker for deterministic SoC island builders.
    pub const CPUID_CORE_TYPE_LPE_CORE: u8 = 0x10;

    /// Raw per-CPU `CPUID` topology sample collected on BSP / each AP during SMP bring-up.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct CpuLeafSample {
        pub logical_id: u16,
        pub x2apic_id: u32,
        pub core_type_byte: u8,
        pub smt_shift: u8,
        pub core_shift: u8,
        pub llc_shift: u8,
        pub numa_node_id: u8,
        pub low_power_island: bool,
        pub has_hfi: bool,
        pub has_waitpkg: bool,
        pub capacity_override: u16,
        pub efficiency_override: u16,
    }

    /// Map x86_64 `CPUID.1AH` core type byte + island flag to arch-neutral `(CpuCoreClass, capacity_1024, efficiency_1024)`.
    #[inline]
    #[must_use]
    pub const fn classify_core_type(
        core_type_byte: u8,
        low_power_island: bool,
    ) -> (CpuCoreClass, u16, u16) {
        match core_type_byte {
            CPUID_CORE_TYPE_P_CORE => (CpuCoreClass::Performance, FULL_CORE_CAPACITY_1024, 700),
            CPUID_CORE_TYPE_E_CORE if low_power_island => {
                (CpuCoreClass::LowPowerEfficiency, 384, 1024)
            }
            CPUID_CORE_TYPE_E_CORE => (CpuCoreClass::Efficiency, 576, 920),
            CPUID_CORE_TYPE_LPE_CORE => (CpuCoreClass::LowPowerEfficiency, 384, 1024),
            _ => (
                CpuCoreClass::Performance,
                FULL_CORE_CAPACITY_1024,
                FULL_CORE_CAPACITY_1024,
            ),
        }
    }

    #[cold]
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    fn fill_cpuid_topology(features: CpuFeatures, sample: &mut CpuLeafSample) {
        let max_leaf = core::arch::x86_64::__cpuid(0).eax;
        let topo_leaf = if max_leaf >= 0x1F {
            0x1F
        } else if max_leaf >= 0x0B {
            0x0B
        } else {
            0
        };
        if topo_leaf != 0 {
            let mut sub = 0u32;
            while sub < 8 {
                let res = core::arch::x86_64::__cpuid_count(topo_leaf, sub);
                let level_type = (res.ecx >> 8) & 0xFF;
                if level_type == 0 {
                    break;
                }
                let shift = (res.eax & 0x1F) as u8;
                sample.x2apic_id = res.edx;
                match level_type {
                    1 => sample.smt_shift = shift,
                    2 => sample.core_shift = shift,
                    _ => sample.llc_shift = shift,
                }
                sub += 1;
            }
            if sample.llc_shift == 0 {
                sample.llc_shift = sample.core_shift.max(sample.smt_shift);
            }
        } else if max_leaf >= 1 {
            let leaf1 = core::arch::x86_64::__cpuid(1);
            sample.x2apic_id = (leaf1.ebx >> 24) & 0xFF;
        }
        if max_leaf >= 0x1A && features.has_hybrid() {
            let leaf1a = core::arch::x86_64::__cpuid(0x1A);
            sample.core_type_byte = ((leaf1a.eax >> 24) & 0xFF) as u8;
        }
    }

    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    fn fill_cpuid_topology(_features: CpuFeatures, _sample: &mut CpuLeafSample) {}

    /// Probe the currently executing CPU's `CPUID.1FH` (fallback `0x0B`), `1AH`, and `06H` leaves.
    #[cold]
    #[must_use]
    pub fn probe_current_cpu_leaf(logical_id: u16) -> CpuLeafSample {
        let features = CpuFeatures::detect();
        let mut sample = CpuLeafSample {
            logical_id,
            has_hfi: features.has_hfi(),
            has_waitpkg: features.has_waitpkg(),
            ..CpuLeafSample::default()
        };
        fill_cpuid_topology(features, &mut sample);
        sample
    }

    /// Build an arch-neutral `CoreTopologyTable<64>` deterministically from collected `CpuLeafSample`s.
    pub fn build_hybrid_topology_from_samples(
        samples: &[CpuLeafSample],
    ) -> Result<CoreTopologyTable<64>, KernelErrorCode> {
        if samples.is_empty() || samples.len() > MAX_TOPOLOGY_CPUS {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut table: CoreTopologyTable<64> = CoreTopologyTable::new();
        let mut seen_llc_tags = [u32::MAX; MAX_LLC_CLUSTERS];
        let mut llc_count = 0usize;

        for s in samples {
            if usize::from(s.logical_id) >= MAX_TOPOLOGY_CPUS {
                return Err(KernelErrorCode::InvalidField);
            }
            let (class, default_cap, default_eff) =
                classify_core_type(s.core_type_byte, s.low_power_island);
            let smt_shift = s.smt_shift.min(15);
            let smt_mask = if smt_shift == 0 {
                0
            } else {
                (1u32 << smt_shift) - 1
            };
            let smt_rank = (s.x2apic_id & smt_mask).min(255) as u8;

            let llc_shift = s.llc_shift.min(31);
            let raw_llc_tag = s.x2apic_id >> llc_shift;
            let mut llc_id = 0u8;
            let mut found = false;
            let mut idx = 0usize;
            while idx < llc_count {
                if seen_llc_tags[idx] == raw_llc_tag {
                    llc_id = idx as u8;
                    found = true;
                    break;
                }
                idx += 1;
            }
            if !found {
                if llc_count < MAX_LLC_CLUSTERS {
                    seen_llc_tags[llc_count] = raw_llc_tag;
                    llc_id = llc_count as u8;
                    llc_count += 1;
                } else {
                    llc_id = (raw_llc_tag as usize % MAX_LLC_CLUSTERS) as u8;
                }
            }

            let numa_id = (usize::from(s.numa_node_id) % MAX_NUMA_NODES) as u8;
            let mut flags = CPU_CORE_FLAG_ONLINE;
            if s.has_hfi {
                flags |= CPU_CORE_FLAG_HAS_HFI;
            }
            if s.has_waitpkg {
                flags |= CPU_CORE_FLAG_HAS_WAITPKG;
            }
            let capacity_1024 = if s.capacity_override > 0 {
                s.capacity_override.min(FULL_CORE_CAPACITY_1024)
            } else {
                default_cap
            };
            let efficiency_1024 = if s.efficiency_override > 0 {
                s.efficiency_override.min(FULL_CORE_CAPACITY_1024)
            } else {
                default_eff
            };

            table.register_core(CpuCoreDesc {
                logical_id: s.logical_id,
                flags,
                hw_cpu_id: s.x2apic_id,
                core_class: class as u8,
                smt_rank,
                llc_cluster_id: llc_id,
                numa_node_id: numa_id,
                capacity_1024,
                efficiency_1024,
            })?;
        }
        Ok(table)
    }

    /// Probe the current CPU and construct a valid 1-CPU topology table (safe on BSP and host tests).
    #[must_use]
    pub fn detect_current_topology_single_cpu() -> CoreTopologyTable<64> {
        let sample = probe_current_cpu_leaf(0);
        build_hybrid_topology_from_samples(&[sample])
            .unwrap_or_else(|_| CoreTopologyTable::new_symmetric(1))
    }

    /// Produce a sealed 64 B `HwTopologyDesc` header summarizing `table` for boot handoff / syscall query.
    #[must_use]
    pub fn summarize_hw_topology(
        table: &CoreTopologyTable<64>,
        base_freq_khz: u64,
        total_ram_bytes: u64,
        iommu_count: u16,
        base_hw_caps: u32,
        cpu_table_phys: u64,
    ) -> HwTopologyDesc {
        let cpu_count = (table.online_mask().count_ones() as u16).max(1);
        let p_core_count = table.p_core_mask().count_ones() as u16;
        let e_core_count = table.e_core_mask().count_ones() as u16;
        let lpe_core_count = table.lpe_core_mask().count_ones() as u16;

        let mut llc_cluster_count = 0u8;
        let mut c = 0u8;
        while (c as usize) < MAX_LLC_CLUSTERS {
            if table.llc_cluster_mask(c) != 0 {
                llc_cluster_count = llc_cluster_count.saturating_add(1);
            }
            c += 1;
        }
        let mut numa_node_count = 0u8;
        let mut n = 0u8;
        while (n as usize) < MAX_NUMA_NODES {
            if table.numa_node_mask(n) != 0 {
                numa_node_count = numa_node_count.saturating_add(1);
            }
            n += 1;
        }
        let mut hw_caps_flags = base_hw_caps;
        if table.is_heterogeneous() {
            hw_caps_flags |= KERN_HW_CAP_HYBRID;
        }
        if let Some(bsp) = table.core(0)
            && (bsp.flags & CPU_CORE_FLAG_HAS_HFI) != 0
        {
            hw_caps_flags |= KERN_HW_CAP_HFI;
        }

        HwTopologyDesc {
            magic: ABI_HW_TOPO_MAGIC,
            abi_version: ABI_VERSION,
            arch_id: KERN_ARCH_X86_64,
            cpu_count,
            p_core_count,
            hw_caps_flags,
            base_freq_khz: base_freq_khz.max(1),
            total_ram_bytes: total_ram_bytes.max(4096),
            iommu_count,
            e_core_count,
            lpe_core_count,
            llc_cluster_count: llc_cluster_count.max(1),
            numa_node_count: numa_node_count.max(1),
            crc32c: 0,
            reserved0: 0,
            cpu_table_phys,
            reserved1: 0,
        }
        .seal()
    }
}

// ── Consolidated Submodule: `clock` ─────────────────────────────────────
/// Zero-unsafe x86_64 `CPUID` clock discovery (`0x4000_0010` / `0x15` / `0x16`) and
/// deterministic LAPIC / `TSC-Deadline` quantum calibration (`0` unsafe, `#![no_std]`).
pub mod clock {
    use super::super::CpuFeatures;

    /// Default conservative TSC frequency fallback (`2 GHz`) if CPUID reports `0 kHz`.
    pub const DEFAULT_FALLBACK_TSC_KHZ: u32 = 2_000_000;
    /// Default x86 hypervisor / QEMU TCG LAPIC bus clock (`1 GHz`, divided by 16 -> `62.5 MHz`).
    pub const DEFAULT_FALLBACK_APIC_BUS_KHZ: u32 = 1_000_000;
    /// Default LAPIC timer divisor used with [`crate::apic::LAPIC_DIVIDE_BY_16`].
    pub const LAPIC_TIMER_DIVISOR_16: u64 = 16;

    /// Hardware clock frequencies discovered from architectural and hypervisor `CPUID` leaves.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct CpuClockInfo {
        pub hypervisor_present: bool,
        pub invariant_tsc: bool,
        pub tsc_khz: u32,
        pub apic_bus_khz: u32,
    }

    /// Calibrated timer parameters for one Ring 0 preemption tick quantum.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TimerQuantumConfig {
        pub use_tsc_deadline: bool,
        pub tsc_delta: u64,
        pub lapic_periodic_init: u32,
    }

    impl CpuClockInfo {
        /// Query `CPUID` timing leaves (`0x4000_0010`, `0x15`, `0x16`) with zero `unsafe`.
        #[cold]
        #[must_use]
        pub fn detect(features: CpuFeatures) -> Self {
            let mut info = Self {
                hypervisor_present: false,
                invariant_tsc: features.has_invariant_tsc(),
                tsc_khz: 0,
                apic_bus_khz: 0,
            };
            #[cfg(all(target_arch = "x86_64", not(miri)))]
            {
                let max_leaf = CpuFeatures::cpuid_leaf(0, 0).0 as u32;
                if max_leaf >= 1 && ((CpuFeatures::cpuid_leaf(1, 0).1 as u32) & (1 << 31)) != 0 {
                    info.hypervisor_present = true;
                    if (CpuFeatures::cpuid_leaf(0x4000_0000, 0).0 as u32) >= 0x4000_0010 {
                        let ab = CpuFeatures::cpuid_leaf(0x4000_0010, 0).0;
                        info.tsc_khz = ab as u32;
                        info.apic_bus_khz = (ab >> 32) as u32;
                    }
                }
                if info.tsc_khz == 0 && max_leaf >= 0x15 {
                    let (ab, cd) = CpuFeatures::cpuid_leaf(0x15, 0);
                    let (eax, ebx, ecx) = (ab as u32, (ab >> 32) as u32, cd as u32);
                    if eax != 0 && ebx != 0 && ecx != 0 {
                        let khz = (u64::from(ecx) * u64::from(ebx)) / (u64::from(eax) * 1000);
                        if khz != 0 && (khz >> 32) == 0 {
                            info.tsc_khz = khz as u32;
                        }
                    }
                }
                if info.tsc_khz == 0 && max_leaf >= 0x16 {
                    let base_mhz = (CpuFeatures::cpuid_leaf(0x16, 0).0 as u32) & 0xFFFF;
                    if base_mhz != 0 {
                        info.tsc_khz = base_mhz * 1000;
                    }
                }
            }
            info
        }

        /// Derive bounded `TSC-Deadline` delta and LAPIC periodic initial count (`div 16`) for `quantum_ms`.
        ///
        /// Selects one-shot `TSC-Deadline` ONLY when CPUID confirms `TSC_DEADLINE`, `INVARIANT_TSC`,
        /// AND a calibrated non-zero `tsc_khz`; otherwise selects LAPIC Periodic Timer (`div 16`),
        /// which runs deterministically on both real xAPIC/x2APIC hardware and QEMU TCG.
        #[must_use]
        pub const fn compute_quantum(
            &self,
            features: CpuFeatures,
            quantum_ms: u32,
        ) -> TimerQuantumConfig {
            let ms = if quantum_ms == 0 { 1 } else { quantum_ms };
            let eff_tsc_khz = if self.tsc_khz != 0 {
                self.tsc_khz
            } else {
                DEFAULT_FALLBACK_TSC_KHZ
            };
            let eff_apic_khz = if self.apic_bus_khz != 0 {
                self.apic_bus_khz
            } else {
                DEFAULT_FALLBACK_APIC_BUS_KHZ
            };
            let raw_tsc = (eff_tsc_khz as u64) * (ms as u64);
            let tsc_delta = if raw_tsc < 500_000 {
                500_000
            } else if raw_tsc > 200_000_000 {
                200_000_000
            } else {
                raw_tsc
            };
            let raw_apic = ((eff_apic_khz as u64) * (ms as u64)) / LAPIC_TIMER_DIVISOR_16;
            let lapic_periodic_init = if raw_apic < 10_000 {
                10_000
            } else if raw_apic > 100_000_000 {
                100_000_000
            } else {
                raw_apic as u32
            };
            let use_tsc_deadline =
                features.has_tsc_deadline() && self.invariant_tsc && self.tsc_khz != 0;
            TimerQuantumConfig {
                use_tsc_deadline,
                tsc_delta,
                lapic_periodic_init,
            }
        }
    }
}
