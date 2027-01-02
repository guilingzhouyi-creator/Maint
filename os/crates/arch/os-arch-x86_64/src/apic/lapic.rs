//! Unified x2APIC (MSR) / xAPIC (MMIO) Local APIC & TSC-Deadline timer driver (`apic` budget).

use os_abi::error::KernelErrorCode;

use crate::cpu::CpuFeatures;
#[cfg(target_os = "none")]
use crate::cpu::msr::{
    X86_APIC_BASE_GLOBAL_ENABLE, X86_APIC_BASE_X2APIC_ENABLE, X86_MSR_IA32_APIC_BASE,
    X86_MSR_IA32_TSC_DEADLINE, X86_MSR_X2APIC_ICR,
};

pub const LAPIC_TIMER_VECTOR: u8 = 0x20;
pub const LAPIC_IRQ_PS2_VECTOR: u8 = 0x21;
pub const LAPIC_IRQ_COM1_VECTOR: u8 = 0x24;
pub const LAPIC_MSI_INPUT_VECTOR: u8 = 0x30;
pub const LAPIC_MSI_GPU_VECTOR: u8 = 0x31;
pub const LAPIC_MSI_BLK_VECTOR: u8 = 0x32;
pub const LAPIC_SMP_WAKEUP_VECTOR: u8 = 0xFD;
pub const LAPIC_TLB_SHOOTDOWN_VECTOR: u8 = 0xFE;
/// Default x86_64 Local APIC physical MMIO base when ACPI MADT omits an override.
pub const LAPIC_DEFAULT_PHYS_BASE: u64 = 0xFEE0_0000;
pub const LAPIC_SPURIOUS_VECTOR: u8 = 0xFF;
pub const LAPIC_SVR_SW_ENABLE: u32 = 1 << 8;
pub const LAPIC_LVT_TIMER_PERIODIC: u32 = 1 << 17;
pub const LAPIC_LVT_TIMER_TSC_DEADLINE: u32 = 2 << 17;
pub const LAPIC_LVT_MASKED: u32 = 1 << 16;
pub const LAPIC_DIVIDE_BY_16: u32 = 0b0011;
const LAPIC_ICR_DELIVERY_STATUS: u32 = 1 << 12;

/// Local APIC Inter-Processor Interrupt kind for [`LocalApic::send_ipi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LapicIpiKind {
    /// Fixed interrupt vector (`>= 0x20`, e.g., `LAPIC_TLB_SHOOTDOWN_VECTOR = 0xFE`).
    Fixed(u8),
    /// INIT IPI (Delivery Mode `0b101`, Level Assert) for SMP AP reset.
    Init,
    /// Startup IPI (SIPI, Delivery Mode `0b110`) launching AP at physical page `vector_page << 12`.
    Startup { vector_page: u8 },
}

impl LapicIpiKind {
    /// Encode the low 32 bits of the Local APIC ICR register (fail-closed on reserved vectors).
    pub const fn encode_icr_lo(self) -> Result<u32, KernelErrorCode> {
        match self {
            Self::Fixed(vector) if vector >= 0x20 => Ok(0x0000_4000u32 | (vector as u32)),
            Self::Init => Ok(0x0000_4500u32),
            Self::Startup { vector_page } if vector_page != 0 => {
                Ok(0x0000_4600u32 | (vector_page as u32))
            }
            _ => Err(KernelErrorCode::InvalidField),
        }
    }
}

/// Active Local APIC transport mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalApicMode {
    X2ApicMsr,
    XApicMmio { virt_base: u64 },
}

/// Local APIC hardware timer programming command for [`LocalApic::configure_timer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LapicTimerConfig {
    Disarmed,
    Periodic { initial_count: u32, divide_cfg: u32 },
    TscDeadline { target_tsc: u64 },
}

/// Unified Local APIC controller supporting MSR-based x2APIC and HHDM-mapped xAPIC MMIO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalApic {
    mode: LocalApicMode,
    tsc_deadline_supported: bool,
}

impl LocalApic {
    /// Select optimal Local APIC mode from CPUID features and optional HHDM-mapped xAPIC base.
    pub const fn select_mode(
        features: CpuFeatures,
        xapic_mmio_va: Option<u64>,
    ) -> Result<Self, KernelErrorCode> {
        if features.has_x2apic() {
            return Ok(Self {
                mode: LocalApicMode::X2ApicMsr,
                tsc_deadline_supported: features.has_tsc_deadline(),
            });
        }
        match xapic_mmio_va {
            Some(virt_base) if virt_base != 0 && virt_base.is_multiple_of(4096) => Ok(Self {
                mode: LocalApicMode::XApicMmio { virt_base },
                tsc_deadline_supported: features.has_tsc_deadline(),
            }),
            _ => Err(KernelErrorCode::UnsupportedArch),
        }
    }

    #[must_use]
    pub const fn mode(&self) -> LocalApicMode {
        self.mode
    }

    #[must_use]
    pub const fn has_tsc_deadline(&self) -> bool {
        self.tsc_deadline_supported
    }

    /// Encode LVT Timer register value (`TSC-Deadline` when supported, else masked one-shot).
    #[must_use]
    pub const fn encode_lvt_timer(&self, masked: bool) -> u32 {
        let mut v = LAPIC_TIMER_VECTOR as u32;
        if self.tsc_deadline_supported {
            v |= LAPIC_LVT_TIMER_TSC_DEADLINE;
        }
        if masked {
            v |= LAPIC_LVT_MASKED;
        }
        v
    }

    #[cold]
    #[inline(never)]
    fn write_reg_u32(&self, off: u64, val: u32) {
        // SAFETY: Caller verified CPL0 APIC initialization and valid MSR/HHDM MMIO address.
        unsafe {
            match self.mode {
                LocalApicMode::X2ApicMsr => {
                    #[cfg(target_os = "none")]
                    core::arch::asm!(
                        "wrmsr",
                        in("ecx") 0x800u32 + ((off >> 4) as u32),
                        in("eax") val,
                        in("edx") 0u32,
                        options(nomem, nostack, preserves_flags)
                    );
                }
                LocalApicMode::XApicMmio { virt_base } => {
                    core::ptr::write_volatile((virt_base + off) as *mut u32, val);
                }
            }
        }
    }

    /// Enable Local APIC hardware (`IA32_APIC_BASE`, Spurious Vector `0xFF`, masked LVT Timer).
    ///
    /// # Safety
    /// SAFETY: Must execute at CPL0 after 8259 PIC is masked and IDT is loaded.
    #[cold]
    #[inline(never)]
    #[cfg(target_os = "none")]
    pub unsafe fn init_hardware(&self) {
        let svr = LAPIC_SVR_SW_ENABLE | u32::from(LAPIC_SPURIOUS_VECTOR);
        let lvt_masked = self.encode_lvt_timer(true);
        if matches!(self.mode, LocalApicMode::X2ApicMsr) {
            // SAFETY: CPL0 x2APIC enable via `IA32_APIC_BASE` MSR.
            unsafe {
                let lo: u32;
                let hi: u32;
                core::arch::asm!(
                    "rdmsr",
                    in("ecx") X86_MSR_IA32_APIC_BASE,
                    out("eax") lo,
                    out("edx") hi,
                    options(nomem, nostack, preserves_flags)
                );
                let base = ((u64::from(hi) << 32) | u64::from(lo))
                    | X86_APIC_BASE_GLOBAL_ENABLE
                    | X86_APIC_BASE_X2APIC_ENABLE;
                core::arch::asm!(
                    "wrmsr",
                    in("ecx") X86_MSR_IA32_APIC_BASE,
                    in("eax") base as u32,
                    in("edx") (base >> 32) as u32,
                    options(nomem, nostack, preserves_flags)
                );
            }
        }
        self.write_reg_u32(0xF0, svr);
        self.write_reg_u32(0x320, lvt_masked);
        self.write_reg_u32(0x380, 0);
    }

    /// Program Local APIC timer mode (`Disarmed`, hardware `Periodic`, or `TscDeadline`) on vector `0x20`.
    ///
    /// # Safety
    /// Must execute at CPL0 after `init_hardware()` with an interrupt gate installed on vector `0x20`.
    // ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
    #[allow(clippy::unnecessary_safety_comment)]
    #[cold]
    #[cfg(target_os = "none")]
    // SAFETY: Caller executes at CPL0 after `init_hardware()` with IDT vector `0x20` installed.
    pub unsafe fn configure_timer(&self, cfg: LapicTimerConfig) -> Result<(), KernelErrorCode> {
        let (lvt_bits, init_val, deadline) = match cfg {
            LapicTimerConfig::Disarmed => (LAPIC_LVT_MASKED, Some(0u32), 0u64),
            LapicTimerConfig::Periodic {
                initial_count,
                divide_cfg,
            } => {
                self.write_reg_u32(0x3E0, divide_cfg);
                (LAPIC_LVT_TIMER_PERIODIC, Some(initial_count.max(1)), 0u64)
            }
            LapicTimerConfig::TscDeadline { target_tsc } => {
                if !self.tsc_deadline_supported || target_tsc == 0 {
                    return Err(KernelErrorCode::Unsupported);
                }
                (LAPIC_LVT_TIMER_TSC_DEADLINE, None, target_tsc)
            }
        };
        self.write_reg_u32(0x320, u32::from(LAPIC_TIMER_VECTOR) | lvt_bits);
        if let Some(init) = init_val {
            self.write_reg_u32(0x380, init);
        } else {
            // SAFETY: Validated `tsc_deadline_supported && target_tsc != 0` above.
            unsafe { self.arm_tsc_deadline(deadline)? };
        }
        Ok(())
    }

    /// Arm a one-shot absolute `TSC-Deadline` timer interrupt via `IA32_TSC_DEADLINE`.
    ///
    /// # Safety
    /// Must execute at CPL0 after `init_hardware()` on a CPU with `has_tsc_deadline() == true`.
    #[cfg(target_os = "none")]
    pub unsafe fn arm_tsc_deadline(&self, target_tsc: u64) -> Result<(), KernelErrorCode> {
        if !self.tsc_deadline_supported || target_tsc == 0 {
            return Err(KernelErrorCode::Unsupported);
        }
        // SAFETY: `IA32_TSC_DEADLINE` MSR write after LVT Timer deadline mode activation.
        unsafe {
            core::arch::asm!(
                "lfence",
                "wrmsr",
                in("ecx") X86_MSR_IA32_TSC_DEADLINE,
                in("eax") target_tsc as u32,
                in("edx") (target_tsc >> 32) as u32,
                options(nomem, nostack, preserves_flags)
            );
        }
        Ok(())
    }

    /// Signal End-Of-Interrupt to Local APIC (x2APIC MSR or xAPIC MMIO).
    ///
    /// # Safety
    /// Must execute at CPL0 with valid mapped APIC registers.
    pub unsafe fn send_eoi(&self) {
        self.write_reg_u32(0xB0, 0);
    }

    /// Send a Fixed, INIT, or Startup (SIPI) IPI to `target_apic_id` (0 new `apic` unsafe tokens).
    ///
    /// # Safety
    /// Must execute at CPL0 with valid mapped APIC; for `Fixed(v)`, IDT vector `v` must be installed;
    /// for `Startup { vector_page }`, a validated AP trampoline must be staged at `vector_page << 12`.
    // ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
    #[allow(clippy::unnecessary_safety_comment)]
    #[cold]
    #[inline(never)]
    // SAFETY: Caller guarantees CPL0 APIC mapping, installed IDT vector, or staged trampoline page.
    pub unsafe fn send_ipi(&self, target_apic_id: u32, kind: LapicIpiKind) {
        let Ok(icr_lo) = kind.encode_icr_lo() else {
            return;
        };
        // SAFETY: Issues validated IPI via x2APIC ICR MSR or HHDM-mapped xAPIC ICR registers at CPL0.
        unsafe {
            match self.mode {
                LocalApicMode::X2ApicMsr => {
                    #[cfg(target_os = "none")]
                    core::arch::asm!(
                        "mfence",
                        "wrmsr",
                        in("ecx") X86_MSR_X2APIC_ICR,
                        in("eax") icr_lo,
                        in("edx") target_apic_id,
                        options(nomem, nostack, preserves_flags)
                    );
                }
                LocalApicMode::XApicMmio { virt_base } => {
                    if target_apic_id >= 256 {
                        return;
                    }
                    let icr_lo_ptr = (virt_base + 0x300) as *mut u32;
                    for step in 0..2u8 {
                        for _ in 0..65_536u32 {
                            if (core::ptr::read_volatile(icr_lo_ptr) & LAPIC_ICR_DELIVERY_STATUS)
                                == 0
                            {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                        if step == 0 {
                            core::ptr::write_volatile(
                                (virt_base + 0x310) as *mut u32,
                                target_apic_id << 24,
                            );
                            core::ptr::write_volatile(icr_lo_ptr, icr_lo);
                        }
                    }
                }
            }
        }
    }
}

// ── Consolidated Submodule: `ioapic` ─────────────────────────────────────
/// IOAPIC redirection entry encoder & default-masked MMIO programmer (`apic` unsafe budget).
pub mod ioapic {
    use os_abi::error::KernelErrorCode;

    pub const IOAPIC_REDIR_MASKED: u64 = 1 << 16;
    /// Standard x86_64 LAPIC physical MSI target window (Intel SDM Vol. 3 §10.11).
    pub const X86_MSI_ADDR_BASE: u64 = super::super::lapic::LAPIC_DEFAULT_PHYS_BASE;

    /// Pure host-testable x86_64 edge-triggered Fixed-delivery PCIe MSI/MSI-X `(msg_addr, msg_data)` encoder.
    pub const fn encode_x86_msi_msg(
        dest_apic_id: u8,
        vector: u8,
    ) -> Result<(u64, u32), KernelErrorCode> {
        if vector < 0x20 || vector >= 0xF0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let addr = X86_MSI_ADDR_BASE | ((dest_apic_id as u64) << 12);
        let data = vector as u32;
        Ok((addr, data))
    }

    /// Pure host-testable 64-bit IOAPIC Redirection Table Entry (RTE) encoder.
    pub const fn encode_ioapic_redir(
        vector: u8,
        dest_apic_id: u8,
        masked: bool,
    ) -> Result<u64, KernelErrorCode> {
        if vector < 0x20 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut rte = (vector as u64) | ((dest_apic_id as u64) << 56);
        if masked {
            rte |= IOAPIC_REDIR_MASKED;
        }
        Ok(rte)
    }

    /// Program one IOAPIC IRQ redirection entry (`0..24`, edge-triggered physical destination).
    ///
    /// # Safety
    /// Caller guarantees `ioapic_virt_base` is a valid HHDM-mapped IOAPIC MMIO page at CPL0 and
    /// IDT `vector` is installed before unmasking (`masked == false`).
    // ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
    #[allow(clippy::unnecessary_safety_comment)]
    // SAFETY: Caller passes validated HHDM IOAPIC MMIO base and installed IDT vector at CPL0.
    pub unsafe fn ioapic_route_irq(
        ioapic_virt_base: u64,
        irq: u16,
        vector: u8,
        dest_apic_id: u8,
        masked: bool,
    ) -> Result<(), KernelErrorCode> {
        if irq >= 24 {
            return Err(KernelErrorCode::InvalidField);
        }
        if ioapic_virt_base == 0 || !ioapic_virt_base.is_multiple_of(16) {
            return Err(KernelErrorCode::UnsupportedArch);
        }
        let rte = encode_ioapic_redir(vector, dest_apic_id, masked)?;
        let reg_win = ioapic_virt_base
            .checked_add(0x10)
            .ok_or(KernelErrorCode::InvalidField)?;
        let reg_lo = u32::from(irq) * 2 + 0x10;
        // SAFETY: Caller guarantees valid HHDM IOAPIC MMIO window; writes high dword before unmasking low dword.
        unsafe {
            core::ptr::write_volatile(ioapic_virt_base as *mut u32, reg_lo + 1);
            core::ptr::write_volatile(reg_win as *mut u32, (rte >> 32) as u32);
            core::ptr::write_volatile(ioapic_virt_base as *mut u32, reg_lo);
            core::ptr::write_volatile(reg_win as *mut u32, rte as u32);
        }
        Ok(())
    }

    /// Mask a single IOAPIC IRQ line via its HHDM-mapped MMIO window (`reg_sel`/`reg_win`).
    ///
    /// # Safety
    /// Caller guarantees `ioapic_virt_base` is a valid HHDM-mapped IOAPIC MMIO page at CPL0.
    pub unsafe fn ioapic_mask_irq(ioapic_virt_base: u64, irq: u16) -> Result<(), KernelErrorCode> {
        if irq >= 24 {
            return Err(KernelErrorCode::InvalidField);
        }
        if ioapic_virt_base == 0 || !ioapic_virt_base.is_multiple_of(16) {
            return Err(KernelErrorCode::UnsupportedArch);
        }
        let reg_win = ioapic_virt_base
            .checked_add(0x10)
            .ok_or(KernelErrorCode::InvalidField)?;
        let entry = u32::from(irq) * 2 + 0x10;
        // SAFETY: Caller guarantees valid HHDM-mapped IOAPIC MMIO window; sets mask bit 16.
        unsafe {
            core::ptr::write_volatile(ioapic_virt_base as *mut u32, entry);
            let low = core::ptr::read_volatile(reg_win as *const u32);
            core::ptr::write_volatile(reg_win as *mut u32, low | (1 << 16));
        }
        Ok(())
    }
}

// ── Consolidated Submodule: `pic8259` ─────────────────────────────────────
/// Legacy dual-8259 PIC remap & permanent mask (`apic` unsafe budget).
pub mod pic8259 {
    #[cfg(target_os = "none")]
    use crate::cpu::msr::{
        X86_PORT_PIC1_CMD, X86_PORT_PIC1_DATA, X86_PORT_PIC2_CMD, X86_PORT_PIC2_DATA,
    };

    /// Remap master/slave 8259 PIC to vectors `0x20`/`0x28` and mask all 16 IRQ lines (`0xFF`)
    /// so legacy spurious interrupts can never collide with x86_64 CPU exceptions `0x00..=0x1F`.
    ///
    /// # Safety
    /// Must execute at CPL0 during early x86_64 platform initialization before enabling interrupts.
    #[cold]
    #[cfg(target_os = "none")]
    pub unsafe fn remap_and_disable_8259_pic() {
        // SAFETY: Standard IBM PC/AT 8259A ICW1..ICW4 sequence + OCW1 full mask (`0xFF`) at CPL0.
        unsafe {
            core::arch::asm!(
                "mov al, 0x11",
                "out {p1c}, al",
                "out {p2c}, al",
                "mov al, 0x20",
                "out {p1d}, al",
                "mov al, 0x28",
                "out {p2d}, al",
                "mov al, 0x04",
                "out {p1d}, al",
                "mov al, 0x02",
                "out {p2d}, al",
                "mov al, 0x01",
                "out {p1d}, al",
                "out {p2d}, al",
                "mov al, 0xFF",
                "out {p1d}, al",
                "out {p2d}, al",
                p1c = const X86_PORT_PIC1_CMD,
                p1d = const X86_PORT_PIC1_DATA,
                p2c = const X86_PORT_PIC2_CMD,
                p2d = const X86_PORT_PIC2_DATA,
                out("al") _,
                options(nomem, nostack)
            );
        }
    }
}

// ── Consolidated Submodule: `smp_boot` ─────────────────────────────────────
/// Pure-safe dynamic `< 1 MiB` x86_64 AP trampoline page selector & Real->Protected->Long Mode
/// image builder (`0` `unsafe` blocks, zero hardcoded `0x8000` addresses, strict W^X compatible).
pub mod smp_boot {
    use os_abi::boot::MemoryMapEntry;
    use os_abi::constants::{
        ABI_PAGE_BYTES_U64, BOOT_AP_TRAMPOLINE_FALLBACK_PHYS, BOOT_AP_TRAMPOLINE_PREF_PHYS,
        BOOT_LOW_MEM_TRAMPOLINE_LIMIT, KERN_HIGHER_HALF_MIN, KERN_MEM_TYPE_USABLE,
    };
    use os_abi::error::KernelErrorCode;

    /// Page-local offset of the 6-byte Real Mode GDTR (`limit: u16`, `base: u32`).
    pub const AP_TRAMP_OFF_GDTR: usize = 0x0100;
    /// Page-local offset of the temporary 4-entry GDT (Null, 32-bit Code, Data, 64-bit Code).
    pub const AP_TRAMP_OFF_GDT: usize = 0x0110;
    /// Page-local offset of the read-only `ApBootParams` block (`cr3`, `stack_top`, `entry_rip`, `cpu_id`).
    pub const AP_TRAMP_OFF_PARAMS: usize = 0x0140;

    const TRAMP_LOW_PREFERRED_MIN: u64 = BOOT_AP_TRAMPOLINE_PREF_PHYS;
    const TRAMP_LOW_FALLBACK_MIN: u64 = BOOT_AP_TRAMPOLINE_FALLBACK_PHYS;
    const TRAMP_LOW_MAX_EXCL: u64 = BOOT_LOW_MEM_TRAMPOLINE_LIMIT;
    const HIGHER_HALF_MIN: u64 = KERN_HIGHER_HALF_MIN;

    /// Dynamically pick a free 4 KiB physical page strictly below `1 MiB` from validated UEFI
    /// `MemoryMapEntry` entries (prefers `[0x10000, 0x90000)`, falls back to `[0x8000, 0x10000)`).
    #[cold]
    #[must_use]
    pub fn select_ap_trampoline_page(entries: &[MemoryMapEntry]) -> Option<u64> {
        let mut fallback: Option<u64> = None;
        for entry in entries {
            if entry.validate().is_err() || entry.mem_type != KERN_MEM_TYPE_USABLE {
                continue;
            }
            let Some(raw_end) = entry.base_phys.checked_add(entry.len_bytes) else {
                continue;
            };
            let end = raw_end.min(TRAMP_LOW_MAX_EXCL) & !(ABI_PAGE_BYTES_U64 - 1);
            let pref_start = (entry
                .base_phys
                .max(TRAMP_LOW_PREFERRED_MIN)
                .saturating_add(ABI_PAGE_BYTES_U64 - 1))
                & !(ABI_PAGE_BYTES_U64 - 1);
            if end >= pref_start.saturating_add(ABI_PAGE_BYTES_U64) {
                return Some(pref_start);
            }
            if fallback.is_none() {
                let fb_start = (entry
                    .base_phys
                    .max(TRAMP_LOW_FALLBACK_MIN)
                    .saturating_add(ABI_PAGE_BYTES_U64 - 1))
                    & !(ABI_PAGE_BYTES_U64 - 1);
                if end >= fb_start.saturating_add(ABI_PAGE_BYTES_U64) {
                    fallback = Some(fb_start);
                }
            }
        }
        fallback
    }

    #[rustfmt::skip]
    const RM_STUB: [u8; 32] = [
        0xFA, 0xFC, 0x8C, 0xC8, 0x8E, 0xD8, 0x8E, 0xC0,
        0x8E, 0xD0, 0x66, 0x0F, 0x01, 0x16, 0x00, 0x01,
        0x0F, 0x20, 0xC0, 0x0C, 0x01, 0x0F, 0x22, 0xC0,
        0x66, 0xEA, 0, 0, 0, 0, 0x08, 0x00,
    ];

    #[rustfmt::skip]
    const PM_STUB: [u8; 59] = [
        0x66, 0xB8, 0x10, 0x00, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0,
        0x0F, 0x20, 0xE0, 0x83, 0xC8, 0x20, 0x0F, 0x22, 0xE0, 0xA1,
        0, 0, 0, 0,
        0x0F, 0x22, 0xD8, 0xB9, 0x80, 0x00, 0x00, 0xC0, 0x0F, 0x32,
        0x0D, 0x00, 0x09, 0x00, 0x00, 0x0F, 0x30, 0x0F, 0x20, 0xC0,
        0x0D, 0x00, 0x00, 0x01, 0x80, 0x0F, 0x22, 0xC0, 0xEA,
        0, 0, 0, 0, 0x18, 0x00,
    ];

    #[rustfmt::skip]
    const LM_STUB: [u8; 43] = [
        0x66, 0xB8, 0x10, 0x00, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0,
        0x31, 0xC0, 0x8E, 0xE0, 0x8E, 0xE8, 0x48, 0xBB,
        0, 0, 0, 0, 0, 0, 0, 0,
        0x48, 0x8B, 0x63, 0x08, 0x8B, 0x7B, 0x18, 0x48, 0x8B, 0x43, 0x10,
        0xFF, 0xD0, 0xFA, 0xF4, 0xEB, 0xFC,
    ];

    const TEMP_GDT: [u64; 4] = [
        0x0000_0000_0000_0000,
        0x00CF_9A00_0000_FFFF,
        0x00CF_9200_0000_FFFF,
        0x00AF_9A00_0000_FFFF,
    ];

    const TRAMP_TEMPLATE: [u8; 0x130] = {
        let mut buf = [0u8; 0x130];
        let mut i = 0;
        while i < RM_STUB.len() {
            buf[i] = RM_STUB[i];
            i += 1;
        }
        i = 0;
        while i < PM_STUB.len() {
            buf[0x40 + i] = PM_STUB[i];
            i += 1;
        }
        i = 0;
        while i < LM_STUB.len() {
            buf[0x90 + i] = LM_STUB[i];
            i += 1;
        }
        buf[AP_TRAMP_OFF_GDTR] = 31;
        i = 0;
        while i < 4 {
            let bytes = TEMP_GDT[i].to_le_bytes();
            let mut j = 0;
            while j < 8 {
                buf[AP_TRAMP_OFF_GDT + i * 8 + j] = bytes[j];
                j += 1;
            }
            i += 1;
        }
        buf
    };

    /// Emit a position-linked 16-bit Real -> 32-bit Protected -> 64-bit Long Mode AP trampoline into
    /// `out_page` for physical page `tramp_phys < 1 MiB` and return the SIPI `vector_page` byte.
    #[cold]
    pub fn build_ap_trampoline_page(
        tramp_phys: u64,
        cr3_phys: u64,
        stack_top: u64,
        entry_rip: u64,
        cpu_id: u32,
        out_page: &mut [u8; 4096],
    ) -> Result<u8, KernelErrorCode> {
        const _: () = assert!((HIGHER_HALF_MIN >> 47) == 0x1_FFFF);
        if !(0x1000..0x0010_0000).contains(&tramp_phys)
            || cr3_phys == 0
            || (cr3_phys >> 32) != 0
            || ((tramp_phys | cr3_phys) & (ABI_PAGE_BYTES_U64 - 1)) != 0
            || ((stack_top & entry_rip) >> 47) != 0x1_FFFF
            || (stack_top & 0xF) != 0
        {
            return Err(KernelErrorCode::InvalidField);
        }

        out_page.fill(0);
        out_page[..TRAMP_TEMPLATE.len()].copy_from_slice(&TRAMP_TEMPLATE);
        let b = tramp_phys as u32;
        let params = u64::from(b + (AP_TRAMP_OFF_PARAMS as u32));
        static PATCH_U32: [(u16, u16); 4] = [
            (0x001A, 0x0040),
            (0x0054, AP_TRAMP_OFF_PARAMS as u16),
            (0x0075, 0x0090),
            (AP_TRAMP_OFF_GDTR as u16 + 2, AP_TRAMP_OFF_GDT as u16),
        ];
        for &(off, add) in &PATCH_U32 {
            let o = usize::from(off);
            if let Some(dst) = out_page.get_mut(o..o + 4) {
                dst.copy_from_slice(&(b + u32::from(add)).to_le_bytes());
            }
        }
        let u64_vals = [params, cr3_phys, stack_top, entry_rip, u64::from(cpu_id)];
        static PATCH_U64: [u16; 5] = [
            0x00A2,
            AP_TRAMP_OFF_PARAMS as u16,
            (AP_TRAMP_OFF_PARAMS + 8) as u16,
            (AP_TRAMP_OFF_PARAMS + 16) as u16,
            (AP_TRAMP_OFF_PARAMS + 24) as u16,
        ];
        let mut i = 0usize;
        while i < 5 {
            let o = usize::from(PATCH_U64[i]);
            if let Some(dst) = out_page.get_mut(o..o + 8) {
                dst.copy_from_slice(&u64_vals[i].to_le_bytes());
            }
            i += 1;
        }
        Ok((tramp_phys >> 12) as u8)
    }
}
