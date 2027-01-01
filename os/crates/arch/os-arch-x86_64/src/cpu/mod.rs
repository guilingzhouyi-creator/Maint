//! x86_64 CPU privilege boundary primitives: GDT/TSS/IST, 256-entry IDT, PerCpu GSBASE & SYSCALL/SYSRET.

pub use msr::clock;
pub use msr::fast_hw;
pub use msr::idt;
pub use syscall::features;
pub use syscall::gdt_tss;
pub mod msr;
pub use syscall::security;
pub mod syscall;
pub use msr::topology;

#[cfg(target_os = "none")]
pub use crate::context::write_cr3_with_pcid;
pub use clock::{
    CpuClockInfo, DEFAULT_FALLBACK_APIC_BUS_KHZ, DEFAULT_FALLBACK_TSC_KHZ, LAPIC_TIMER_DIVISOR_16,
    TimerQuantumConfig,
};
pub use fast_hw::{
    adaptive_spin_wait, is_valid_fsgs_base, read_current_cpu_id_hw, read_fs_base_hw,
    read_gs_base_hw, umonitor_umwait_hw, write_fs_base_hw, write_gs_base_hw,
};
pub use features::CpuFeatures;
pub use gdt_tss::{
    GdtTable, IST_DOUBLE_FAULT, IST_MACHINE_CHECK, IST_NMI, KERNEL_CS_SEL, KERNEL_DS_SEL, TSS_SEL,
    Tss64, USER_CS_SEL, USER_DS_SEL,
};
pub use idt::{IdtEntry64, IdtTable256, fault_vector_to_error_code};
pub use msr::{
    X86_APIC_BASE_GLOBAL_ENABLE, X86_APIC_BASE_X2APIC_ENABLE, X86_CR0_WP, X86_CR4_OSFXSR,
    X86_CR4_OSXMMEXCPT, X86_CR4_OSXSAVE, X86_CR4_PCIDE, X86_CR4_SMAP, X86_CR4_SMEP, X86_CR4_UMIP,
    X86_EFER_NXE, X86_EFER_SCE, X86_MSR_IA32_APIC_BASE, X86_MSR_IA32_EFER, X86_MSR_IA32_FMASK,
    X86_MSR_IA32_FS_BASE, X86_MSR_IA32_GS_BASE, X86_MSR_IA32_KERNEL_GS_BASE, X86_MSR_IA32_LSTAR,
    X86_MSR_IA32_PAT, X86_MSR_IA32_STAR, X86_MSR_IA32_TSC_DEADLINE, X86_MSR_X2APIC_BASE,
    X86_MSR_X2APIC_EOI, X86_MSR_X2APIC_ICR, X86_MSR_X2APIC_ID, X86_MSR_X2APIC_LVT_TIMER,
    X86_MSR_X2APIC_SVR, X86_MSR_X2APIC_TIMER_DIV, X86_MSR_X2APIC_TIMER_INIT, X86_PAT_VALUE_WC_PA1,
    X86_PORT_PIC1_CMD, X86_PORT_PIC1_DATA, X86_PORT_PIC2_CMD, X86_PORT_PIC2_DATA,
    X86_PORT_PS2_DATA, X86_PORT_PS2_STATUS, X86_XCR0_AVX, X86_XCR0_X87_SSE,
};
#[cfg(target_os = "none")]
pub use security::enable_cpu_security_and_pat;
pub use security::{CpuSecurityReport, compute_cr4_security_bits, compute_xcr0_user_mask};
pub use syscall::{
    IA32_EFER, IA32_FMASK, IA32_KERNEL_GS_BASE, IA32_LSTAR, IA32_STAR, PerCpuArea, SyscallMsrConfig,
};
pub use topology::{
    CPUID_CORE_TYPE_E_CORE, CPUID_CORE_TYPE_LPE_CORE, CPUID_CORE_TYPE_P_CORE, CpuLeafSample,
    build_hybrid_topology_from_samples, classify_core_type, detect_current_topology_single_cpu,
    probe_current_cpu_leaf, summarize_hw_topology,
};
