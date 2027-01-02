//! x86_64 interrupt controller primitives: legacy 8259 PIC mask, x2APIC/xAPIC, TSC-Deadline, IOAPIC.

pub use lapic::ioapic;
pub mod lapic;
pub use lapic::pic8259;
pub use lapic::smp_boot;

pub use ioapic::{
    IOAPIC_REDIR_MASKED, X86_MSI_ADDR_BASE, encode_ioapic_redir, encode_x86_msi_msg,
    ioapic_mask_irq, ioapic_route_irq,
};
pub use lapic::{
    LAPIC_DEFAULT_PHYS_BASE, LAPIC_DIVIDE_BY_16, LAPIC_IRQ_COM1_VECTOR, LAPIC_IRQ_PS2_VECTOR,
    LAPIC_LVT_MASKED, LAPIC_LVT_TIMER_PERIODIC, LAPIC_LVT_TIMER_TSC_DEADLINE, LAPIC_MSI_BLK_VECTOR,
    LAPIC_MSI_GPU_VECTOR, LAPIC_MSI_INPUT_VECTOR, LAPIC_SMP_WAKEUP_VECTOR, LAPIC_SPURIOUS_VECTOR,
    LAPIC_SVR_SW_ENABLE, LAPIC_TIMER_VECTOR, LAPIC_TLB_SHOOTDOWN_VECTOR, LapicIpiKind,
    LapicTimerConfig, LocalApic, LocalApicMode,
};
#[cfg(target_os = "none")]
pub use pic8259::remap_and_disable_8259_pic;
pub use smp_boot::{
    AP_TRAMP_OFF_GDT, AP_TRAMP_OFF_GDTR, AP_TRAMP_OFF_PARAMS, build_ap_trampoline_page,
    select_ap_trampoline_page,
};
