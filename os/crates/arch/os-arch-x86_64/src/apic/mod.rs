//! x86_64 interrupt controller primitives: legacy 8259 PIC mask, x2APIC/xAPIC, TSC-Deadline, IOAPIC.

pub mod ioapic;
pub mod lapic;
pub mod pic8259;
pub mod smp_boot;

pub use ioapic::{IOAPIC_REDIR_MASKED, encode_ioapic_redir, ioapic_mask_irq};
pub use lapic::{
    LAPIC_DEFAULT_PHYS_BASE, LAPIC_DIVIDE_BY_16, LAPIC_LVT_MASKED, LAPIC_LVT_TIMER_PERIODIC,
    LAPIC_LVT_TIMER_TSC_DEADLINE, LAPIC_SPURIOUS_VECTOR, LAPIC_SVR_SW_ENABLE, LAPIC_TIMER_VECTOR,
    LAPIC_TLB_SHOOTDOWN_VECTOR, LapicIpiKind, LapicTimerConfig, LocalApic, LocalApicMode,
};
#[cfg(target_os = "none")]
pub use pic8259::remap_and_disable_8259_pic;
pub use smp_boot::{
    AP_TRAMP_OFF_GDT, AP_TRAMP_OFF_GDTR, AP_TRAMP_OFF_PARAMS, build_ap_trampoline_page,
    select_ap_trampoline_page,
};
