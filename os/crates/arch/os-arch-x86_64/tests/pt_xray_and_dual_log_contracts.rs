//! Track T5 contract tests: 4-level read-only page-table X-Ray fault localization
//! (`X86PageTableInspector` + `PageTableFaultSnapshot` + `classify_pt_fault`) and dual-tier
//! system logging (`DualTierSystemLog`: sticky deduplicated anomalies + natural normal eviction).

use os_abi::ports::{EventLogSinkPort, LogSeverity, PageTableInspectorPort};
use os_abi::pt_xray::{PageTableFaultSnapshot, VmaFaultVerdict, classify_pt_fault};
use os_abi::sys_log::DualTierSystemLog;
use os_arch_x86_64::acpi::PhysMemReader;
use os_arch_x86_64::mm::pt_xray::X86PageTableInspector;
use os_arch_x86_64::paging::{PTE_NX, PTE_PRESENT, PTE_USER, PTE_WRITE};

struct FlatPhysMem {
    mem: Vec<u8>,
}

impl FlatPhysMem {
    fn new(pages: usize) -> Self {
        Self {
            mem: vec![0u8; pages * 4096],
        }
    }

    fn write_u64(&mut self, phys: u64, val: u64) {
        let off = phys as usize;
        self.mem[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }
}

impl PhysMemReader for FlatPhysMem {
    fn read_bytes(&self, phys: u64, dst: &mut [u8]) -> bool {
        let off = phys as usize;
        let Some(end) = off.checked_add(dst.len()) else {
            return false;
        };
        if end > self.mem.len() {
            return false;
        }
        dst.copy_from_slice(&self.mem[off..end]);
        true
    }
}

#[test]
fn pt_xray_walks_4_levels_and_pinpoints_ro_wx_and_unmapped_faults() {
    let mut mem = FlatPhysMem::new(8);
    let pml4 = 0x1000u64;
    let pdpt = 0x2000u64;
    let pd = 0x3000u64;
    let pt = 0x4000u64;

    // Map user VA 0x0000_0080_0000_0000 -> frame 0x5000 as RO+NX+USER (index: pml4=1, pdpt=0, pd=0, pt=0)
    // Map user VA 0x0000_0080_0000_1000 -> unmapped (pt=1 == 0)
    // Map kernel VA 0x0000_0080_0000_2000 -> frame 0x6000 without PTE_USER (pt=2)
    mem.write_u64(pml4 + 8, pdpt | PTE_PRESENT | PTE_WRITE | PTE_USER);
    mem.write_u64(pdpt, pd | PTE_PRESENT | PTE_WRITE | PTE_USER);
    mem.write_u64(pd, pt | PTE_PRESENT | PTE_WRITE | PTE_USER);
    mem.write_u64(pt, 0x5000 | PTE_PRESENT | PTE_USER | PTE_NX);
    mem.write_u64(pt + 16, 0x6000 | PTE_PRESENT | PTE_WRITE);

    let inspector = X86PageTableInspector::new(&mem);

    // 1. CPL3 write to RO+NX user page -> WriteOnReadOnly
    let va_ro = 0x0000_0080_0000_0000u64;
    let w_ro = inspector.inspect_translation(pml4, va_ro);
    assert_eq!(w_ro.stop_level, 1);
    assert_eq!(w_ro.leaf_present, 1);
    assert_eq!(w_ro.leaf_writable, 0);
    assert_eq!(w_ro.leaf_user, 1);
    assert_eq!(w_ro.leaf_no_exec, 1);
    let pf_user_write_present = 1 | 2 | 4;
    assert_eq!(
        classify_pt_fault(pf_user_write_present, &w_ro),
        VmaFaultVerdict::WriteOnReadOnly
    );

    // 2. CPL3 instruction fetch on NX page -> WxViolation
    let pf_user_exec_present = 1 | 4 | 16;
    assert_eq!(
        classify_pt_fault(pf_user_exec_present, &w_ro),
        VmaFaultVerdict::WxViolation
    );

    // 3. Unmapped leaf -> NotMapped
    let va_unmapped = 0x0000_0080_0000_1000u64;
    let w_un = inspector.inspect_translation(pml4, va_unmapped);
    assert_eq!(w_un.leaf_present, 0);
    assert_eq!(classify_pt_fault(4, &w_un), VmaFaultVerdict::NotMapped);

    // 4. CPL3 access to supervisor page (PTE_USER=0) -> UserKernelCross
    let va_kern = 0x0000_0080_0000_2000u64;
    let w_k = inspector.inspect_translation(pml4, va_kern);
    assert_eq!(w_k.leaf_user, 0);
    assert_eq!(
        classify_pt_fault(1 | 4, &w_k),
        VmaFaultVerdict::UserKernelCross
    );

    // 5. Seal 128 B PageTableFaultSnapshot with CRC32C verification
    let snap = PageTableFaultSnapshot {
        pid: 2,
        domain_id: 2,
        asid: 2,
        cpu_id: 0,
        pf_error_code: pf_user_write_present,
        seq: 1,
        vma_verdict: VmaFaultVerdict::WriteOnReadOnly as u8,
        bt_count: 2,
        fault_va: va_ro,
        fault_rip: 0x80_0040_1234,
        root_table_phys: pml4,
        backtrace_rip: [0x80_0040_1234, 0x80_0040_0100, 0, 0],
        fault_rsp: 0x80_0060_BFF0,
        ..PageTableFaultSnapshot::EMPTY
    }
    .with_walk(w_ro)
    .seal();
    assert!(snap.is_valid());
}

#[test]
fn dual_tier_log_retains_deduplicated_anomalies_and_evicts_normal_logs() {
    let mut log: DualTierSystemLog<16, 8> = DualTierSystemLog::new_zero();

    // Emit 2 distinct anomalies (one repeated 50x to simulate an interrupt/fault storm)
    log.record_event(
        LogSeverity::Error,
        3,
        49,
        0xDEAD_0001,
        2,
        0x80_0000_0000,
        10,
    );
    for t in 11u64..61 {
        log.record_event(LogSeverity::Error, 3, 49, 0xDEAD_0001, 2, 0x80_0000_0000, t);
    }
    log.record_event(LogSeverity::Critical, 7, 34, 0xBAD0_0002, 4, 0x1000, 65);

    // Flood 500 normal Info logs — they must naturally roll over without touching AnomalyVault!
    for t in 100u64..600 {
        log.record_event(LogSeverity::Info, 1, 0, t as u32, 1, 0, t);
    }

    let st = log.stats();
    assert_eq!(st.total_normal_logged, 500);
    assert_eq!(st.evicted_normal_rollover, 500 - 16);
    assert_eq!(st.active_normal_count, 16);
    assert_eq!(st.active_anomaly_count, 2);
    assert_eq!(st.deduplicated_anomalies, 50);

    // TTL expiration naturally clears old normal logs while leaving both anomalies 100% intact
    let expired = log.expire_normal_before(595);
    assert_eq!(expired, 11);
    assert_eq!(log.stats().active_normal_count, 5);
    assert_eq!(log.anomalies().len(), 2);
    assert_eq!(log.anomalies()[0].repeat_count, 51);
    assert!(log.anomalies()[0].is_valid());
    assert!(log.anomalies()[1].is_valid());

    // Flushing marks anomalies persisted without deleting them from audit history
    assert_eq!(log.mark_anomalies_flushed(), 2);
    assert_eq!(log.stats().pending_flush_anomalies, 0);
}
