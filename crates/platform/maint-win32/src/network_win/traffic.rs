//! IP Helper interface counters. No endpoint, address or adapter names leave this module.
use std::collections::HashMap;
use std::io;
use std::ptr::NonNull;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2, MIB_IF_TABLE2,
};

/// Bit 0 = `HardwareInterface`, Bit 1 = `FilterInterface` in `MIB_IF_ROW2.InterfaceAndOperStatusFlags`.
const IF_FLAG_HARDWARE_INTERFACE: u8 = 0x01;
const IF_FLAG_FILTER_INTERFACE: u8 = 0x02;

/// Per-interface IP Helper traffic, packet, error, and discard counters keyed by `InterfaceIndex`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Win32IfCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_drops: u64,
    pub tx_drops: u64,
    pub is_hardware: bool,
}

#[inline]
pub(crate) fn is_countable_mib_row(row_type: u32, flags_bitfield: u8) -> bool {
    row_type != IF_TYPE_SOFTWARE_LOOPBACK && (flags_bitfield & IF_FLAG_FILTER_INTERFACE) == 0
}

struct InterfaceTable(NonNull<MIB_IF_TABLE2>);

impl Drop for InterfaceTable {
    fn drop(&mut self) {
        // SAFETY: the guard exclusively owns the successful GetIfTable2 allocation.
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

impl InterfaceTable {
    fn rows(&self) -> io::Result<&[MIB_IF_ROW2]> {
        let ptr = self.0.as_ptr();
        // SAFETY: GetIfTable2 initializes the header before returning success.
        let count = unsafe { (*ptr).NumEntries } as usize;
        if count == 0 || count > isize::MAX as usize / size_of::<MIB_IF_ROW2>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid interface table length",
            ));
        }
        // SAFETY: IP Helper stores NumEntries contiguous rows at the aligned Table field.
        // The slice borrows the guard, so FreeMibTable runs only after the last access.
        Ok(unsafe {
            std::slice::from_raw_parts(
                std::ptr::addr_of!((*ptr).Table).cast::<MIB_IF_ROW2>(),
                count,
            )
        })
    }
}

fn fetch_if_table() -> io::Result<InterfaceTable> {
    let mut ptr = std::ptr::null_mut();
    // SAFETY: the out parameter points to a writable pointer slot. Only consume it on success.
    let code = unsafe { GetIfTable2(&mut ptr) };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(InterfaceTable(NonNull::new(ptr).ok_or_else(|| {
        io::Error::other("missing interface table")
    })?))
}

pub(crate) fn read_traffic() -> io::Result<maint_core::NetworkTrafficCounters> {
    let table = fetch_if_table()?;
    let mut totals = maint_core::NetworkTrafficCounters::default();
    for row in table.rows()? {
        if is_countable_mib_row(row.Type, row.InterfaceAndOperStatusFlags._bitfield) {
            totals = totals
                .checked_add_interface(row.InOctets, row.OutOctets)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "interface octets overflow")
                })?;
        }
    }
    Ok(totals)
}

pub(crate) fn read_interface_counters_by_index() -> HashMap<u32, Win32IfCounters> {
    let Ok(table) = fetch_if_table() else {
        return HashMap::new();
    };
    let Ok(rows) = table.rows() else {
        return HashMap::new();
    };
    let mut map = HashMap::with_capacity(rows.len().min(64));
    for row in rows {
        let flags = row.InterfaceAndOperStatusFlags._bitfield;
        if !is_countable_mib_row(row.Type, flags) {
            continue;
        }
        let counters = Win32IfCounters {
            rx_bytes: row.InOctets,
            tx_bytes: row.OutOctets,
            rx_packets: row.InUcastPkts.saturating_add(row.InNUcastPkts),
            tx_packets: row.OutUcastPkts.saturating_add(row.OutNUcastPkts),
            rx_errors: row.InErrors,
            tx_errors: row.OutErrors,
            rx_drops: row.InDiscards,
            tx_drops: row.OutDiscards,
            is_hardware: (flags & IF_FLAG_HARDWARE_INTERFACE) != 0,
        };
        map.entry(row.InterfaceIndex)
            .and_modify(|existing: &mut Win32IfCounters| {
                if counters.is_hardware && !existing.is_hardware {
                    *existing = counters;
                }
            })
            .or_insert(counters);
    }
    map
}
