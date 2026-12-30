//! IP Helper interface counters. No endpoint, address or adapter names leave this module.
use std::io;
use std::ptr::NonNull;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2, MIB_IF_TABLE2,
};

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

pub(crate) fn read_traffic() -> io::Result<maint_core::NetworkTrafficCounters> {
    let mut ptr = std::ptr::null_mut();
    // SAFETY: the out parameter points to a writable pointer slot. Only consume it on success.
    let code = unsafe { GetIfTable2(&mut ptr) };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let table = InterfaceTable(
        NonNull::new(ptr).ok_or_else(|| io::Error::other("missing interface table"))?,
    );
    let mut totals = maint_core::NetworkTrafficCounters::default();
    for row in table.rows()? {
        if row.Type != IF_TYPE_SOFTWARE_LOOPBACK {
            totals = totals
                .checked_add_interface(row.InOctets, row.OutOctets)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "interface octets overflow")
                })?;
        }
    }
    Ok(totals)
}
