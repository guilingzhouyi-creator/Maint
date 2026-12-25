//! Wave D0 contract tests for `ClientPortalTable`: strict multi-client portal isolation,
//! anti-aliasing, event/expose-damage coalescing, and zero-leak removal.

use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_tcb::ipc::{
    CLIENT_EVENT_CONFIG_SYNC, CLIENT_EVENT_EXPOSE_DAMAGE, CLIENT_EVENT_TOGGLE_QUICK_MENU,
    ClientPortalEntry, ClientPortalTable,
};

fn make_entry(pid: u16, slot: u16, va: u64) -> ClientPortalEntry {
    ClientPortalEntry {
        portal_hhdm_va: va,
        portal_phys_base: va & 0xFFFF_FFFF,
        surface_offset: 65_536,
        surface_bytes: 327_680,
        fb_stride_pixels: 1280,
        input_ring_offset: 8_192,
        generation: 1,
        owner_pid: pid,
        slot_idx: slot,
        input_ring_slots: 64,
        ..ClientPortalEntry::EMPTY
    }
}

#[test]
fn client_portal_table_enforces_isolation_and_event_coalescing() {
    let mut table: ClientPortalTable<4> = ClientPortalTable::new_zero();
    assert_eq!(table.active_count(), 0);

    // Register isolated desktop (PID 2) and console (PID 3) portals
    assert!(
        table
            .register(make_entry(2, 1, 0xFFFF_8000_0100_0000))
            .is_ok()
    );
    assert!(
        table
            .register(make_entry(3, 2, 0xFFFF_8000_0200_0000))
            .is_ok()
    );
    assert_eq!(table.active_count(), 2);

    // Reject VA aliasing between two clients!
    assert_eq!(
        table.register(make_entry(4, 3, 0xFFFF_8000_0100_0000)),
        Err(KernelErrorCode::PermissionDenied)
    );
    // Reject duplicate PID or slot
    assert_eq!(
        table.register(make_entry(2, 3, 0xFFFF_8000_0300_0000)),
        Err(KernelErrorCode::ProviderConflict)
    );

    // Queue expose damage + config sync for Desktop (PID 2) and verify union coalescing
    assert!(table.notify_client_event(
        2,
        CLIENT_EVENT_EXPOSE_DAMAGE,
        Some(DirtyRect {
            x: 100,
            y: 100,
            width: 200,
            height: 100
        })
    ));
    assert!(table.notify_client_event(
        2,
        CLIENT_EVENT_CONFIG_SYNC | CLIENT_EVENT_TOGGLE_QUICK_MENU,
        Some(DirtyRect {
            x: 250,
            y: 150,
            width: 100,
            height: 100
        })
    ));
    let (ev, dmg) = table.take_client_events(2);
    assert_eq!(
        ev,
        CLIENT_EVENT_EXPOSE_DAMAGE | CLIENT_EVENT_CONFIG_SYNC | CLIENT_EVENT_TOGGLE_QUICK_MENU
    );
    assert_eq!(
        dmg,
        DirtyRect {
            x: 100,
            y: 100,
            width: 250,
            height: 150
        }
    );
    assert_eq!(table.take_client_events(2), (0, DirtyRect::default()));

    // Remove Console (PID 3) -> Desktop (PID 2) untouched
    assert!(table.remove_by_pid(3).is_some());
    assert!(table.find_by_pid(3).is_none());
    assert!(table.find_by_pid(2).is_some());
    assert_eq!(table.active_count(), 1);
}
