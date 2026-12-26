//! Regression contracts for `SUBSYSTEM_CONTRACTS.md §2.7`:
//! proves `DiskMediaState` strictly forbids implicit `format_fresh` and blocks all writes to
//! `Detached`, `BlankUninitialized`, `ForeignPool`, and `CorruptOrIoError` disks.

use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_HAS_GOP, ConsoleShmPortalHeader,
};
use os_abi::constants::{
    ABI_PAGE_BYTES, KERN_CAP_RIGHT_ALL, KERN_CONSOLE_SHM_IDL_BUF_BYTES,
    KERN_CONSOLE_SHM_IDL_REP_OFF, KERN_CONSOLE_SHM_IDL_REQ_OFF, KERN_CONSOLE_SHM_INPUT_RING_OFF,
    KERN_CONSOLE_SHM_INPUT_SLOTS, KERN_CONSOLE_SHM_SURFACE_OFF, KERN_USER_CONSOLE_SHM_VA,
    UI_PIXEL_FMT_BGRX8888,
};
use os_sysd_bin::storage::blk_transport::{DiskMediaState, put_blk_object};
use os_sysd_bin::storage::state::SysdStorageState;
use os_user_rt::Ring1PortalView;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Page4K([u8; ABI_PAGE_BYTES]);

fn build_test_portal_buf() -> (Vec<Page4K>, u64) {
    let total = (KERN_CONSOLE_SHM_SURFACE_OFF as usize) + 64 * 64 * 4;
    let pages = total.div_ceil(ABI_PAGE_BYTES);
    let mut shm = vec![Page4K([0u8; ABI_PAGE_BYTES]); pages];
    let base_va = shm[0].0.as_mut_ptr() as u64;
    let hdr = ConsoleShmPortalHeader {
        magic: 0,
        abi_version: 0,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        fb_width: 64,
        fb_height: 64,
        fb_stride_pixels: 64,
        boot_mode_flags: CONSOLE_PORTAL_FLAG_HAS_GOP | CONSOLE_PORTAL_FLAG_BAND_STAGING,
        input_ring_offset: KERN_CONSOLE_SHM_INPUT_RING_OFF,
        input_ring_slots: KERN_CONSOLE_SHM_INPUT_SLOTS,
        theme_preset_id: ConsoleThemePreset::SlateDark as u16,
        idl_req_offset: KERN_CONSOLE_SHM_IDL_REQ_OFF,
        idl_rep_offset: KERN_CONSOLE_SHM_IDL_REP_OFF,
        idl_buf_bytes: KERN_CONSOLE_SHM_IDL_BUF_BYTES,
        surface_offset: KERN_CONSOLE_SHM_SURFACE_OFF,
        surface_bytes: 64 * 64 * 4,
        total_shm_bytes: KERN_CONSOLE_SHM_SURFACE_OFF + 64 * 64 * 4,
        surface_cap_slot: 1,
        surface_cap_gen: 1,
        input_cap_slot: 2,
        input_cap_gen: 1,
        idl_cap_slot: 3,
        idl_cap_gen: 1,
        portal_user_va: KERN_USER_CONSOLE_SHM_VA,
        portal_phys_base: 0x0040_0000,
        boot_tick: 1,
        session_id: 1,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        session_entropy_lo: 1,
        session_entropy_hi: 2,
        principal_kind: 0,
        session_max_tier: 2,
        session_realm: 2,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    // SAFETY: `shm[0]` is 4 KiB-aligned owned memory large enough for `ConsoleShmPortalHeader`.
    unsafe { core::ptr::write(base_va as *mut ConsoleShmPortalHeader, hdr) };
    (shm, base_va)
}

#[test]
fn non_recovered_disk_media_states_reject_writes_with_zero_implicit_format() {
    let (_backing, portal_va) = build_test_portal_buf();
    let portal_res = Ring1PortalView::from_user_va(portal_va);
    assert!(portal_res.is_ok());
    let Ok(mut portal) = portal_res else {
        return;
    };

    for state in [
        DiskMediaState::Detached,
        DiskMediaState::BlankUninitialized,
        DiskMediaState::ForeignPool,
        DiskMediaState::CorruptOrIoError,
    ] {
        let mut storage = Box::new(SysdStorageState::ZERO);
        storage.init_zeroed();
        storage.blk_handle.attached = true;
        storage.blk_handle.media_state = state;
        assert!(
            !put_blk_object(&mut portal, &mut storage, 0x1003, b"test-payload"),
            "media_state={state:?} MUST reject writes without formatting!"
        );
        assert!(
            !storage.blk_store.is_formatted(),
            "media_state={state:?} MUST NEVER implicitly format!"
        );
    }

    // Even if media_state claims Recovered, an unformatted store (gen_epoch == 0) MUST reject writes.
    let mut unformatted = Box::new(SysdStorageState::ZERO);
    unformatted.init_zeroed();
    unformatted.blk_handle.attached = true;
    unformatted.blk_handle.media_state = DiskMediaState::Recovered;
    assert!(!put_blk_object(
        &mut portal,
        &mut unformatted,
        0x1003,
        b"test-payload"
    ));
}
