//! Unit contract tests for Phase H ABI descriptors (`compositor_abi`, `async_abi`, `theme_abi`).

use os_abi::{
    ASYNC_SQE_FLAG_DOORBELL_COALESCE, AsyncCqeV2, AsyncEventKind, AsyncPriorityClass, AsyncSqeV2,
    CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_INTERACTIVE, ClientPaletteV2,
    CompositorLayerKind, ConsoleShmPortalHeaderV2, ConsoleThemePreset, DOMAIN_CONSOLE, DirtyRectV2,
    INIT_USER_FLAG_INTERACTIVE, InitUserProcessDescV2, KERN_CONSOLE_SHM_IDL_BUF_BYTES,
    KERN_CONSOLE_SHM_IDL_REP_OFF, KERN_CONSOLE_SHM_IDL_REQ_OFF, KERN_CONSOLE_SHM_INPUT_RING_OFF,
    KERN_CONSOLE_SHM_INPUT_SLOTS, KERN_CONSOLE_SHM_SURFACE_OFF, KERN_USER_CONSOLE_BASE_VA,
    KERN_USER_CONSOLE_SHM_VA, KERN_USER_CONSOLE_STACK_GUARD_VA, KERN_USER_CONSOLE_STACK_TOP_VA,
    KernelErrorCode, PAL_BG, PAL_CURSOR, PAL_FG, PAL_PATH_FG, PAL_PROMPT_OK,
    SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE, SurfaceLayerDescV2, UI_PIXEL_FMT_BGRX8888,
};

#[test]
fn console_shm_portal_validates_and_rejects_tamper() {
    let fb_bytes = 1024 * 768 * 4;
    let total = KERN_CONSOLE_SHM_SURFACE_OFF + fb_bytes;
    let portal = ConsoleShmPortalHeaderV2 {
        magic: 0,
        abi_version: 0,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        fb_width: 1024,
        fb_height: 768,
        fb_stride_pixels: 1024,
        boot_mode_flags: CONSOLE_PORTAL_FLAG_INTERACTIVE | CONSOLE_PORTAL_FLAG_HAS_GOP,
        input_ring_offset: KERN_CONSOLE_SHM_INPUT_RING_OFF,
        input_ring_slots: KERN_CONSOLE_SHM_INPUT_SLOTS,
        theme_preset_id: ConsoleThemePreset::SlateDark as u16,
        idl_req_offset: KERN_CONSOLE_SHM_IDL_REQ_OFF,
        idl_rep_offset: KERN_CONSOLE_SHM_IDL_REP_OFF,
        idl_buf_bytes: KERN_CONSOLE_SHM_IDL_BUF_BYTES,
        surface_offset: KERN_CONSOLE_SHM_SURFACE_OFF,
        surface_bytes: fb_bytes,
        total_shm_bytes: total,
        surface_cap_slot: 1,
        surface_cap_gen: 1,
        input_cap_slot: 2,
        input_cap_gen: 1,
        idl_cap_slot: 3,
        idl_cap_gen: 1,
        portal_user_va: KERN_USER_CONSOLE_SHM_VA,
        portal_phys_base: 0x0100_0000,
        boot_tick: 1,
        session_id: 1,
        session_rights_mask: 0x1FFF,
        session_entropy_lo: 1,
        session_entropy_hi: 2,
        principal_kind: 0,
        session_max_tier: 2,
        session_realm: 5,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    assert_eq!(portal.validate(), Ok(()));

    let mut bad_crc = portal;
    bad_crc.crc32c ^= 1;
    assert_eq!(bad_crc.validate(), Err(KernelErrorCode::InvalidCrc));

    let mut bad_surf = portal;
    bad_surf.surface_bytes = 1024;
    let bad_surf = bad_surf.seal();
    assert_eq!(bad_surf.validate(), Err(KernelErrorCode::InvalidLength));
}

#[test]
fn init_user_process_rejects_higher_half_or_zero_hash() {
    let valid = InitUserProcessDescV2 {
        magic: 0,
        abi_version: 0,
        flags: INIT_USER_FLAG_INTERACTIVE,
        entry_vaddr: KERN_USER_CONSOLE_BASE_VA,
        stack_top_vaddr: KERN_USER_CONSOLE_STACK_TOP_VA,
        stack_guard_vaddr: KERN_USER_CONSOLE_STACK_GUARD_VA,
        shm_portal_vaddr: KERN_USER_CONSOLE_SHM_VA,
        shm_portal_phys: 0x0200_0000,
        shm_total_bytes: 4 * 1024 * 1024,
        image_bytes: 40_960,
        domain_id: u32::from(DOMAIN_CONSOLE),
        reserved0: 0,
        image_sha256: [0xA5; 32],
        page_table_root_phys: 0,
        asid: 2,
        realm: 4,
        pid: 2,
        reserved1: [0; 4],
        crc32c: 0,
    }
    .seal();
    assert_eq!(valid.validate(), Ok(()));

    let mut hi = valid;
    hi.entry_vaddr = 0xFFFF_FFFF_8000_0000;
    assert_eq!(hi.seal().validate(), Err(KernelErrorCode::InvalidField));

    let mut zero_hash = valid;
    zero_hash.image_sha256 = [0u8; 32];
    assert_eq!(
        zero_hash.seal().validate(),
        Err(KernelErrorCode::InvalidField)
    );
}

#[test]
fn surface_layer_async_sqe_cqe_and_themes_validate() {
    let layer = SurfaceLayerDescV2 {
        magic: 0,
        abi_version: 0,
        z_layer: CompositorLayerKind::Layer0ClientFullscreen as u8,
        visible: 1,
        surface_id: 1,
        owner_domain_id: u32::from(DOMAIN_CONSOLE),
        clip_rect: DirtyRectV2 {
            x: 0,
            y: 0,
            width: 1024,
            height: 768,
        },
        shm_va_or_phys: KERN_USER_CONSOLE_SHM_VA,
        width: 1024,
        height: 768,
        stride_pixels: 1024,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        flags: SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
        generation: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    assert_eq!(layer.validate(), Ok(()));

    let sqe = AsyncSqeV2 {
        magic: 0,
        abi_version: 0,
        event_kind: AsyncEventKind::TIMER_ARM.0,
        domain_id: 7,
        cancel_epoch: 1,
        task_token: 42,
        target_cap_slot: 0,
        target_cap_gen: 0,
        deadline_or_arg0: 100,
        arg1: 0,
        arg2: 0,
        flags: ASYNC_SQE_FLAG_DOORBELL_COALESCE,
        priority_class: AsyncPriorityClass::InteractiveForeground as u8,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    assert_eq!(sqe.validate(), Ok(()));

    let cqe = AsyncCqeV2 {
        magic: 0,
        abi_version: 0,
        event_kind: AsyncEventKind::TIMER_ARM.0,
        status_code: 0,
        flags: 0,
        domain_id: 7,
        cancel_epoch: 1,
        completed_tick_low: 100,
        task_token: 42,
        result_value: 100,
        user_slot_hint: 0,
        crc32c: 0,
    }
    .seal();
    assert_eq!(cqe.validate(), Ok(()));

    let mocha = ClientPaletteV2::slate_dark();
    assert_eq!(mocha.color(PAL_BG), 0x001E_1E2E);
    assert_eq!(mocha.color(PAL_FG), 0x00CD_D6F4);
    assert_eq!(mocha.color(PAL_PATH_FG), 0x00F5_C2E7);
    assert_eq!(mocha.color(PAL_PROMPT_OK), 0x0089_B4FA);
    assert_eq!(mocha.color(PAL_CURSOR), 0x00F5_E0DC);
    assert_eq!(
        ConsoleThemePreset::from_name_bytes(b"midnight"),
        Some(ConsoleThemePreset::MidnightBlue)
    );
}
