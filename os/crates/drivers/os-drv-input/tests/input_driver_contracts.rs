#![allow(clippy::panic_in_result_fn)]
//! Contract tests for `os-drv-input`: PS/2 Set 1 + `0xE0` extended + VirtIO-Input decoding,
//! focus-generation flush, and 6-stage `DriverDomainLoop` quiesce/quarantine lifecycle.

use os_abi::constants::{KEY_ENTER, KEY_UP, UI_INPUT_FLAG_PS2_LEGACY};
use os_abi::driver_loop::{DriverControlCmd, DriverDomainLoop, DriverLoopState, DriverTickBudget};
use os_abi::input_abi::{InputQueueGrant, KeyAction};
use os_drv_input::{
    InputClassManager, InputDriverHost, ScancodeSet1Fsm, VirtioInputEventRaw,
    default_input_match_rules,
};

#[test]
fn input_scancode_virtio_and_driver_loop_contracts_hold() -> Result<(), String> {
    let rules = default_input_match_rules(0xFEED_FACE);
    assert!(rules.iter().all(|r| r.validate().is_ok()));
    let mgr: InputClassManager<4> = InputClassManager::new();
    assert_eq!(mgr.bound_count(), 0);

    let mut fsm = ScancodeSet1Fsm::new();
    // Shift press (0x2A) + 'a' (0x1E) => uppercase 'A', then Up Arrow (0xE0, 0x48).
    assert!(fsm.feed_byte(0x2A, 7, 1).is_some());
    let ev_a = fsm.feed_byte(0x1E, 7, 2).ok_or("missing 'A'")?;
    assert_eq!(ev_a.utf8_scalar, u32::from(b'A'));
    assert_eq!(ev_a.focus_generation, 7);
    assert!(fsm.feed_byte(0xE0, 7, 3).is_none());
    let ev_up = fsm.feed_byte(0x48, 7, 4).ok_or("missing Up")?;
    assert_eq!(ev_up.keycode, KEY_UP);
    assert_eq!(ev_up.action, KeyAction::Press as u8);

    // VirtIO-Input EV_KEY Enter maps to identical KeyEvent.
    let vev = fsm
        .feed_virtio_event(
            VirtioInputEventRaw {
                ev_type: 1,
                code: KEY_ENTER,
                value: 1,
            },
            9,
            5,
        )
        .ok_or("missing virtio enter")?;
    assert_eq!(vev.keycode, KEY_ENTER);
    assert_eq!(vev.utf8_scalar, u32::from(b'\n'));
    assert_eq!(vev.focus_generation, 9);

    // DriverDomainLoop + focus_gen flush + HotUnplug quarantine.
    let grant = InputQueueGrant {
        magic: 0,
        abi_version: 0,
        flags: UI_INPUT_FLAG_PS2_LEGACY,
        owner_domain_id: 1201,
        queue_cap_slot: 5,
        queue_cap_gen: 1,
        revocation_epoch: 1,
        device_uid: 2,
        irq_line: 1,
        ring_capacity: 64,
        focus_generation: 1,
        reserved0: [0; 2],
        reserved1: 0,
        crc32c: 0,
    }
    .seal();
    let mut host: InputDriverHost<64> = InputDriverHost::new();
    host.attach_queue_grant(grant)
        .map_err(|e| format!("{e:?}"))?;
    let mut dloop = DriverDomainLoop::new(1201, 1, DriverTickBudget::default());
    dloop.arm_and_start().map_err(|e| format!("{e:?}"))?;
    host.push_raw_scancode(0x1C).map_err(|e| format!("{e:?}"))?; // Enter
    let rep = dloop
        .step_tick(&mut host, 10)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(rep.state, DriverLoopState::Running);
    assert_eq!(host.events_emitted(), 1);
    // Focus change flushes queued Enter!
    host.set_focus_generation(2);
    assert!(host.pop_key_event().is_none());

    host.push_control(DriverControlCmd::HotUnplug);
    let hrep = dloop
        .step_tick(&mut host, 11)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(hrep.state, DriverLoopState::Stopped);
    assert!(host.is_quarantined());
    Ok(())
}
