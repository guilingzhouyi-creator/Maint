//! Static hierarchical topologies and base transition rule tables for the four orthogonal
//! GateOS HSM domains (`os-svc-procmgr`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::hsm::{
    HSM_FLAG_SHALLOW_HISTORY, HSM_FLAG_TERMINAL, HsmRule, HsmStateNode, HsmTopology,
};

const fn r(from: u8, ev: u16, to: u8, act: u8, prio: u8) -> HsmRule {
    HsmRule::new(from, ev, to, act, prio)
}

const fn rg(from: u8, ev: u16, to: u8, guards: (u8, u8), act: u8, prio: u8, hist: bool) -> HsmRule {
    HsmRule::new(from, ev, to, act, prio).with_guards(guards.0, guards.1, hist)
}

// ── Domain 1: Session & Presentation HSM (15 states, 2–3 levels) ─────────────

pub const SESS_SUPER_NON_GUI: u8 = 0;
pub const SESS_BOOTING: u8 = 1;
pub const SESS_FULLSCREEN_CONSOLE: u8 = 2;
pub const SESS_SELFCHECK_DIRECT: u8 = 3;
pub const SESS_RESCUE_TEXT: u8 = 4;
pub const SESS_HALTING: u8 = 5;
pub const SESS_SUPER_GUI_RING2: u8 = 6;
pub const SESS_GUI_DESKTOP_IDLE: u8 = 7;
pub const SESS_GUI_QUICK_MENU_OPEN: u8 = 8;
pub const SESS_GUI_APP_FOCUSED: u8 = 9;
pub const SESS_GUI_EXPOSE_RESTORE: u8 = 10;
pub const SESS_GUI_ATOMIC_REPLACE: u8 = 11;
pub const SESS_SUPER_TRUSTED_OVERLAY: u8 = 12;
pub const SESS_TRUSTED_T2_MODAL: u8 = 13;
pub const SESS_TRUSTED_WD_BANNER: u8 = 14;

pub const SESS_EV_BOOT_DESKTOP: u16 = 0x0101;
pub const SESS_EV_BOOT_CONSOLE: u16 = 0x0102;
pub const SESS_EV_BOOT_SELFCHECK: u16 = 0x0103;
pub const SESS_EV_ENTER_DESKTOP: u16 = 0x0104;
pub const SESS_EV_LEAVE_DESKTOP: u16 = 0x0105;
pub const SESS_EV_OPEN_MENU: u16 = 0x0106;
pub const SESS_EV_CLOSE_MENU_DESKTOP: u16 = 0x0107;
pub const SESS_EV_CLOSE_MENU_EXPOSE: u16 = 0x0108;
pub const SESS_EV_FOCUS_APP: u16 = 0x0109;
pub const SESS_EV_FOCUS_DESKTOP: u16 = 0x010A;
pub const SESS_EV_EXPOSE_DONE: u16 = 0x010B;
pub const SESS_EV_BEGIN_REPLACE: u16 = 0x010C;
pub const SESS_EV_END_REPLACE_APP: u16 = 0x010D;
pub const SESS_EV_END_REPLACE_DESKTOP: u16 = 0x010E;
pub const SESS_EV_BEGIN_T2_MODAL: u16 = 0x010F;
pub const SESS_EV_END_T2_MODAL: u16 = 0x0110;
pub const SESS_EV_ENTER_RESCUE: u16 = 0x0111;
pub const SESS_EV_HALT: u16 = 0x0112;

/// Guard bit indicating desktop shell is alive when exiting `TrustedTcbOverlay`.
pub const SESS_GUARD_DESKTOP_ALIVE: u8 = 1 << 0;

pub const SESSION_HSM_TOPO: HsmTopology<15> = HsmTopology::new([
    HsmStateNode::root_super(SESS_SUPER_NON_GUI, 0),
    HsmStateNode::child(SESS_BOOTING, SESS_SUPER_NON_GUI, 1, 0),
    HsmStateNode::child(SESS_FULLSCREEN_CONSOLE, SESS_SUPER_NON_GUI, 1, 0),
    HsmStateNode::child(SESS_SELFCHECK_DIRECT, SESS_SUPER_NON_GUI, 1, 0),
    HsmStateNode::child(SESS_RESCUE_TEXT, SESS_SUPER_NON_GUI, 1, 0),
    HsmStateNode::child(SESS_HALTING, SESS_SUPER_NON_GUI, 1, HSM_FLAG_TERMINAL),
    HsmStateNode::root_super(SESS_SUPER_GUI_RING2, HSM_FLAG_SHALLOW_HISTORY),
    HsmStateNode::child(SESS_GUI_DESKTOP_IDLE, SESS_SUPER_GUI_RING2, 1, 0),
    HsmStateNode::child(SESS_GUI_QUICK_MENU_OPEN, SESS_SUPER_GUI_RING2, 1, 0),
    HsmStateNode::child(SESS_GUI_APP_FOCUSED, SESS_SUPER_GUI_RING2, 1, 0),
    HsmStateNode::child(SESS_GUI_EXPOSE_RESTORE, SESS_SUPER_GUI_RING2, 1, 0),
    HsmStateNode::child(SESS_GUI_ATOMIC_REPLACE, SESS_SUPER_GUI_RING2, 1, 0),
    HsmStateNode::root_super(SESS_SUPER_TRUSTED_OVERLAY, 0),
    HsmStateNode::child(SESS_TRUSTED_T2_MODAL, SESS_SUPER_TRUSTED_OVERLAY, 1, 0),
    HsmStateNode::child(SESS_TRUSTED_WD_BANNER, SESS_SUPER_TRUSTED_OVERLAY, 1, 0),
]);

pub(crate) const SESSION_BASE_RULES: [HsmRule; 20] = [
    r(
        SESS_BOOTING,
        SESS_EV_BOOT_DESKTOP,
        SESS_GUI_DESKTOP_IDLE,
        1,
        10,
    ),
    r(
        SESS_BOOTING,
        SESS_EV_BOOT_CONSOLE,
        SESS_FULLSCREEN_CONSOLE,
        2,
        10,
    ),
    r(
        SESS_BOOTING,
        SESS_EV_BOOT_SELFCHECK,
        SESS_SELFCHECK_DIRECT,
        3,
        10,
    ),
    r(
        SESS_FULLSCREEN_CONSOLE,
        SESS_EV_ENTER_DESKTOP,
        SESS_GUI_DESKTOP_IDLE,
        4,
        10,
    ),
    r(
        SESS_SUPER_GUI_RING2,
        SESS_EV_LEAVE_DESKTOP,
        SESS_FULLSCREEN_CONSOLE,
        5,
        10,
    ),
    r(
        SESS_SUPER_GUI_RING2,
        SESS_EV_OPEN_MENU,
        SESS_GUI_QUICK_MENU_OPEN,
        6,
        10,
    ),
    r(
        SESS_GUI_QUICK_MENU_OPEN,
        SESS_EV_CLOSE_MENU_DESKTOP,
        SESS_GUI_DESKTOP_IDLE,
        7,
        12,
    ),
    r(
        SESS_GUI_QUICK_MENU_OPEN,
        SESS_EV_CLOSE_MENU_EXPOSE,
        SESS_GUI_EXPOSE_RESTORE,
        8,
        12,
    ),
    r(
        SESS_SUPER_GUI_RING2,
        SESS_EV_FOCUS_APP,
        SESS_GUI_APP_FOCUSED,
        9,
        10,
    ),
    r(
        SESS_SUPER_GUI_RING2,
        SESS_EV_FOCUS_DESKTOP,
        SESS_GUI_DESKTOP_IDLE,
        10,
        10,
    ),
    r(
        SESS_GUI_EXPOSE_RESTORE,
        SESS_EV_EXPOSE_DONE,
        SESS_GUI_APP_FOCUSED,
        11,
        12,
    ),
    r(
        SESS_SUPER_GUI_RING2,
        SESS_EV_BEGIN_REPLACE,
        SESS_GUI_ATOMIC_REPLACE,
        12,
        10,
    ),
    r(
        SESS_GUI_ATOMIC_REPLACE,
        SESS_EV_END_REPLACE_APP,
        SESS_GUI_APP_FOCUSED,
        13,
        12,
    ),
    r(
        SESS_GUI_ATOMIC_REPLACE,
        SESS_EV_END_REPLACE_DESKTOP,
        SESS_GUI_DESKTOP_IDLE,
        14,
        12,
    ),
    r(
        SESS_SUPER_GUI_RING2,
        SESS_EV_BEGIN_T2_MODAL,
        SESS_TRUSTED_T2_MODAL,
        15,
        20,
    ),
    r(
        SESS_FULLSCREEN_CONSOLE,
        SESS_EV_BEGIN_T2_MODAL,
        SESS_TRUSTED_T2_MODAL,
        15,
        20,
    ),
    rg(
        SESS_TRUSTED_T2_MODAL,
        SESS_EV_END_T2_MODAL,
        SESS_SUPER_GUI_RING2,
        (1, 0),
        16,
        20,
        true,
    ),
    rg(
        SESS_TRUSTED_T2_MODAL,
        SESS_EV_END_T2_MODAL,
        SESS_FULLSCREEN_CONSOLE,
        (0, 1),
        17,
        15,
        false,
    ),
    r(
        SESS_SUPER_NON_GUI,
        SESS_EV_ENTER_RESCUE,
        SESS_RESCUE_TEXT,
        18,
        25,
    ),
    r(SESS_SUPER_NON_GUI, SESS_EV_HALT, SESS_HALTING, 19, 30),
];

// ── Domain 2: Process Supervision & Reap-Reconcile HSM (11 states) ───────────

pub const PROC_SUPER_STEADY: u8 = 0;
pub const PROC_MONITOR_IDLE: u8 = 1;
pub const PROC_SPAWNING_CLIENT: u8 = 2;
pub const PROC_SUPER_RECLAIM: u8 = 3;
pub const PROC_DRAIN_UPCALLS: u8 = 4;
pub const PROC_RECONCILE_LATCH: u8 = 5;
pub const PROC_REAP_SLOT: u8 = 6;
pub const PROC_QUARANTINE_SLOT: u8 = 7;
pub const PROC_SUPER_RECOVERY: u8 = 8;
pub const PROC_DAEMON_RECOVERY: u8 = 9;
pub const PROC_ANTILIVELOCK_YIELD: u8 = 10;

pub const PROC_EV_BEGIN_SPAWN: u16 = 0x0201;
pub const PROC_EV_END_SPAWN: u16 = 0x0202;
pub const PROC_EV_EXIT_WAKE: u16 = 0x0203;
pub const PROC_EV_LATCH_PENDING: u16 = 0x0204;
pub const PROC_EV_SLOT_REAPED: u16 = 0x0205;
pub const PROC_EV_REAP_FAILED: u16 = 0x0206;
pub const PROC_EV_DAEMON_EXITED: u16 = 0x0207;
pub const PROC_EV_BUDGET_EXHAUSTED: u16 = 0x0208;
pub const PROC_EV_RECLAIM_CLEAN: u16 = 0x0209;

pub const PROC_HSM_TOPO: HsmTopology<11> = HsmTopology::new([
    HsmStateNode::root_super(PROC_SUPER_STEADY, 0),
    HsmStateNode::child(PROC_MONITOR_IDLE, PROC_SUPER_STEADY, 1, 0),
    HsmStateNode::child(PROC_SPAWNING_CLIENT, PROC_SUPER_STEADY, 1, 0),
    HsmStateNode::root_super(PROC_SUPER_RECLAIM, 0),
    HsmStateNode::child(PROC_DRAIN_UPCALLS, PROC_SUPER_RECLAIM, 1, 0),
    HsmStateNode::child(PROC_RECONCILE_LATCH, PROC_SUPER_RECLAIM, 1, 0),
    HsmStateNode::child(PROC_REAP_SLOT, PROC_SUPER_RECLAIM, 1, 0),
    HsmStateNode::child(PROC_QUARANTINE_SLOT, PROC_SUPER_RECLAIM, 1, 0),
    HsmStateNode::root_super(PROC_SUPER_RECOVERY, 0),
    HsmStateNode::child(PROC_DAEMON_RECOVERY, PROC_SUPER_RECOVERY, 1, 0),
    HsmStateNode::child(PROC_ANTILIVELOCK_YIELD, PROC_SUPER_RECOVERY, 1, 0),
]);

pub(crate) const PROC_BASE_RULES: [HsmRule; 13] = [
    r(
        PROC_MONITOR_IDLE,
        PROC_EV_BEGIN_SPAWN,
        PROC_SPAWNING_CLIENT,
        1,
        10,
    ),
    r(
        PROC_SPAWNING_CLIENT,
        PROC_EV_END_SPAWN,
        PROC_MONITOR_IDLE,
        2,
        10,
    ),
    r(
        PROC_SUPER_STEADY,
        PROC_EV_EXIT_WAKE,
        PROC_DRAIN_UPCALLS,
        3,
        15,
    ),
    r(
        PROC_DRAIN_UPCALLS,
        PROC_EV_LATCH_PENDING,
        PROC_RECONCILE_LATCH,
        4,
        15,
    ),
    r(
        PROC_RECONCILE_LATCH,
        PROC_EV_SLOT_REAPED,
        PROC_REAP_SLOT,
        5,
        15,
    ),
    r(
        PROC_REAP_SLOT,
        PROC_EV_LATCH_PENDING,
        PROC_RECONCILE_LATCH,
        4,
        15,
    ),
    r(
        PROC_RECONCILE_LATCH,
        PROC_EV_REAP_FAILED,
        PROC_QUARANTINE_SLOT,
        6,
        15,
    ),
    r(
        PROC_RECONCILE_LATCH,
        PROC_EV_DAEMON_EXITED,
        PROC_DAEMON_RECOVERY,
        7,
        20,
    ),
    r(
        PROC_SUPER_RECLAIM,
        PROC_EV_BUDGET_EXHAUSTED,
        PROC_ANTILIVELOCK_YIELD,
        8,
        25,
    ),
    r(
        PROC_SUPER_RECLAIM,
        PROC_EV_RECLAIM_CLEAN,
        PROC_MONITOR_IDLE,
        9,
        10,
    ),
    r(
        PROC_SUPER_RECOVERY,
        PROC_EV_RECLAIM_CLEAN,
        PROC_MONITOR_IDLE,
        9,
        10,
    ),
    r(
        PROC_DAEMON_RECOVERY,
        PROC_EV_LATCH_PENDING,
        PROC_RECONCILE_LATCH,
        4,
        15,
    ),
    r(
        PROC_QUARANTINE_SLOT,
        PROC_EV_LATCH_PENDING,
        PROC_RECONCILE_LATCH,
        4,
        15,
    ),
];

// ── Domain 3: GuiPointer Peripheral Driver HSM (6 states, GUI-gated) ─────────

pub const PTR_DRV_SUPER_OFF: u8 = 0;
pub const PTR_DRV_UNBOUND: u8 = 1;
pub const PTR_DRV_QUIESCED_NON_GUI: u8 = 2;
pub const PTR_DRV_QUARANTINED: u8 = 3;
pub const PTR_DRV_SUPER_ON: u8 = 4;
pub const PTR_DRV_ARMED_GUI_ACTIVE: u8 = 5;

pub const PTR_DRV_EV_ADMIT: u16 = 0x0301;
pub const PTR_DRV_EV_GUI_ENTER: u16 = 0x0302;
pub const PTR_DRV_EV_GUI_EXIT: u16 = 0x0303;
pub const PTR_DRV_EV_FAULT: u16 = 0x0304;
pub const PTR_DRV_EV_RECOVER: u16 = 0x0305;

pub const PTR_DRV_GUARD_GUI_ACTIVE: u8 = 1 << 0;

pub const PTR_DRV_HSM_TOPO: HsmTopology<6> = HsmTopology::new([
    HsmStateNode::root_super(PTR_DRV_SUPER_OFF, 0),
    HsmStateNode::child(PTR_DRV_UNBOUND, PTR_DRV_SUPER_OFF, 1, 0),
    HsmStateNode::child(PTR_DRV_QUIESCED_NON_GUI, PTR_DRV_SUPER_OFF, 1, 0),
    HsmStateNode::child(PTR_DRV_QUARANTINED, PTR_DRV_SUPER_OFF, 1, 0),
    HsmStateNode::root_super(PTR_DRV_SUPER_ON, 0),
    HsmStateNode::child(PTR_DRV_ARMED_GUI_ACTIVE, PTR_DRV_SUPER_ON, 1, 0),
]);

pub(crate) const PTR_DRV_BASE_RULES: [HsmRule; 6] = [
    r(
        PTR_DRV_UNBOUND,
        PTR_DRV_EV_ADMIT,
        PTR_DRV_QUIESCED_NON_GUI,
        1,
        10,
    ),
    rg(
        PTR_DRV_QUIESCED_NON_GUI,
        PTR_DRV_EV_GUI_ENTER,
        PTR_DRV_ARMED_GUI_ACTIVE,
        (PTR_DRV_GUARD_GUI_ACTIVE, 0),
        2,
        15,
        false,
    ),
    rg(
        PTR_DRV_ARMED_GUI_ACTIVE,
        PTR_DRV_EV_GUI_EXIT,
        PTR_DRV_QUIESCED_NON_GUI,
        (0, PTR_DRV_GUARD_GUI_ACTIVE),
        3,
        15,
        false,
    ),
    r(
        PTR_DRV_SUPER_ON,
        PTR_DRV_EV_FAULT,
        PTR_DRV_QUARANTINED,
        4,
        25,
    ),
    r(
        PTR_DRV_QUIESCED_NON_GUI,
        PTR_DRV_EV_FAULT,
        PTR_DRV_QUARANTINED,
        4,
        25,
    ),
    r(
        PTR_DRV_QUARANTINED,
        PTR_DRV_EV_RECOVER,
        PTR_DRV_QUIESCED_NON_GUI,
        5,
        10,
    ),
];

// ── Domain 4: Virtual Mouse Cursor Lifecycle HSM (7 states) ──────────────────

pub const CUR_SUPER_INACTIVE: u8 = 0;
pub const CUR_DISABLED_NON_GUI: u8 = 1;
pub const CUR_SUPPRESSED_MODAL: u8 = 2;
pub const CUR_SUPER_ACTIVE_GUI: u8 = 3;
pub const CUR_VISIBLE_ACTIVE: u8 = 4;
pub const CUR_HIDDEN_IDLE: u8 = 5;
pub const CUR_REBAKING_APPEARANCE: u8 = 6;

pub const CUR_EV_ENABLE_GUI: u16 = 0x0401;
pub const CUR_EV_DISABLE_NON_GUI: u16 = 0x0402;
pub const CUR_EV_SUPPRESS_MODAL: u16 = 0x0403;
pub const CUR_EV_IDLE_TIMEOUT: u16 = 0x0404;
pub const CUR_EV_POINTER_ACTIVITY: u16 = 0x0405;
pub const CUR_EV_CONFIG_CHANGED: u16 = 0x0406;
pub const CUR_EV_REBAKE_DONE: u16 = 0x0407;

pub const CUR_GUARD_GUI_ARMED: u8 = 1 << 0;
pub const CUR_GUARD_VIRTUAL_MOUSE: u8 = 1 << 1;
pub const CUR_GUARD_IDLE_HIDE_ON: u8 = 1 << 2;

const CUR_IDLE_REQ: u8 = CUR_GUARD_GUI_ARMED | CUR_GUARD_VIRTUAL_MOUSE | CUR_GUARD_IDLE_HIDE_ON;

pub const CUR_HSM_TOPO: HsmTopology<7> = HsmTopology::new([
    HsmStateNode::root_super(CUR_SUPER_INACTIVE, 0),
    HsmStateNode::child(CUR_DISABLED_NON_GUI, CUR_SUPER_INACTIVE, 1, 0),
    HsmStateNode::child(CUR_SUPPRESSED_MODAL, CUR_SUPER_INACTIVE, 1, 0),
    HsmStateNode::root_super(CUR_SUPER_ACTIVE_GUI, HSM_FLAG_SHALLOW_HISTORY),
    HsmStateNode::child(CUR_VISIBLE_ACTIVE, CUR_SUPER_ACTIVE_GUI, 1, 0),
    HsmStateNode::child(CUR_HIDDEN_IDLE, CUR_SUPER_ACTIVE_GUI, 1, 0),
    HsmStateNode::child(CUR_REBAKING_APPEARANCE, CUR_SUPER_ACTIVE_GUI, 1, 0),
]);

pub(crate) const CUR_BASE_RULES: [HsmRule; 9] = [
    rg(
        CUR_SUPER_INACTIVE,
        CUR_EV_ENABLE_GUI,
        CUR_VISIBLE_ACTIVE,
        (CUR_GUARD_GUI_ARMED, 0),
        1,
        15,
        false,
    ),
    r(
        CUR_SUPER_ACTIVE_GUI,
        CUR_EV_DISABLE_NON_GUI,
        CUR_DISABLED_NON_GUI,
        2,
        20,
    ),
    r(
        CUR_SUPER_ACTIVE_GUI,
        CUR_EV_SUPPRESS_MODAL,
        CUR_SUPPRESSED_MODAL,
        3,
        20,
    ),
    r(
        CUR_DISABLED_NON_GUI,
        CUR_EV_SUPPRESS_MODAL,
        CUR_SUPPRESSED_MODAL,
        3,
        10,
    ),
    r(
        CUR_SUPPRESSED_MODAL,
        CUR_EV_DISABLE_NON_GUI,
        CUR_DISABLED_NON_GUI,
        2,
        10,
    ),
    rg(
        CUR_VISIBLE_ACTIVE,
        CUR_EV_IDLE_TIMEOUT,
        CUR_HIDDEN_IDLE,
        (CUR_IDLE_REQ, 0),
        4,
        15,
        false,
    ),
    rg(
        CUR_HIDDEN_IDLE,
        CUR_EV_POINTER_ACTIVITY,
        CUR_VISIBLE_ACTIVE,
        (CUR_GUARD_GUI_ARMED, 0),
        5,
        15,
        false,
    ),
    rg(
        CUR_SUPER_ACTIVE_GUI,
        CUR_EV_CONFIG_CHANGED,
        CUR_REBAKING_APPEARANCE,
        (CUR_GUARD_GUI_ARMED, 0),
        6,
        15,
        false,
    ),
    rg(
        CUR_REBAKING_APPEARANCE,
        CUR_EV_REBAKE_DONE,
        CUR_VISIBLE_ACTIVE,
        (CUR_GUARD_GUI_ARMED, 0),
        7,
        15,
        false,
    ),
];
