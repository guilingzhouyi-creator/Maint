#!/usr/bin/env python3
"""GateOS 4-ring causal telemetry, 1-page memory conservation & FSM auditor.

Zero external dependencies (Python 3 stdlib only). Shared `LiveAuditEngine` powers both
offline full-log analysis (`analyze_log`) and real-time AI-Agent streaming (`--follow --ndjson`).

Decodes:
- 4-word `TELEM_EVT` (dedicated COM2 machine stream) and 3/4-word `LIFECYCLE_EVT` (COM1)
  with lossless `w3` (`tick_lo | origin | site_id | drop_watermark`)
- 4-word `MEM_LEDGER` physical page-pool conservation & Ring 0 `SlotLeakDetector` verdicts
- UI/Input discrete causal steps (`InputTransportSwitch`, `PointerClickHit`, `MenuStateSync`,
  `ConsoleFocusSwitch`, `HotkeyToggleMenu`, `HotkeyFocusCycle`, `UiActionDispatch`) with 0 raw keystrokes
- `RESCUE_EVT`, `RESCUE_PT`, `OS_BOOT_UEFI_H0_OK` boot boundaries, `OS_KERNEL_TRAP_UNHANDLED`

Automated AI-Agent Auditors:
- `MEM_LEAK_CYCLE_DRIFT`: checks BOTH per-slot `reap_freed < spawn_committed` AND pool-wide
  `used_pages` net delta across isolated `Spawn -> Reap` cycles to 1-page (4 KiB) precision
- `MEM_QUARANTINE_GROWTH`: flags monotonic `quarantined_pages` growth or Ring 0 leak verdicts
- `INPUT_FALLBACK_TO_PS2`: flags runtime degradation from `virtio-tablet-abs` to PS/2 Tier 0
- `MENU_STATE_DESYNC`: flags duplicate `(open, epoch)` syncs or conflicting double-toggle bursts
- `STATE_MACHINE_ILLEGAL_EDGE`: checks unpaired `ConsoleReplaceBegin`, `T2ModalOpen`, and stale/duplicate seqs
- `TELEMETRY_DROP_OR_STALL`: tracks monotonic `drop_watermark` increments

Usage:
  python3 os/scripts/trace_replay.py <serial_or_telem.log> [--json] [--ndjson] [--steps] [--follow] [--diagnose-hang] [--strict]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections import defaultdict
from dataclasses import asdict, dataclass
from typing import Any

TRACE_V2_MARKER_BIT = 1 << 63
SEQ_WRAP_HIGH = 0xF0000
SEQ_WRAP_LOW = 0x10000

RINGS = {0: "R0", 1: "R1", 2: "R2", 3: "DR"}
SEVS = {0: "TRC", 1: "DBG", 2: "INF", 3: "WRN", 4: "ERR", 5: "CRT", 6: "FTL"}
ORIGINS = {
    0: "core.kernel",
    1: "sys.governance",
    2: "svc.logd",
    3: "svc.storaged",
    4: "svc.compd",
    5: "drv.block",
    6: "drv.input",
    7: "drv.gpu",
    8: "ui.desktop",
    9: "ui.console",
    10: "svc.devmgr",
    11: "svc.font",
}
DIAG_SITE_MAP = {
    0x0000: ("Unspecified", "-"),
    0x0101: ("R0MemLeakSuspected", "os-kernel/src/mm/mem_domain.rs:on_slot_mem_transition"),
    0x0102: ("R0MemLeakQuarantine", "os-kernel/src/mm/mem_domain.rs:on_slot_mem_transition"),
    0x0103: ("R0MemLedgerSpawn", "os-kernel/src/proc/proc_lifecycle.rs:spawn_from_image"),
    0x0104: ("R0MemLedgerReap", "os-kernel/src/proc/proc_lifecycle.rs:handle_proc_lifecycle_op"),
    0x0105: ("R0MemLedgerPeriodic", "os-kernel/src/proc/context_switch.rs:sample_active_ring2_leaks"),
    0x0106: ("R0MemLedgerCompact", "os-kernel/src/proc/proc_lifecycle.rs:handle_proc_lifecycle_op"),
    0x0301: ("R1SessionSpawnAllocFail", "os-sysd-bin/src/boot/session_spawn.rs:execute_launch_console"),
    0x0302: ("R1SessionSpawnReplaceFail", "os-sysd-bin/src/boot/session_spawn.rs:execute_launch_console"),
    0x0303: ("R1SessionSpawnInvalidGen", "os-sysd-bin/src/boot/session_spawn.rs:execute_launch_console"),
    0x0304: ("R1SessionReapQuarantine", "os-sysd-bin/src/boot/session_reap.rs:emit_reap_quarantine_fault"),
    0x0305: ("R1SessionLaunchDenied", "os-sysd-bin/src/boot/session_spawn.rs:execute_launch_console"),
    0x0310: ("R1MemPressureQuarantine", "os-sysd-bin/src/boot/mem_pressure.rs:handle_memory_pressure"),
    0x0311: ("R1MemPressureCompact", "os-sysd-bin/src/boot/mem_pressure.rs:handle_memory_pressure"),
    0x0401: ("R1StorageRecoveryState", "os-sysd-bin/src/storage/storaged_cutover.rs:hydrate_runtime_from_storaged"),
    0x0402: ("R1StorageWriteDenied", "os-sysd-bin/src/storage/storaged_cutover.rs:drain_runtime_blk_op"),
    0x0403: ("R1StoragedCutover", "os-sysd-bin/src/storage/storaged_cutover.rs:try_cutover_storaged_boot"),
    0x0501: ("R1CompdCutover", "os-sysd-bin/src/ui/compd_cutover.rs:try_cutover_compd_boot"),
    0x0502: ("R1LogdCutover", "os-sysd-bin/src/storage/logd_cutover.rs:try_cutover_logd_boot"),
    0x0503: ("R1PointerClickHit", "os-sysd-bin/src/ui/compd_authority.rs:route_pointer_click_focus"),
    0x0504: ("R1PointerClickBlockedModal", "os-sysd-bin/src/ui/compd_authority.rs:route_pointer_click_focus"),
    0x0505: ("R1MenuStateSync", "os-sysd-bin/src/boot/session_focus.rs:set_quick_menu_open"),
    0x0506: ("R1FocusArbitrated", "os-sysd-bin/src/boot/session_focus.rs:apply_single_focus"),
    0x0507: ("R1HotkeyDispatch", "os-sysd-bin/src/boot/session_focus.rs:handle_global_hotkey"),
    0x0508: ("R1UiActionDispatch", "os-sysd-bin/src/boot/client_wake.rs:emit_ui_action_trace"),
    0x0509: ("R1FontdCutover", "os-sysd-bin/src/boot/modular_daemons_cutover.rs:try_cutover_fontd_boot"),
    0x0601: ("R1DriverInputSwitch", "os-sysd-bin/src/boot/state_init.rs:poll_input_transport_telemetry"),
    0x0602: ("R1DriverInputBoot", "os-sysd-bin/src/boot/state_init.rs:poll_input_transport_telemetry"),
    0x0603: ("R1DriverInputFallback", "os-sysd-bin/src/boot/state_init.rs:poll_input_transport_telemetry"),
    0x0604: ("R1DevmgrCutover", "os-sysd-bin/src/boot/modular_daemons_cutover.rs:try_cutover_devmgrd_boot"),
    0x0701: ("R1WatchdogL1", "os-sysd-bin/src/boot/watchdog_wake.rs:handle_watchdog_tick_wake"),
    0x0702: ("R1WatchdogL2", "os-sysd-bin/src/boot/watchdog_wake.rs:handle_watchdog_tick_wake"),
    0x0703: ("R1WatchdogL3Kill", "os-sysd-bin/src/boot/watchdog_wake.rs:handle_watchdog_tick_wake"),
    0x0704: ("R1WatchdogCircuitTrip", "os-sysd-bin/src/boot/watchdog_wake.rs:handle_watchdog_tick_wake"),
}
MEM_EVENT_KINDS = {
    0: "Periodic",
    1: "Spawn",
    2: "Reap",
    3: "Compact",
    4: "LeakSample",
}
LEAK_VERDICTS = {
    0: "Healthy",
    1: "ElevatedGrowth",
    2: "LeakSuspected",
    3: "QuarantineRequired",
}
TRACE_KINDS = {
    0: "Unknown",
    1: "ProcSpawn",
    2: "ProcReap",
    3: "ConsoleReplaceBegin",
    4: "ConsoleReplaceDone",
    5: "ConsoleFocusSwitch",
    6: "ConsoleLaunchDenied",
    7: "HotkeyToggleMenu",
    8: "HotkeyFocusCycle",
    9: "MenuStateSync",
    10: "MemPressureTier",
    11: "MemCompactPages",
    12: "MemReclaimSlot",
    13: "MemQuotaReject",
    14: "IdlCallReject",
    15: "T2ModalOpen",
    16: "T2ModalDecide",
    17: "T2ExposeHandoff",
    18: "WatchdogL1",
    19: "WatchdogL2",
    20: "WatchdogL3Kill",
    21: "DriverFault",
    22: "Ring2Fault",
    23: "MemLedgerSnapshot",
    24: "LeakVerdictChanged",
    25: "StorageRecoveryState",
    26: "CompositorFenceEvent",
    27: "InputTransportSwitch",
    28: "PointerClickHit",
    29: "UiActionDispatch",
    30: "HsmTransition",
    31: "HsmIllegalEdge",
    32: "ConfigDagConflict",
    33: "CursorPolicySync",
}
Z_TIERS = {
    0: "DesktopBackdrop",
    1: "AppNormalWindow",
    2: "AppTransientPopover",
    3: "SystemBarDock",
    4: "SystemOverlayNotification",
    5: "SystemPopup",
    6: "SystemCursorPlane",
    7: "TrustedApprovalModal",
    8: "TrustedLockRescue",
}
UI_HIT_TARGETS = {
    0: "Unknown",
    1: "DesktopBackdrop",
    2: "GateOSBadge",
    3: "TerminalPill",
    4: "QuickMenuItem0",
    5: "QuickMenuItem1",
    6: "QuickMenuItem2",
    7: "AppWindow",
    8: "TrustedModal",
}
CLICK_OUTCOMES = {
    0: "NoOp",
    1: "FocusKept",
    2: "FocusSwitched",
    3: "MenuToggled",
    4: "MenuDismissed",
    5: "ModalBlocked",
}
MENU_SOURCES = {
    0: "Unknown",
    1: "GlobalHotkey",
    2: "PointerBadgeClick",
    3: "OutsideClickDismiss",
    4: "LaunchConsoleAutoClose",
    5: "DesktopIdlRequest",
    6: "ModalPreempt",
}
FOCUS_REASONS = {
    0: "Unknown",
    1: "Spawned",
    2: "PointerClick",
    3: "HotkeyCycle",
    4: "MenuOverlay",
    5: "MenuRestore",
    6: "LaunchFocusExisting",
    7: "ClientReaped",
    8: "ModalRelease",
}
INPUT_TRANSPORT_BITS = (
    (1 << 0, "ps2-tier0"),
    (1 << 1, "com1-serial"),
    (1 << 2, "virtio-kbd"),
    (1 << 3, "virtio-mouse"),
    (1 << 4, "virtio-tablet-abs"),
)

RE_TELEM = re.compile(
    r"(?:TELEM_EVT|LIFECYCLE_EVT)\s+(?:meta=)?0x([0-9a-fA-F]+)\s+(?:detail=)?0x([0-9a-fA-F]+)\s+(?:dag=)?0x([0-9a-fA-F]+)(?:\s+0x([0-9a-fA-F]+))?"
)
RE_MEM_LEDGER = re.compile(
    r"MEM_LEDGER\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)"
)
RE_RESCUE_EVT = re.compile(r"RESCUE_EVT\b.*")
RE_TRAP = re.compile(r"OS_KERNEL_TRAP_UNHANDLED\b.*")
RE_BOOT_BOUNDARY = re.compile(r"OS_BOOT_UEFI_H0_OK\b")


def decode_input_flags(bits: int) -> list[str]:
    return [name for mask, name in INPUT_TRANSPORT_BITS if (bits & mask) != 0]


@dataclass
class DecodedEvent:
    line_no: int
    boot_epoch: int
    wrap_epoch: int
    format: str
    ring: str
    severity: str
    kind: str
    seq: int
    parent_seq: int
    slot: int
    pid: int
    code: int
    gen_id: int
    arg0: int
    arg1: int
    tick_lo: int
    origin: str
    site_id: int
    site_name: str
    site_loc: str
    drop_watermark: int
    step_summary: str
    raw: str


@dataclass
class MemLedgerSample:
    line_no: int
    boot_epoch: int
    used_pages: int
    free_pages: int
    quarantined_pages: int
    scrubbed_pages_lo: int
    slot_committed_pages: int
    slot_idx: int
    event_kind: str
    pid: int
    gen_id: int
    tick_lo: int
    origin: str
    site_id: int
    site_name: str
    leak_verdict: str
    step_summary: str
    raw: str


def decode_aux_w3(w3: int) -> tuple[int, str, int, str, str, int]:
    tick_lo = w3 & 0xFFFFFFFF
    origin_id = (w3 >> 32) & 0xFF
    site_id = (w3 >> 40) & 0xFFFF
    drop_wm = (w3 >> 56) & 0xFF
    site_name, site_loc = DIAG_SITE_MAP.get(site_id, (f"Site(0x{site_id:04X})", "-"))
    return (
        tick_lo,
        ORIGINS.get(origin_id, f"origin.{origin_id}"),
        site_id,
        site_name,
        site_loc,
        drop_wm,
    )


def format_event_step(kind: str, origin: str, slot: int, pid: int, code: int, gen_id: int, arg0: int, arg1: int) -> str:
    if kind == "InputTransportSwitch":
        prev_lbl = ",".join(decode_input_flags(arg0)) or "none"
        next_lbl = ",".join(decode_input_flags(arg1 or code)) or "none"
        return f"input transport [{prev_lbl}] -> [{next_lbl}] (pid={pid})"
    if kind == "PointerClickHit":
        tier = Z_TIERS.get(code & 0xFF, f"Tier({code & 0xFF})")
        tgt = UI_HIT_TARGETS.get((code >> 8) & 0xFF, f"Target({(code >> 8) & 0xFF})")
        px, py = arg0 & 0xFFFF, (arg0 >> 16) & 0xFFFF
        out = CLICK_OUTCOMES.get(arg1, f"Outcome({arg1})")
        return f"click ({px},{py}) -> {tier}/{tgt} outcome={out} owner_pid={pid}"
    if kind == "MenuStateSync":
        state = "OPEN" if (code & 0xFF) != 0 else "CLOSED"
        src = MENU_SOURCES.get((code >> 8) & 0xFF, f"Source({(code >> 8) & 0xFF})")
        return f"menu -> {state} (epoch={arg0}, source={src}, focus_pid={arg1})"
    if kind == "ConsoleFocusSwitch":
        reason = FOCUS_REASONS.get(code, f"Reason({code})")
        return f"focus pid {arg0} -> {pid} (slot={slot}, reason={reason})"
    if kind == "HotkeyToggleMenu":
        return f"hotkey QuickMenu -> {'OPEN' if code else 'CLOSED'} (pid={pid})"
    if kind == "HotkeyFocusCycle":
        return f"hotkey FocusCycle -> pid={pid}"
    if kind == "UiActionDispatch":
        dom, op = arg0 & 0xFFFF, (arg0 >> 16) & 0xFFFF
        return f"{origin} idl d{dom}:0x{op:04X} req={arg1} status={code} (pid={pid})"
    if kind == "ProcSpawn":
        return f"spawn slot={slot} pid={pid} gen={gen_id} img={code} windowed={arg0}"
    if kind == "ProcReap":
        return f"reap slot={slot} pid={pid} gen={gen_id} freed={arg0}p"
    if kind == "ConsoleReplaceBegin":
        return f"replace.begin old_slot={slot} old_pid={pid} gen={gen_id}"
    if kind == "ConsoleReplaceDone":
        return f"replace.done new_slot={slot} new_pid={pid} old_pid={arg1} freed={arg0}p"
    return f"{kind} origin={origin} slot={slot} pid={pid} code={code} arg0={arg0} arg1={arg1}"


def decode_lifecycle(
    line_no: int,
    boot_epoch: int,
    wrap_epoch: int,
    w0: int,
    w1: int,
    w2: int,
    w3: int,
    raw: str,
) -> DecodedEvent:
    tick_lo, origin, site_id, site_name, site_loc, drop_wm = decode_aux_w3(w3)
    if (w0 & TRACE_V2_MARKER_BIT) != 0:
        meta = (w0 >> 40) & 0x7FFFFF
        seq = (w0 >> 20) & 0xFFFFF
        parent_seq = w0 & 0xFFFFF
        slot = meta & 0xFF
        sev_u8 = (meta >> 8) & 0x07
        kind_u8 = (meta >> 11) & 0xFF
        ring_u8 = (meta >> 19) & 0x0F
        pid_and_code = (w1 >> 32) & 0xFFFFFFFF
        pid = (pid_and_code >> 16) & 0xFFFF
        code = pid_and_code & 0xFFFF
        gen_id = w1 & 0xFFFFFFFF
        arg0 = (w2 >> 32) & 0xFFFFFFFF
        arg1 = w2 & 0xFFFFFFFF
        kind = TRACE_KINDS.get(kind_u8, f"Kind({kind_u8})")
        return DecodedEvent(
            line_no=line_no,
            boot_epoch=boot_epoch,
            wrap_epoch=wrap_epoch,
            format="trace_v2",
            ring=RINGS.get(ring_u8, f"R{ring_u8}"),
            severity=SEVS.get(sev_u8, f"S{sev_u8}"),
            kind=kind,
            seq=seq,
            parent_seq=parent_seq,
            slot=slot,
            pid=pid,
            code=code,
            gen_id=gen_id,
            arg0=arg0,
            arg1=arg1,
            tick_lo=tick_lo,
            origin=origin,
            site_id=site_id,
            site_name=site_name,
            site_loc=site_loc,
            drop_watermark=drop_wm,
            step_summary=format_event_step(kind, origin, slot, pid, code, gen_id, arg0, arg1),
            raw=raw.strip(),
        )
    reason = w0 & 0xFFFF
    ring_u8 = (w0 >> 16) & 0xFF
    slot = (w0 >> 24) & 0xFF
    pid = (w0 >> 32) & 0xFFFF
    parent_pid = (w0 >> 48) & 0xFFFF
    kind = f"LegacyReason({reason})"
    return DecodedEvent(
        line_no=line_no,
        boot_epoch=boot_epoch,
        wrap_epoch=wrap_epoch,
        format="legacy_lifecycle",
        ring=RINGS.get(ring_u8, f"R{ring_u8}"),
        severity="WRN" if reason != 0 else "INF",
        kind=kind,
        seq=w2 & 0xFFFFFFFF,
        parent_seq=0,
        slot=slot,
        pid=pid,
        code=reason,
        gen_id=parent_pid,
        arg0=(w1 >> 32) & 0xFFFFFFFF,
        arg1=w1 & 0xFFFFFFFF,
        tick_lo=tick_lo,
        origin=origin,
        site_id=site_id,
        site_name=site_name,
        site_loc=site_loc,
        drop_watermark=drop_wm,
        step_summary=f"{kind} slot={slot} pid={pid}",
        raw=raw.strip(),
    )


def decode_mem_ledger(
    line_no: int,
    boot_epoch: int,
    w0: int,
    w1: int,
    w2: int,
    w3: int,
    raw: str,
) -> MemLedgerSample:
    used_pages = w0 & 0xFFFFFFFF
    free_pages = (w0 >> 32) & 0xFFFFFFFF
    quarantined_pages = w1 & 0xFFFF
    scrubbed_pages_lo = (w1 >> 16) & 0xFFFF
    slot_committed = (w1 >> 32) & 0xFFFFFFFF
    slot_idx = w2 & 0xFF
    ev_kind_u8 = (w2 >> 8) & 0xFF
    pid = (w2 >> 16) & 0xFFFF
    gen_id = (w2 >> 32) & 0xFFFFFFFF
    tick_lo = w3 & 0xFFFFFFFF
    origin_id = (w3 >> 32) & 0xFF
    site_id = (w3 >> 40) & 0xFFFF
    verdict_u8 = (w3 >> 56) & 0xFF
    site_name, _ = DIAG_SITE_MAP.get(site_id, (f"Site(0x{site_id:04X})", "-"))
    ev_kind = MEM_EVENT_KINDS.get(ev_kind_u8, f"Kind({ev_kind_u8})")
    verdict = LEAK_VERDICTS.get(verdict_u8, f"Verdict({verdict_u8})")
    return MemLedgerSample(
        line_no=line_no,
        boot_epoch=boot_epoch,
        used_pages=used_pages,
        free_pages=free_pages,
        quarantined_pages=quarantined_pages,
        scrubbed_pages_lo=scrubbed_pages_lo,
        slot_committed_pages=slot_committed,
        slot_idx=slot_idx,
        event_kind=ev_kind,
        pid=pid,
        gen_id=gen_id,
        tick_lo=tick_lo,
        origin=ORIGINS.get(origin_id, f"origin.{origin_id}"),
        site_id=site_id,
        site_name=site_name,
        leak_verdict=verdict,
        step_summary=(
            f"mem[{ev_kind}] used={used_pages}p free={free_pages}p quar={quarantined_pages}p "
            f"slot={slot_idx} pid={pid} gen={gen_id} slot_pages={slot_committed}p verdict={verdict}"
        ),
        raw=raw.strip(),
    )


def _fmt_key(k: tuple[int, int, int]) -> str:
    return f"b{k[0]}:w{k[1]}:s{k[2]}"


class LiveAuditEngine:
    """Incremental 4-ring causal, 1-page memory conservation & UI/Input FSM auditor."""

    def __init__(self) -> None:
        self.events: list[DecodedEvent] = []
        self.mem_ledger: list[MemLedgerSample] = []
        self.anomalies: list[dict[str, Any]] = []
        self.uncertain_edges: list[dict[str, Any]] = []
        self.focus_timeline: list[dict[str, Any]] = []
        self.reclaim_ledger: list[dict[str, Any]] = []
        self.children_by_parent: dict[str, list[str]] = defaultdict(list)

        self.boot_epoch = 0
        self.seen_boot_boundary = False
        self.wrap_epoch = 0
        self.last_v2_seq: int | None = None
        self.last_drop_watermark = 0
        self.last_quarantined_pages = 0
        self.seen_keys: set[tuple[int, int, int]] = set()
        self.seqs_in_prior_boots: set[int] = set()
        self.seqs_in_current_boot: set[int] = set()

        self.open_replaces: dict[tuple[int, int, int], DecodedEvent] = {}
        self.open_modals: list[DecodedEvent] = []
        # (boot, slot, pid, gen) -> (pre_spawn_used_pages, spawn_committed_pages, mem_lifecycle_seq, active_keys_snapshot)
        self.spawn_mem_by_slot: dict[
            tuple[int, int, int, int], tuple[int, int, int, frozenset[tuple[int, int, int, int]]]
        ] = {}
        self.mem_lifecycle_seq = 0
        self.consecutive_denies = 0
        self.total_reclaimed_pages = 0
        # Menu SSOT desync detector: last (boot_epoch, open_bool, epoch, tick_lo, source)
        self.last_menu_sync: tuple[int, bool, int, int, int] | None = None
        # UI freeze, spawn-no-first-paint & focus-desync state
        self.last_click_xy: tuple[int, int, int] | None = None
        self.same_click_streak = 0
        self.same_click_flagged = False
        self.pending_gui_spawns: dict[tuple[int, int], tuple[int, int, int, int]] = {}
        self.reaped_pids: dict[int, set[int]] = defaultdict(set)
        self.live_pids: dict[int, set[int]] = defaultdict(set)
        self.current_focus_pid: int | None = None

    def _resolve_parent_key(
        self, cur_boot: int, cur_wrap: int, cur_seq: int, pseq: int
    ) -> tuple[int, int, int] | None:
        if (cur_boot, cur_wrap, pseq) in self.seen_keys:
            return (cur_boot, cur_wrap, pseq)
        if cur_wrap > 0 and pseq >= SEQ_WRAP_HIGH and cur_seq < SEQ_WRAP_LOW:
            prev_k = (cur_boot, cur_wrap - 1, pseq)
            if prev_k in self.seen_keys:
                return prev_k
        return None

    def _push_anomaly(self, new_anomalies: list[dict[str, Any]], cls: str, line_no: int, detail: str) -> None:
        rec = {"class": cls, "line": line_no, "boot_epoch": self.boot_epoch, "detail": detail}
        self.anomalies.append(rec)
        new_anomalies.append(rec)

    def feed_line(self, line_no: int, line: str) -> list[dict[str, Any]]:
        """Process one raw serial/COM2 line and return all newly emitted NDJSON records."""
        out: list[dict[str, Any]] = []
        new_anoms: list[dict[str, Any]] = []

        if RE_BOOT_BOUNDARY.search(line):
            if self.seen_boot_boundary or self.events or self.mem_ledger:
                self.seqs_in_prior_boots.update(self.seqs_in_current_boot)
                self.seqs_in_current_boot.clear()
                self.boot_epoch += 1
                self.wrap_epoch = 0
                self.last_v2_seq = None
                self.last_drop_watermark = 0
                self.last_quarantined_pages = 0
                self.consecutive_denies = 0
                self.last_menu_sync = None
                self.last_click_xy = None
                self.same_click_streak = 0
                self.same_click_flagged = False
                self.current_focus_pid = None
            self.seen_boot_boundary = True
            out.append({"type": "boot_boundary", "line": line_no, "boot_epoch": self.boot_epoch})
            return out

        if RE_TRAP.search(line) or RE_RESCUE_EVT.search(line):
            self._push_anomaly(new_anoms, "KERNEL_FAULT_OR_WATCHDOG", line_no, line.strip())
            out.append({"type": "fault", "line": line_no, "boot_epoch": self.boot_epoch, "raw": line.strip()})
            out.extend({"type": "anomaly", **a} for a in new_anoms)
            return out

        mm = RE_MEM_LEDGER.search(line)
        if mm:
            sample = decode_mem_ledger(
                line_no,
                self.boot_epoch,
                int(mm.group(1), 16),
                int(mm.group(2), 16),
                int(mm.group(3), 16),
                int(mm.group(4), 16),
                line,
            )
            self.mem_ledger.append(sample)
            if sample.quarantined_pages > self.last_quarantined_pages:
                self._push_anomaly(
                    new_anoms,
                    "MEM_QUARANTINE_GROWTH",
                    line_no,
                    (
                        f"quarantined_pages grew {self.last_quarantined_pages} -> {sample.quarantined_pages} "
                        f"at {sample.site_name} slot={sample.slot_idx} pid={sample.pid}"
                    ),
                )
            self.last_quarantined_pages = sample.quarantined_pages
            if sample.leak_verdict in ("LeakSuspected", "QuarantineRequired"):
                self._push_anomaly(
                    new_anoms,
                    "MEM_QUARANTINE_GROWTH",
                    line_no,
                    (
                        f"Ring 0 SlotLeakDetector verdict={sample.leak_verdict} "
                        f"slot={sample.slot_idx} pid={sample.pid} gen={sample.gen_id} "
                        f"pages={sample.slot_committed_pages}"
                    ),
                )
            skey = (self.boot_epoch, sample.slot_idx, sample.pid, sample.gen_id)
            if sample.event_kind == "Spawn":
                self.mem_lifecycle_seq += 1
                pre_used = max(0, sample.used_pages - sample.slot_committed_pages)
                other_active = frozenset(k for k in self.spawn_mem_by_slot if k[0] == self.boot_epoch)
                self.spawn_mem_by_slot[skey] = (
                    pre_used,
                    sample.slot_committed_pages,
                    self.mem_lifecycle_seq,
                    other_active,
                )
            elif sample.event_kind == "Reap":
                prev = self.spawn_mem_by_slot.pop(skey, None)
                self.mem_lifecycle_seq += 1
                if prev is not None:
                    pre_used, committed_at_spawn, spawn_lseq, spawn_other_active = prev
                    cur_other_active = frozenset(
                        k for k in self.spawn_mem_by_slot if k[0] == self.boot_epoch
                    )
                    if sample.slot_committed_pages < committed_at_spawn:
                        drift = committed_at_spawn - sample.slot_committed_pages
                        self._push_anomaly(
                            new_anoms,
                            "MEM_LEAK_CYCLE_DRIFT",
                            line_no,
                            (
                                f"Slot {sample.slot_idx} pid={sample.pid} gen={sample.gen_id} "
                                f"spawn_committed={committed_at_spawn} > reap_freed={sample.slot_committed_pages} "
                                f"(leaked {drift} page(s) = {drift * 4} KiB)"
                            ),
                        )
                    elif (
                        self.mem_lifecycle_seq == spawn_lseq + 1
                        or cur_other_active == spawn_other_active
                    ) and sample.used_pages > pre_used:
                        drift = sample.used_pages - pre_used
                        self._push_anomaly(
                            new_anoms,
                            "MEM_LEAK_CYCLE_DRIFT",
                            line_no,
                            (
                                f"Pool used_pages drifted {pre_used} -> {sample.used_pages} "
                                f"(+{drift} page(s) = {drift * 4} KiB outside slot ledger) across "
                                f"Spawn->Reap of slot={sample.slot_idx} pid={sample.pid} gen={sample.gen_id}"
                            ),
                        )
            out.append({"type": "mem_ledger", **asdict(sample)})
            out.extend({"type": "anomaly", **a} for a in new_anoms)
            return out

        m = RE_TELEM.search(line)
        if not m:
            return out
        w0 = int(m.group(1), 16)
        w1 = int(m.group(2), 16)
        w2 = int(m.group(3), 16)
        w3 = int(m.group(4), 16) if m.group(4) is not None else 0
        if (w0 & TRACE_V2_MARKER_BIT) != 0:
            raw_seq = (w0 >> 20) & 0xFFFFF
            if self.last_v2_seq is not None and raw_seq < self.last_v2_seq:
                if self.last_v2_seq >= SEQ_WRAP_HIGH and raw_seq < SEQ_WRAP_LOW:
                    self.wrap_epoch += 1
                else:
                    self.uncertain_edges.append(
                        {
                            "line": line_no,
                            "boot_epoch": self.boot_epoch,
                            "wrap_epoch": self.wrap_epoch,
                            "seq": raw_seq,
                            "parent_seq": w0 & 0xFFFFF,
                            "reason": "NON_MONOTONIC_SEQ",
                        }
                    )
                    self._push_anomaly(
                        new_anoms,
                        "CAUSAL_UNCERTAINTY",
                        line_no,
                        f"Non-monotonic TRACE_V2 seq={raw_seq} after prev={self.last_v2_seq} in boot={self.boot_epoch}",
                    )
            self.last_v2_seq = raw_seq

        ev = decode_lifecycle(line_no, self.boot_epoch, self.wrap_epoch, w0, w1, w2, w3, line)
        self.events.append(ev)

        if ev.drop_watermark > self.last_drop_watermark:
            self._push_anomaly(
                new_anoms,
                "TELEMETRY_DROP_OR_STALL",
                line_no,
                (
                    f"Telemetry drop_watermark increased {self.last_drop_watermark} -> {ev.drop_watermark} "
                    f"origin={ev.origin} site={ev.site_name}"
                ),
            )
            self.last_drop_watermark = ev.drop_watermark

        if ev.format == "trace_v2":
            self._audit_trace_v2_event(ev, new_anoms)
        elif ev.code in (3, 7, 8):
            self._push_anomaly(
                new_anoms,
                "KERNEL_FAULT_OR_WATCHDOG",
                line_no,
                f"Legacy lifecycle failure reason={ev.code} slot={ev.slot} pid={ev.pid}",
            )

        out.append({"type": "telemetry", **asdict(ev)})
        out.extend({"type": "anomaly", **a} for a in new_anoms)
        return out

    def _audit_trace_v2_event(self, ev: DecodedEvent, new_anoms: list[dict[str, Any]]) -> None:
        ev_key = (ev.boot_epoch, ev.wrap_epoch, ev.seq)
        if ev_key in self.seen_keys:
            self.uncertain_edges.append(
                {
                    "line": ev.line_no,
                    "boot_epoch": ev.boot_epoch,
                    "wrap_epoch": ev.wrap_epoch,
                    "seq": ev.seq,
                    "parent_seq": ev.parent_seq,
                    "reason": "DUPLICATE_SEQ",
                }
            )
            self._push_anomaly(new_anoms, "CAUSAL_UNCERTAINTY", ev.line_no, f"Duplicate TRACE_V2 key {_fmt_key(ev_key)}")
        self.seen_keys.add(ev_key)
        self.seqs_in_current_boot.add(ev.seq)

        resolved_parent: tuple[int, int, int] | None = None
        if ev.parent_seq != 0:
            resolved_parent = self._resolve_parent_key(ev.boot_epoch, ev.wrap_epoch, ev.seq, ev.parent_seq)
            if resolved_parent is not None:
                self.children_by_parent[_fmt_key(resolved_parent)].append(_fmt_key(ev_key))
            else:
                reason = (
                    "CROSS_BOOT_PARENT_COLLISION"
                    if ev.parent_seq in self.seqs_in_prior_boots
                    else "MISSING_PARENT_SEQ"
                )
                self.uncertain_edges.append(
                    {
                        "line": ev.line_no,
                        "boot_epoch": ev.boot_epoch,
                        "wrap_epoch": ev.wrap_epoch,
                        "seq": ev.seq,
                        "parent_seq": ev.parent_seq,
                        "reason": reason,
                    }
                )
                self._push_anomaly(
                    new_anoms,
                    "CAUSAL_UNCERTAINTY",
                    ev.line_no,
                    f"{reason}: {_fmt_key(ev_key)} references unresolved parent_seq={ev.parent_seq}",
                )

        if ev.kind in (
            "ConsoleFocusSwitch",
            "HotkeyToggleMenu",
            "HotkeyFocusCycle",
            "MenuStateSync",
            "PointerClickHit",
        ):
            self.focus_timeline.append(
                {
                    "boot_epoch": ev.boot_epoch,
                    "seq": ev.seq,
                    "kind": ev.kind,
                    "slot": ev.slot,
                    "pid": ev.pid,
                    "code": ev.code,
                    "step": ev.step_summary,
                }
            )

        if ev.kind in ("UiActionDispatch", "MenuStateSync", "ConsoleFocusSwitch", "ProcSpawn", "ProcReap"):
            self.last_click_xy = None
            self.same_click_streak = 0
            self.same_click_flagged = False

        if ev.kind == "ProcSpawn":
            if ev.pid != 0:
                self.live_pids[ev.boot_epoch].add(ev.pid)
                self.reaped_pids[ev.boot_epoch].discard(ev.pid)
            if ev.code in (1, 2) and ev.pid != 0:
                self.pending_gui_spawns[(ev.boot_epoch, ev.pid)] = (ev.line_no, ev.gen_id, 0, 0)
        elif ev.kind == "UiActionDispatch" or ev.kind == "MenuStateSync":
            self.pending_gui_spawns.pop((ev.boot_epoch, ev.pid), None)
        elif ev.kind == "CompositorFenceEvent":
            self.pending_gui_spawns.pop((ev.boot_epoch, ev.pid), None)
            if ev.code != 0 or (ev.arg0 > 0 and ev.arg1 == 0):
                self._push_anomaly(
                    new_anoms,
                    "GPUDRV_STALL",
                    ev.line_no,
                    f"CompositorFenceEvent stall/error pid={ev.pid} code={ev.code} arg0={ev.arg0} arg1={ev.arg1}",
                )
        elif ev.kind == "ConsoleFocusSwitch":
            self.current_focus_pid = ev.pid
            if ev.pid != 0 and ev.pid in self.reaped_pids[ev.boot_epoch] and ev.pid not in self.live_pids[ev.boot_epoch]:
                self._push_anomaly(
                    new_anoms,
                    "FOCUS_DESYNC",
                    ev.line_no,
                    f"ConsoleFocusSwitch targeted already-reaped pid={ev.pid} (slot={ev.slot})",
                )
        elif ev.kind == "PointerClickHit":
            px, py = ev.arg0 & 0xFFFF, (ev.arg0 >> 16) & 0xFFFF
            outcome = ev.arg1
            if self.open_modals and outcome != 5:
                self._push_anomaly(
                    new_anoms,
                    "FOCUS_DESYNC",
                    ev.line_no,
                    f"Non-modal PointerClickHit ({px},{py}) outcome={CLICK_OUTCOMES.get(outcome, outcome)} while Tier 7 modal open",
                )
            if outcome != 5:
                ck = (ev.boot_epoch, px, py)
                if ck == self.last_click_xy:
                    self.same_click_streak += 1
                    if self.same_click_streak >= 3 and not self.same_click_flagged:
                        self.same_click_flagged = True
                        self._push_anomaly(
                            new_anoms,
                            "UI_CLICK_STORM_FREEZE",
                            ev.line_no,
                            (
                                f"{self.same_click_streak} consecutive identical-coord clicks at ({px},{py}) "
                                f"on pid={ev.pid} gen={ev.gen_id} with 0 intervening UI actions/menu/focus changes"
                            ),
                        )
                else:
                    self.last_click_xy = ck
                    self.same_click_streak = 1
                    self.same_click_flagged = False
                pkey = (ev.boot_epoch, ev.pid)
                if pkey in self.pending_gui_spawns:
                    s_line, s_gen, clicks, flagged = self.pending_gui_spawns[pkey]
                    target_kind = (ev.code >> 8) & 0xFF
                    unresponsive_click = self.same_click_streak >= 3 or target_kind in (2, 3, 4, 5, 6)
                    if unresponsive_click:
                        clicks += 1
                    if (self.same_click_streak >= 3 or clicks >= 3) and flagged == 0:
                        flagged = 1
                        self._push_anomaly(
                            new_anoms,
                            "SPAWN_NO_FIRST_PAINT",
                            ev.line_no,
                            (
                                f"Dynamically spawned GUI pid={ev.pid} gen={s_gen} (spawned L{s_line}) "
                                f"unresponsive across clicks={max(clicks, self.same_click_streak)} "
                                f"with 0 UiActionDispatch/MenuStateSync/Fence response"
                            ),
                        )
                    self.pending_gui_spawns[pkey] = (s_line, s_gen, clicks, flagged)

        if ev.kind == "InputTransportSwitch" and ev.site_name == "R1DriverInputFallback":
            self._push_anomaly(
                new_anoms,
                "INPUT_FALLBACK_TO_PS2",
                ev.line_no,
                f"Input transport degraded from virtio-tablet-abs: {ev.step_summary}",
            )
        elif ev.kind == "MenuStateSync":
            cur_open = (ev.code & 0xFF) != 0
            cur_src = (ev.code >> 8) & 0xFF
            cur_ep = ev.arg0
            if self.last_menu_sync is not None:
                p_boot, p_open, p_ep, p_tick, p_src = self.last_menu_sync
                if p_boot == ev.boot_epoch and p_open == cur_open and p_ep == cur_ep:
                    self._push_anomaly(
                        new_anoms,
                        "MENU_STATE_DESYNC",
                        ev.line_no,
                        f"Duplicate MenuStateSync open={cur_open} epoch={cur_ep} source={MENU_SOURCES.get(cur_src, cur_src)}",
                    )
                elif (
                    p_boot == ev.boot_epoch
                    and p_open != cur_open
                    and p_src == 2
                    and cur_src == 5
                    and abs(ev.tick_lo - p_tick) <= 5
                ):
                    self._push_anomaly(
                        new_anoms,
                        "MENU_STATE_DESYNC",
                        ev.line_no,
                        f"Conflicting badge-click + desktop IDL menu double-toggle within {abs(ev.tick_lo - p_tick)} ticks",
                    )
            self.last_menu_sync = (ev.boot_epoch, cur_open, cur_ep, ev.tick_lo, cur_src)
        elif ev.kind == "ConsoleReplaceBegin":
            self.open_replaces[ev_key] = ev
        elif ev.kind == "ConsoleReplaceDone":
            if resolved_parent is not None and resolved_parent in self.open_replaces:
                self.open_replaces.pop(resolved_parent, None)
            else:
                self.uncertain_edges.append(
                    {
                        "line": ev.line_no,
                        "boot_epoch": ev.boot_epoch,
                        "wrap_epoch": ev.wrap_epoch,
                        "seq": ev.seq,
                        "parent_seq": ev.parent_seq,
                        "reason": "UNRESOLVED_REPLACE_PARENT",
                    }
                )
                self._push_anomaly(
                    new_anoms,
                    "CAUSAL_UNCERTAINTY",
                    ev.line_no,
                    f"ConsoleReplaceDone {_fmt_key(ev_key)} lacks resolved ConsoleReplaceBegin parent",
                )
            self.total_reclaimed_pages += ev.arg0
            self.reclaim_ledger.append(
                {
                    "boot_epoch": ev.boot_epoch,
                    "seq": ev.seq,
                    "kind": ev.kind,
                    "old_pid": ev.arg1,
                    "new_pid": ev.pid,
                    "freed_pages": ev.arg0,
                }
            )
            if ev.arg0 == 0:
                self._push_anomaly(
                    new_anoms,
                    "MISSING_MEMORY_RECLAIM",
                    ev.line_no,
                    f"ConsoleReplaceDone {_fmt_key(ev_key)} reported 0 freed pages",
                )
        elif ev.kind == "ProcReap":
            if ev.pid != 0:
                self.live_pids[ev.boot_epoch].discard(ev.pid)
                self.reaped_pids[ev.boot_epoch].add(ev.pid)
            self.pending_gui_spawns.pop((ev.boot_epoch, ev.pid), None)
            self.total_reclaimed_pages += ev.arg0
            self.reclaim_ledger.append(
                {
                    "boot_epoch": ev.boot_epoch,
                    "seq": ev.seq,
                    "kind": ev.kind,
                    "pid": ev.pid,
                    "freed_pages": ev.arg0,
                }
            )
        elif ev.kind == "T2ModalOpen":
            self.open_modals.append(ev)
        elif ev.kind == "T2ModalDecide":
            if self.open_modals:
                self.open_modals.pop()
            else:
                self._push_anomaly(
                    new_anoms,
                    "STATE_MACHINE_ILLEGAL_EDGE",
                    ev.line_no,
                    f"T2ModalDecide {_fmt_key(ev_key)} without matching T2ModalOpen",
                )
        elif ev.kind in ("ConsoleLaunchDenied", "IdlCallReject"):
            self.consecutive_denies += 1
            if resolved_parent is not None and resolved_parent in self.open_replaces:
                self.open_replaces.pop(resolved_parent, None)
            if self.consecutive_denies >= 3:
                self._push_anomaly(
                    new_anoms,
                    "DENIED_LAUNCH_STORM",
                    ev.line_no,
                    f"{self.consecutive_denies} consecutive {ev.kind} (code={ev.code}, site={ev.site_name})",
                )
        elif ev.kind in ("WatchdogL3Kill", "Ring2Fault", "DriverFault", "LeakVerdictChanged"):
            self._push_anomaly(
                new_anoms,
                "KERNEL_FAULT_OR_WATCHDOG",
                ev.line_no,
                f"{ev.kind} on slot={ev.slot} pid={ev.pid} code={ev.code} site={ev.site_name} ({ev.site_loc})",
            )
        if ev.kind not in ("ConsoleLaunchDenied", "IdlCallReject"):
            self.consecutive_denies = 0

    def finalize(self) -> dict[str, Any]:
        for ev_key, ev in self.open_replaces.items():
            self.anomalies.append(
                {
                    "class": "UNPAIRED_CONSOLE_REPLACE",
                    "line": ev.line_no,
                    "boot_epoch": ev.boot_epoch,
                    "detail": f"ConsoleReplaceBegin {_fmt_key(ev_key)} slot={ev.slot} pid={ev.pid} never completed",
                }
            )
        for ev in self.open_modals:
            self.anomalies.append(
                {
                    "class": "UNPAIRED_T2_MODAL",
                    "line": ev.line_no,
                    "boot_epoch": ev.boot_epoch,
                    "detail": f"T2ModalOpen boot={ev.boot_epoch} seq={ev.seq} never closed",
                }
            )
        return {
            "boot_epochs": self.boot_epoch + 1,
            "total_events": len(self.events),
            "trace_v2_events": sum(1 for e in self.events if e.format == "trace_v2"),
            "legacy_events": sum(1 for e in self.events if e.format == "legacy_lifecycle"),
            "mem_ledger_events": len(self.mem_ledger),
            "total_reclaimed_pages": self.total_reclaimed_pages,
            "focus_transitions": len(self.focus_timeline),
            "last_tick_lo": max(
                [0]
                + [e.tick_lo for e in self.events]
                + [m.tick_lo for m in self.mem_ledger]
            ),
            "current_focus_pid": self.current_focus_pid,
            "live_pids": sorted(self.live_pids[self.boot_epoch]),
            "pending_gui_spawns": len(self.pending_gui_spawns),
            "uncertain_edge_count": len(self.uncertain_edges),
            "uncertain_edges": self.uncertain_edges,
            "anomaly_count": len(self.anomalies),
            "anomalies": self.anomalies,
            "causal_children": dict(self.children_by_parent),
            "focus_timeline": self.focus_timeline,
            "reclaim_ledger": self.reclaim_ledger,
            "mem_ledger": [asdict(m) for m in self.mem_ledger],
            "events": [asdict(e) for e in self.events],
        }


def analyze_log(text: str) -> dict[str, Any]:
    engine = LiveAuditEngine()
    for idx, line in enumerate(text.splitlines(), start=1):
        engine.feed_line(idx, line)
    return engine.finalize()


def _format_step_line(rec: dict[str, Any]) -> str:
    rtype = rec["type"]
    if rtype == "boot_boundary":
        return f"[L{rec['line']:04d} b{rec['boot_epoch']}] === BOOT BOUNDARY ==="
    if rtype == "anomaly":
        return f"[L{rec['line']:04d} b{rec.get('boot_epoch', 0)}] [ANOMALY:{rec['class']}] {rec['detail']}"
    if rtype == "fault":
        return f"[L{rec['line']:04d} b{rec['boot_epoch']}] [FAULT] {rec['raw']}"
    if rtype == "mem_ledger":
        return f"[L{rec['line_no']:04d} b{rec['boot_epoch']} t={rec['tick_lo']}] {rec['step_summary']}"
    return (
        f"[L{rec['line_no']:04d} b{rec['boot_epoch']} t={rec['tick_lo']}] "
        f"[{rec['ring']}/{rec['severity']}] seq={rec['seq']} pseq={rec['parent_seq']} {rec['step_summary']}"
    )


def export_qmp_replay(report: dict[str, Any], fb_w: int = 1920, fb_h: int = 1080) -> list[dict[str, Any]]:
    """Convert discrete COM2 PointerClickHit/Hotkey events into deterministic QEMU QMP commands."""
    cmds: list[dict[str, Any]] = []
    max_x = max(fb_w - 1, 1)
    max_y = max(fb_h - 1, 1)
    for ev in report["events"]:
        kind = ev["kind"]
        if kind == "PointerClickHit":
            px, py = ev["arg0"] & 0xFFFF, (ev["arg0"] >> 16) & 0xFFFF
            ax = min(32767, max(0, round(px * 32767 / max_x)))
            ay = min(32767, max(0, round(py * 32767 / max_y)))
            cmds.append(
                {
                    "execute": "input-send-event",
                    "arguments": {
                        "events": [
                            {"type": "abs", "data": {"axis": "x", "value": ax}},
                            {"type": "abs", "data": {"axis": "y", "value": ay}},
                        ]
                    },
                }
            )
            cmds.append(
                {
                    "execute": "input-send-event",
                    "arguments": {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]},
                }
            )
            cmds.append(
                {
                    "execute": "input-send-event",
                    "arguments": {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]},
                }
            )
        elif kind == "HotkeyToggleMenu":
            cmds.append(
                {
                    "execute": "send-key",
                    "arguments": {
                        "keys": [
                            {"type": "qcode", "data": "meta_l"},
                            {"type": "qcode", "data": "x"},
                        ],
                        "hold-time": 80,
                    },
                }
            )
        elif kind == "HotkeyFocusCycle":
            cmds.append(
                {
                    "execute": "send-key",
                    "arguments": {
                        "keys": [
                            {"type": "qcode", "data": "alt"},
                            {"type": "qcode", "data": "tab"},
                        ],
                        "hold-time": 80,
                    },
                }
            )
    return cmds


def follow_stream(path: str, ndjson: bool, steps: bool) -> int:
    """Real-time AI-Agent stream follower with live incremental anomaly alerts & summary on exit."""
    engine = LiveAuditEngine()
    line_no = 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        try:
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.05)
                    continue
                line_no += 1
                for rec in engine.feed_line(line_no, line):
                    if ndjson:
                        print(json.dumps(rec, separators=(",", ":")), flush=True)
                    elif steps:
                        print(_format_step_line(rec), flush=True)
                    else:
                        print(f"[L{line_no:04d} b{engine.boot_epoch}] {rec['type']}: {_format_step_line(rec)}", flush=True)
        except KeyboardInterrupt:
            rep = engine.finalize()
            if ndjson:
                print(
                    json.dumps(
                        {
                            "type": "summary",
                            "boot_epochs": rep["boot_epochs"],
                            "total_events": rep["total_events"],
                            "anomaly_count": rep["anomaly_count"],
                        },
                        separators=(",", ":"),
                    ),
                    flush=True,
                )
            else:
                print(
                    f"\n[trace_replay --follow] events={rep['total_events']} "
                    f"mem_ledger={rep['mem_ledger_events']} anomalies={rep['anomaly_count']}",
                    flush=True,
                )
            return 1 if rep["anomaly_count"] > 0 else 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="GateOS 4-ring telemetry, 1-page leak & FSM auditor")
    ap.add_argument("log_path", help="Path to COM1/COM2 log file (or '-' for stdin)")
    ap.add_argument("--json", action="store_true", help="Emit full machine-readable JSON report")
    ap.add_argument("--ndjson", action="store_true", help="Emit one JSON object per event/mem_ledger/anomaly")
    ap.add_argument("--steps", action="store_true", help="Print concise 1-line-per-step semantic trace")
    ap.add_argument("--follow", action="store_true", help="Continuously tail live telemetry file for AI Agents")
    ap.add_argument("--diagnose-hang", action="store_true", help="Print structured hang/leak diagnostic summary")
    ap.add_argument("--strict", action="store_true", help="Exit 1 if any hang/leak/fault anomaly is found")
    ap.add_argument("--export-qmp", metavar="OUT_JSON", help="Export deterministic QMP replay command list")
    ap.add_argument("--fb-w", type=int, default=1920, help="Framebuffer width for --export-qmp scaling")
    ap.add_argument("--fb-h", type=int, default=1080, help="Framebuffer height for --export-qmp scaling")
    args = ap.parse_args(argv)

    if args.follow:
        if args.log_path == "-":
            print("ERROR: --follow requires a file path, not '-'", file=sys.stderr)
            return 2
        while not os.path.exists(args.log_path):
            time.sleep(0.05)
        return follow_stream(args.log_path, args.ndjson, args.steps)

    if args.log_path == "-":
        text = sys.stdin.read()
    else:
        with open(args.log_path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()

    report = analyze_log(text)
    if args.export_qmp:
        qmp_cmds = export_qmp_replay(report, fb_w=args.fb_w, fb_h=args.fb_h)
        with open(args.export_qmp, "w", encoding="utf-8") as qf:
            json.dump(qmp_cmds, qf, indent=2)
    if args.ndjson:
        for e in report["events"]:
            print(json.dumps({"type": "telemetry", **e}, separators=(",", ":")))
        for m in report["mem_ledger"]:
            print(json.dumps({"type": "mem_ledger", **m}, separators=(",", ":")))
        for a in report["anomalies"]:
            print(json.dumps({"type": "anomaly", **a}, separators=(",", ":")))
        print(
            json.dumps(
                {
                    "type": "summary",
                    "boot_epochs": report["boot_epochs"],
                    "total_events": report["total_events"],
                    "trace_v2_events": report["trace_v2_events"],
                    "legacy_events": report["legacy_events"],
                    "mem_ledger_events": report["mem_ledger_events"],
                    "anomaly_count": report["anomaly_count"],
                },
                separators=(",", ":"),
            )
        )
    elif args.json:
        print(json.dumps(report, indent=2))
    elif args.steps:
        merged: list[tuple[int, dict[str, Any]]] = []
        for e in report["events"]:
            merged.append((e["line_no"], {"type": "telemetry", **e}))
        for m in report["mem_ledger"]:
            merged.append((m["line_no"], {"type": "mem_ledger", **m}))
        for a in report["anomalies"]:
            merged.append((a["line"], {"type": "anomaly", **a}))
        merged.sort(key=lambda item: item[0])
        for _, rec in merged:
            print(_format_step_line(rec))
    else:
        print(
            f"[trace_replay] boots={report['boot_epochs']} events={report['total_events']} "
            f"(trace_v2={report['trace_v2_events']}, legacy={report['legacy_events']}) "
            f"mem_ledger={report['mem_ledger_events']} "
            f"focus_transitions={report['focus_transitions']} "
            f"reclaimed_pages={report['total_reclaimed_pages']} "
            f"uncertain_edges={report['uncertain_edge_count']} "
            f"anomalies={report['anomaly_count']}"
        )
        if args.diagnose_hang or report["anomaly_count"] > 0:
            print(
                f"  [hang-diag] last_tick_lo={report['last_tick_lo']} "
                f"focus_pid={report['current_focus_pid']} "
                f"live_pids={report['live_pids']} "
                f"pending_gui_spawns={report['pending_gui_spawns']}"
            )
            for e in report["events"]:
                print(
                    f"  L{e['line_no']:04d} b{e['boot_epoch']}:w{e['wrap_epoch']} [{e['ring']}/{e['severity']}] "
                    f"seq={e['seq']} pseq={e['parent_seq']} {e['kind']} "
                    f"origin={e['origin']} site={e['site_name']} tick={e['tick_lo']} drop={e['drop_watermark']} "
                    f"| {e['step_summary']}"
                )
            for m in report["mem_ledger"]:
                print(f"  L{m['line_no']:04d} b{m['boot_epoch']} t={m['tick_lo']} {m['step_summary']}")
            for a in report["anomalies"]:
                print(f"  [ANOMALY:{a['class']}] L{a['line']}: {a['detail']}")

    if args.strict and report["anomaly_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
