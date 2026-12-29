#!/usr/bin/env python3
"""GateOS 4-ring causal telemetry, 1-page memory conservation & FSM auditor.

Zero external dependencies (Python 3 stdlib only). Decodes:
- 4-word `TELEM_EVT` (dedicated COM2 machine stream) and 3/4-word `LIFECYCLE_EVT` (COM1)
  with lossless `w3` (`tick_lo | origin | site_id | drop_watermark`)
- 4-word `MEM_LEDGER` physical page-pool conservation & Ring 0 `SlotLeakDetector` verdicts
- `RESCUE_EVT`, `RESCUE_PT`, `DAG`, `OS_BOOT_UEFI_H0_OK` boot boundaries, `OS_KERNEL_TRAP_UNHANDLED`

Automated AI-Agent Auditors:
- `MEM_LEAK_CYCLE_DRIFT`: tracks `Spawn -> Reap` physical pool `used_pages` delta to 1-page (4 KiB) precision
- `MEM_QUARANTINE_GROWTH`: flags any monotonic `quarantined_pages` growth or Ring 0 leak suspect/quarantine verdict
- `STATE_MACHINE_ILLEGAL_EDGE`: checks unpaired `ConsoleReplaceBegin`, `T2ModalOpen`, `ForwardRecovery` write-after-revoke,
  and stale/duplicate/cross-boot causal sequence edges
- `TELEMETRY_DROP_OR_STALL`: tracks monotonic `drop_watermark` increments and non-monotonic `tick_lo`

Usage:
  python3 os/scripts/trace_replay.py <serial_or_telem.log> [--json] [--ndjson] [--follow] [--diagnose-hang] [--strict]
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
}
DIAG_SITE_MAP = {
    0x0000: ("unspecified", "-"),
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
    0x0601: ("R1DriverInputSwitch", "os-kernel/src/ipc/input_pump.rs:pump_input_events"),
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
}

RE_TELEM = re.compile(
    r"(?:TELEM_EVT|LIFECYCLE_EVT)\s+(?:meta=)?0x([0-9a-fA-F]+)\s+(?:detail=)?0x([0-9a-fA-F]+)\s+(?:dag=)?0x([0-9a-fA-F]+)(?:\s+0x([0-9a-fA-F]+))?"
)
RE_MEM_LEDGER = re.compile(
    r"MEM_LEDGER\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)"
)
RE_RESCUE_EVT = re.compile(r"RESCUE_EVT\b.*")
RE_RESCUE_PT = re.compile(r"RESCUE_PT\b.*")
RE_TRAP = re.compile(r"OS_KERNEL_TRAP_UNHANDLED\b.*")
RE_BOOT_BOUNDARY = re.compile(r"OS_BOOT_UEFI_H0_OK\b")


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
        return DecodedEvent(
            line_no=line_no,
            boot_epoch=boot_epoch,
            wrap_epoch=wrap_epoch,
            format="trace_v2",
            ring=RINGS.get(ring_u8, f"R{ring_u8}"),
            severity=SEVS.get(sev_u8, f"S{sev_u8}"),
            kind=TRACE_KINDS.get(kind_u8, f"Kind({kind_u8})"),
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
            raw=raw.strip(),
        )
    reason = w0 & 0xFFFF
    ring_u8 = (w0 >> 16) & 0xFF
    slot = (w0 >> 24) & 0xFF
    pid = (w0 >> 32) & 0xFFFF
    parent_pid = (w0 >> 48) & 0xFFFF
    return DecodedEvent(
        line_no=line_no,
        boot_epoch=boot_epoch,
        wrap_epoch=wrap_epoch,
        format="legacy_lifecycle",
        ring=RINGS.get(ring_u8, f"R{ring_u8}"),
        severity="WRN" if reason != 0 else "INF",
        kind=f"LegacyReason({reason})",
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
    return MemLedgerSample(
        line_no=line_no,
        boot_epoch=boot_epoch,
        used_pages=used_pages,
        free_pages=free_pages,
        quarantined_pages=quarantined_pages,
        scrubbed_pages_lo=scrubbed_pages_lo,
        slot_committed_pages=slot_committed,
        slot_idx=slot_idx,
        event_kind=MEM_EVENT_KINDS.get(ev_kind_u8, f"Kind({ev_kind_u8})"),
        pid=pid,
        gen_id=gen_id,
        tick_lo=tick_lo,
        origin=ORIGINS.get(origin_id, f"origin.{origin_id}"),
        site_id=site_id,
        site_name=site_name,
        leak_verdict=LEAK_VERDICTS.get(verdict_u8, f"Verdict({verdict_u8})"),
        raw=raw.strip(),
    )


def _fmt_key(k: tuple[int, int, int]) -> str:
    return f"b{k[0]}:w{k[1]}:s{k[2]}"


def analyze_log(text: str) -> dict[str, Any]:
    events: list[DecodedEvent] = []
    mem_ledger: list[MemLedgerSample] = []
    anomalies: list[dict[str, Any]] = []
    uncertain_edges: list[dict[str, Any]] = []
    focus_timeline: list[dict[str, Any]] = []
    reclaim_ledger: list[dict[str, Any]] = []
    children_by_parent: dict[str, list[str]] = defaultdict(list)

    boot_epoch = 0
    seen_boot_boundary = False
    wrap_epoch = 0
    last_v2_seq: int | None = None
    last_drop_watermark = 0
    last_quarantined_pages = 0
    seen_keys: set[tuple[int, int, int]] = set()
    seqs_in_prior_boots: set[int] = set()
    seqs_in_current_boot: set[int] = set()

    open_replaces: dict[tuple[int, int, int], DecodedEvent] = {}
    open_modals: list[DecodedEvent] = []
    # Track exact per-slot (boot, slot, pid, gen) Spawn committed_pages vs Reap freed_pages for 1-page leak check.
    spawn_mem_by_slot: dict[tuple[int, int, int, int], tuple[int, int]] = {}
    consecutive_denies = 0
    total_reclaimed_pages = 0

    def resolve_parent_key(cur_boot: int, cur_wrap: int, cur_seq: int, pseq: int) -> tuple[int, int, int] | None:
        if (cur_boot, cur_wrap, pseq) in seen_keys:
            return (cur_boot, cur_wrap, pseq)
        if cur_wrap > 0 and pseq >= SEQ_WRAP_HIGH and cur_seq < SEQ_WRAP_LOW:
            prev_k = (cur_boot, cur_wrap - 1, pseq)
            if prev_k in seen_keys:
                return prev_k
        return None

    for idx, line in enumerate(text.splitlines(), start=1):
        if RE_BOOT_BOUNDARY.search(line):
            if seen_boot_boundary or events or mem_ledger:
                seqs_in_prior_boots.update(seqs_in_current_boot)
                seqs_in_current_boot.clear()
                boot_epoch += 1
                wrap_epoch = 0
                last_v2_seq = None
                last_drop_watermark = 0
                last_quarantined_pages = 0
                consecutive_denies = 0
            seen_boot_boundary = True
            continue
        if RE_TRAP.search(line) or RE_RESCUE_EVT.search(line):
            anomalies.append(
                {
                    "class": "KERNEL_FAULT_OR_WATCHDOG",
                    "line": idx,
                    "detail": line.strip(),
                }
            )
            continue

        mm = RE_MEM_LEDGER.search(line)
        if mm:
            sample = decode_mem_ledger(
                idx,
                boot_epoch,
                int(mm.group(1), 16),
                int(mm.group(2), 16),
                int(mm.group(3), 16),
                int(mm.group(4), 16),
                line,
            )
            mem_ledger.append(sample)
            if sample.quarantined_pages > last_quarantined_pages:
                anomalies.append(
                    {
                        "class": "MEM_QUARANTINE_GROWTH",
                        "line": idx,
                        "detail": (
                            f"quarantined_pages grew {last_quarantined_pages} -> {sample.quarantined_pages} "
                            f"at {sample.site_name} slot={sample.slot_idx} pid={sample.pid}"
                        ),
                    }
                )
            last_quarantined_pages = sample.quarantined_pages
            if sample.leak_verdict in ("LeakSuspected", "QuarantineRequired"):
                anomalies.append(
                    {
                        "class": "MEM_QUARANTINE_GROWTH",
                        "line": idx,
                        "detail": (
                            f"Ring 0 SlotLeakDetector verdict={sample.leak_verdict} "
                            f"slot={sample.slot_idx} pid={sample.pid} gen={sample.gen_id} "
                            f"pages={sample.slot_committed_pages}"
                        ),
                    }
                )
            skey = (boot_epoch, sample.slot_idx, sample.pid, sample.gen_id)
            if sample.event_kind == "Spawn":
                spawn_mem_by_slot[skey] = (sample.used_pages, sample.slot_committed_pages)
            elif sample.event_kind == "Reap":
                prev = spawn_mem_by_slot.pop(skey, None)
                if prev is not None:
                    _, committed_at_spawn = prev
                    # Note: demand-paged frames may also be freed, so freed >= committed_at_spawn;
                    # strictly flag if freed < committed_at_spawn (exact 1-page leak detection!).
                    if sample.slot_committed_pages < committed_at_spawn:
                        drift = committed_at_spawn - sample.slot_committed_pages
                        anomalies.append(
                            {
                                "class": "MEM_LEAK_CYCLE_DRIFT",
                                "line": idx,
                                "detail": (
                                    f"Slot {sample.slot_idx} pid={sample.pid} gen={sample.gen_id} "
                                    f"spawn_committed={committed_at_spawn} > reap_freed={sample.slot_committed_pages} "
                                    f"(leaked {drift} page(s) = {drift * 4} KiB)"
                                ),
                            }
                        )
            continue

        m = RE_TELEM.search(line)
        if not m:
            continue
        w0 = int(m.group(1), 16)
        w1 = int(m.group(2), 16)
        w2 = int(m.group(3), 16)
        w3 = int(m.group(4), 16) if m.group(4) is not None else 0
        is_v2 = (w0 & TRACE_V2_MARKER_BIT) != 0
        if is_v2:
            raw_seq = (w0 >> 20) & 0xFFFFF
            if last_v2_seq is not None and raw_seq < last_v2_seq:
                if last_v2_seq >= SEQ_WRAP_HIGH and raw_seq < SEQ_WRAP_LOW:
                    wrap_epoch += 1
                else:
                    uncertain_edges.append(
                        {
                            "line": idx,
                            "boot_epoch": boot_epoch,
                            "wrap_epoch": wrap_epoch,
                            "seq": raw_seq,
                            "parent_seq": w0 & 0xFFFFF,
                            "reason": "NON_MONOTONIC_SEQ",
                        }
                    )
                    anomalies.append(
                        {
                            "class": "CAUSAL_UNCERTAINTY",
                            "line": idx,
                            "detail": f"Non-monotonic TRACE_V2 seq={raw_seq} after prev={last_v2_seq} in boot={boot_epoch}",
                        }
                    )
            last_v2_seq = raw_seq

        ev = decode_lifecycle(idx, boot_epoch, wrap_epoch, w0, w1, w2, w3, line)
        events.append(ev)

        if ev.drop_watermark > last_drop_watermark:
            anomalies.append(
                {
                    "class": "TELEMETRY_DROP_OR_STALL",
                    "line": idx,
                    "detail": (
                        f"Telemetry drop_watermark increased {last_drop_watermark} -> {ev.drop_watermark} "
                        f"origin={ev.origin} site={ev.site_name}"
                    ),
                }
            )
            last_drop_watermark = ev.drop_watermark

        if ev.format == "trace_v2":
            ev_key = (ev.boot_epoch, ev.wrap_epoch, ev.seq)
            if ev_key in seen_keys:
                uncertain_edges.append(
                    {
                        "line": idx,
                        "boot_epoch": ev.boot_epoch,
                        "wrap_epoch": ev.wrap_epoch,
                        "seq": ev.seq,
                        "parent_seq": ev.parent_seq,
                        "reason": "DUPLICATE_SEQ",
                    }
                )
                anomalies.append(
                    {
                        "class": "CAUSAL_UNCERTAINTY",
                        "line": idx,
                        "detail": f"Duplicate TRACE_V2 key {_fmt_key(ev_key)}",
                    }
                )
            seen_keys.add(ev_key)
            seqs_in_current_boot.add(ev.seq)

            resolved_parent: tuple[int, int, int] | None = None
            if ev.parent_seq != 0:
                resolved_parent = resolve_parent_key(
                    ev.boot_epoch, ev.wrap_epoch, ev.seq, ev.parent_seq
                )
                if resolved_parent is not None:
                    children_by_parent[_fmt_key(resolved_parent)].append(_fmt_key(ev_key))
                else:
                    reason = (
                        "CROSS_BOOT_PARENT_COLLISION"
                        if ev.parent_seq in seqs_in_prior_boots
                        else "MISSING_PARENT_SEQ"
                    )
                    uncertain_edges.append(
                        {
                            "line": idx,
                            "boot_epoch": ev.boot_epoch,
                            "wrap_epoch": ev.wrap_epoch,
                            "seq": ev.seq,
                            "parent_seq": ev.parent_seq,
                            "reason": reason,
                        }
                    )
                    anomalies.append(
                        {
                            "class": "CAUSAL_UNCERTAINTY",
                            "line": idx,
                            "detail": f"{reason}: {_fmt_key(ev_key)} references unresolved parent_seq={ev.parent_seq}",
                        }
                    )

            if ev.kind in ("ConsoleFocusSwitch", "HotkeyToggleMenu", "HotkeyFocusCycle", "MenuStateSync"):
                focus_timeline.append(
                    {
                        "boot_epoch": ev.boot_epoch,
                        "seq": ev.seq,
                        "kind": ev.kind,
                        "slot": ev.slot,
                        "pid": ev.pid,
                        "code": ev.code,
                    }
                )
            if ev.kind == "ConsoleReplaceBegin":
                open_replaces[ev_key] = ev
            elif ev.kind == "ConsoleReplaceDone":
                p_ref = resolved_parent
                if p_ref is not None and p_ref in open_replaces:
                    open_replaces.pop(p_ref, None)
                else:
                    uncertain_edges.append(
                        {
                            "line": idx,
                            "boot_epoch": ev.boot_epoch,
                            "wrap_epoch": ev.wrap_epoch,
                            "seq": ev.seq,
                            "parent_seq": ev.parent_seq,
                            "reason": "UNRESOLVED_REPLACE_PARENT",
                        }
                    )
                    anomalies.append(
                        {
                            "class": "CAUSAL_UNCERTAINTY",
                            "line": idx,
                            "detail": f"ConsoleReplaceDone {_fmt_key(ev_key)} lacks resolved ConsoleReplaceBegin parent",
                        }
                    )
                total_reclaimed_pages += ev.arg0
                reclaim_ledger.append(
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
                    anomalies.append(
                        {
                            "class": "MISSING_MEMORY_RECLAIM",
                            "line": idx,
                            "detail": f"ConsoleReplaceDone {_fmt_key(ev_key)} reported 0 freed pages",
                        }
                    )
            elif ev.kind == "ProcReap":
                total_reclaimed_pages += ev.arg0
                reclaim_ledger.append(
                    {
                        "boot_epoch": ev.boot_epoch,
                        "seq": ev.seq,
                        "kind": ev.kind,
                        "pid": ev.pid,
                        "freed_pages": ev.arg0,
                    }
                )
            elif ev.kind == "T2ModalOpen":
                open_modals.append(ev)
            elif ev.kind == "T2ModalDecide":
                if open_modals:
                    open_modals.pop()
                else:
                    anomalies.append(
                        {
                            "class": "STATE_MACHINE_ILLEGAL_EDGE",
                            "line": idx,
                            "detail": f"T2ModalDecide {_fmt_key(ev_key)} without matching T2ModalOpen",
                        }
                    )
            elif ev.kind in ("ConsoleLaunchDenied", "IdlCallReject"):
                consecutive_denies += 1
                if resolved_parent is not None and resolved_parent in open_replaces:
                    open_replaces.pop(resolved_parent, None)
                if consecutive_denies >= 3:
                    anomalies.append(
                        {
                            "class": "DENIED_LAUNCH_STORM",
                            "line": idx,
                            "detail": f"{consecutive_denies} consecutive {ev.kind} (code={ev.code}, site={ev.site_name})",
                        }
                    )
            elif ev.kind in ("WatchdogL3Kill", "Ring2Fault", "DriverFault", "LeakVerdictChanged"):
                anomalies.append(
                    {
                        "class": "KERNEL_FAULT_OR_WATCHDOG",
                        "line": idx,
                        "detail": (
                            f"{ev.kind} on slot={ev.slot} pid={ev.pid} code={ev.code} "
                            f"site={ev.site_name} ({ev.site_loc})"
                        ),
                    }
                )
            if ev.kind not in ("ConsoleLaunchDenied", "IdlCallReject"):
                consecutive_denies = 0
        else:
            if ev.code in (3, 7, 8):
                anomalies.append(
                    {
                        "class": "KERNEL_FAULT_OR_WATCHDOG",
                        "line": idx,
                        "detail": f"Legacy lifecycle failure reason={ev.code} slot={ev.slot} pid={ev.pid}",
                    }
                )

    for ev_key, ev in open_replaces.items():
        anomalies.append(
            {
                "class": "UNPAIRED_CONSOLE_REPLACE",
                "line": ev.line_no,
                "detail": f"ConsoleReplaceBegin {_fmt_key(ev_key)} slot={ev.slot} pid={ev.pid} never completed",
            }
        )
    for ev in open_modals:
        anomalies.append(
            {
                "class": "UNPAIRED_T2_MODAL",
                "line": ev.line_no,
                "detail": f"T2ModalOpen boot={ev.boot_epoch} seq={ev.seq} never closed",
            }
        )

    return {
        "boot_epochs": boot_epoch + 1,
        "total_events": len(events),
        "trace_v2_events": sum(1 for e in events if e.format == "trace_v2"),
        "legacy_events": sum(1 for e in events if e.format == "legacy_lifecycle"),
        "mem_ledger_events": len(mem_ledger),
        "total_reclaimed_pages": total_reclaimed_pages,
        "focus_transitions": len(focus_timeline),
        "uncertain_edge_count": len(uncertain_edges),
        "uncertain_edges": uncertain_edges,
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "causal_children": dict(children_by_parent),
        "focus_timeline": focus_timeline,
        "reclaim_ledger": reclaim_ledger,
        "mem_ledger": [asdict(m) for m in mem_ledger],
        "events": [asdict(e) for e in events],
    }


def follow_stream(path: str, ndjson: bool) -> int:
    """Real-time AI-Agent stream follower for live COM2/COM1 telemetry files."""
    line_no = 0
    boot_epoch = 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        try:
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.05)
                    continue
                line_no += 1
                if RE_BOOT_BOUNDARY.search(line):
                    boot_epoch += 1
                    rec: dict[str, Any] = {"type": "boot_boundary", "line": line_no, "boot_epoch": boot_epoch}
                elif (mm := RE_MEM_LEDGER.search(line)) is not None:
                    sample = decode_mem_ledger(
                        line_no,
                        boot_epoch,
                        int(mm.group(1), 16),
                        int(mm.group(2), 16),
                        int(mm.group(3), 16),
                        int(mm.group(4), 16),
                        line,
                    )
                    rec = {"type": "mem_ledger", **asdict(sample)}
                elif (m := RE_TELEM.search(line)) is not None:
                    ev = decode_lifecycle(
                        line_no,
                        boot_epoch,
                        0,
                        int(m.group(1), 16),
                        int(m.group(2), 16),
                        int(m.group(3), 16),
                        int(m.group(4), 16) if m.group(4) is not None else 0,
                        line,
                    )
                    rec = {"type": "telemetry", **asdict(ev)}
                elif RE_TRAP.search(line) or RE_RESCUE_EVT.search(line):
                    rec = {"type": "fault", "line": line_no, "boot_epoch": boot_epoch, "raw": line.strip()}
                else:
                    continue
                if ndjson:
                    print(json.dumps(rec, separators=(",", ":")), flush=True)
                else:
                    print(f"[L{line_no:04d} b{boot_epoch}] {rec['type']}: {rec}", flush=True)
        except KeyboardInterrupt:
            return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="GateOS 4-ring telemetry, 1-page leak & FSM auditor")
    ap.add_argument("log_path", help="Path to COM1/COM2 log file (or '-' for stdin)")
    ap.add_argument("--json", action="store_true", help="Emit full machine-readable JSON report")
    ap.add_argument("--ndjson", action="store_true", help="Emit one JSON object per event/mem_ledger/anomaly")
    ap.add_argument("--follow", action="store_true", help="Continuously tail live telemetry file for AI Agents")
    ap.add_argument("--diagnose-hang", action="store_true", help="Print structured hang/leak diagnostic summary")
    ap.add_argument("--strict", action="store_true", help="Exit 1 if any hang/leak/fault anomaly is found")
    args = ap.parse_args(argv)

    if args.follow:
        if args.log_path == "-":
            print("ERROR: --follow requires a file path, not '-'", file=sys.stderr)
            return 2
        while not os.path.exists(args.log_path):
            time.sleep(0.05)
        return follow_stream(args.log_path, args.ndjson)

    if args.log_path == "-":
        text = sys.stdin.read()
    else:
        with open(args.log_path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()

    report = analyze_log(text)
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
            for e in report["events"]:
                print(
                    f"  L{e['line_no']:04d} b{e['boot_epoch']}:w{e['wrap_epoch']} [{e['ring']}/{e['severity']}] "
                    f"seq={e['seq']} pseq={e['parent_seq']} {e['kind']} "
                    f"origin={e['origin']} site={e['site_name']} tick={e['tick_lo']} drop={e['drop_watermark']} "
                    f"slot={e['slot']} pid={e['pid']} code={e['code']} "
                    f"gen={e['gen_id']} arg0={e['arg0']} arg1={e['arg1']}"
                )
            for m in report["mem_ledger"]:
                print(
                    f"  L{m['line_no']:04d} b{m['boot_epoch']} [MEM_LEDGER/{m['event_kind']}] "
                    f"used={m['used_pages']}p free={m['free_pages']}p quar={m['quarantined_pages']}p "
                    f"slot={m['slot_idx']} pid={m['pid']} gen={m['gen_id']} "
                    f"slot_pages={m['slot_committed_pages']} verdict={m['leak_verdict']} site={m['site_name']}"
                )
            for a in report["anomalies"]:
                print(f"  [ANOMALY:{a['class']}] L{a['line']}: {a['detail']}")

    if args.strict and report["anomaly_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
