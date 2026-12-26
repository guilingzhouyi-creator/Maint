#!/usr/bin/env python3
"""GateOS 4-ring causal trace & COM1 serial log replay / hang diagnostics tool.

Zero external dependencies (Python 3 stdlib only). Decodes:
- Legacy `LIFECYCLE_EVT` (bit 63 == 0)
- `TRACE_V2` lossless 3x64-bit `LIFECYCLE_EVT` frames (bit 63 == 1, exact mirror of `os-abi::trace_log`)
- `RESCUE_EVT`, `RESCUE_PT`, `DAG`, and `OS_KERNEL_TRAP_UNHANDLED` lines.

Usage:
  python3 os/scripts/trace_replay.py <serial.log> [--json] [--diagnose-hang] [--strict]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from typing import Any

TRACE_V2_MARKER_BIT = 1 << 63

RINGS = {0: "R0", 1: "R1", 2: "R2", 3: "DR"}
SEVS = {0: "TRC", 1: "DBG", 2: "INF", 3: "WRN", 4: "ERR", 5: "CRT", 6: "FTL"}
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
}

RE_LIFECYCLE = re.compile(
    r"LIFECYCLE_EVT\s+(?:meta=)?0x([0-9a-fA-F]+)\s+(?:detail=)?0x([0-9a-fA-F]+)\s+(?:dag=)?0x([0-9a-fA-F]+)"
)
RE_RESCUE_EVT = re.compile(r"RESCUE_EVT\b.*")
RE_RESCUE_PT = re.compile(r"RESCUE_PT\b.*")
RE_TRAP = re.compile(r"OS_KERNEL_TRAP_UNHANDLED\b.*")
RE_DAG = re.compile(r"\bDAG\b.*")


@dataclass
class DecodedEvent:
    line_no: int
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
    raw: str


def decode_lifecycle(line_no: int, w0: int, w1: int, w2: int, raw: str) -> DecodedEvent:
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
            raw=raw.strip(),
        )
    # Legacy LIFECYCLE_EVT layout: reason(16) | ring(8) | slot(8) | pid(16) | parent_pid(16)
    reason = w0 & 0xFFFF
    ring_u8 = (w0 >> 16) & 0xFF
    slot = (w0 >> 24) & 0xFF
    pid = (w0 >> 32) & 0xFFFF
    parent_pid = (w0 >> 48) & 0xFFFF
    return DecodedEvent(
        line_no=line_no,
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
        raw=raw.strip(),
    )


def analyze_log(text: str) -> dict[str, Any]:
    events: list[DecodedEvent] = []
    anomalies: list[dict[str, Any]] = []
    focus_timeline: list[dict[str, Any]] = []
    reclaim_ledger: list[dict[str, Any]] = []
    children_by_parent: dict[int, list[int]] = defaultdict(list)

    open_replaces: dict[int, DecodedEvent] = {}
    open_modals: list[DecodedEvent] = []
    consecutive_denies = 0
    total_reclaimed_pages = 0

    for idx, line in enumerate(text.splitlines(), start=1):
        if RE_TRAP.search(line):
            anomalies.append(
                {
                    "class": "KERNEL_FAULT_OR_WATCHDOG",
                    "line": idx,
                    "detail": line.strip(),
                }
            )
            continue
        if RE_RESCUE_EVT.search(line):
            anomalies.append(
                {
                    "class": "KERNEL_FAULT_OR_WATCHDOG",
                    "line": idx,
                    "detail": line.strip(),
                }
            )
            continue
        m = RE_LIFECYCLE.search(line)
        if not m:
            continue
        w0 = int(m.group(1), 16)
        w1 = int(m.group(2), 16)
        w2 = int(m.group(3), 16)
        ev = decode_lifecycle(idx, w0, w1, w2, line)
        events.append(ev)

        if ev.format == "trace_v2":
            if ev.parent_seq != 0:
                children_by_parent[ev.parent_seq].append(ev.seq)
            if ev.kind in ("ConsoleFocusSwitch", "HotkeyToggleMenu", "HotkeyFocusCycle", "MenuStateSync"):
                focus_timeline.append(
                    {
                        "seq": ev.seq,
                        "kind": ev.kind,
                        "slot": ev.slot,
                        "pid": ev.pid,
                        "code": ev.code,
                    }
                )
            if ev.kind == "ConsoleReplaceBegin":
                open_replaces[ev.seq] = ev
            elif ev.kind == "ConsoleReplaceDone":
                # arg0 = freed_pages, arg1 = old_pid; parent_seq in arg_hi (already decoded in parent_seq or match latest)
                matched_pseq = ev.parent_seq if ev.parent_seq in open_replaces else (
                    next(iter(open_replaces.keys()), None)
                )
                if matched_pseq is not None:
                    open_replaces.pop(matched_pseq, None)
                total_reclaimed_pages += ev.arg0
                reclaim_ledger.append(
                    {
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
                            "detail": f"ConsoleReplaceDone seq={ev.seq} reported 0 freed pages",
                        }
                    )
            elif ev.kind == "ProcReap":
                total_reclaimed_pages += ev.arg0
                reclaim_ledger.append(
                    {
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
            elif ev.kind in ("ConsoleLaunchDenied", "IdlCallReject"):
                consecutive_denies += 1
                if ev.parent_seq in open_replaces:
                    open_replaces.pop(ev.parent_seq, None)
                if consecutive_denies >= 3:
                    anomalies.append(
                        {
                            "class": "DENIED_LAUNCH_STORM",
                            "line": idx,
                            "detail": f"{consecutive_denies} consecutive {ev.kind} (code={ev.code})",
                        }
                    )
            elif ev.kind in ("WatchdogL3Kill", "Ring2Fault", "DriverFault"):
                anomalies.append(
                    {
                        "class": "KERNEL_FAULT_OR_WATCHDOG",
                        "line": idx,
                        "detail": f"{ev.kind} on slot={ev.slot} pid={ev.pid} code={ev.code}",
                    }
                )
            if ev.kind not in ("ConsoleLaunchDenied", "IdlCallReject"):
                consecutive_denies = 0
        else:
            # Legacy lifecycle error codes: WatchdogL3=3, ReapFailedQuarantine=7, CircuitTripped=8
            if ev.code in (3, 7, 8):
                anomalies.append(
                    {
                        "class": "KERNEL_FAULT_OR_WATCHDOG",
                        "line": idx,
                        "detail": f"Legacy lifecycle failure reason={ev.code} slot={ev.slot} pid={ev.pid}",
                    }
                )

    for seq, ev in open_replaces.items():
        anomalies.append(
            {
                "class": "UNPAIRED_CONSOLE_REPLACE",
                "line": ev.line_no,
                "detail": f"ConsoleReplaceBegin seq={seq} slot={ev.slot} pid={ev.pid} never completed",
            }
        )
    for ev in open_modals:
        anomalies.append(
            {
                "class": "UNPAIRED_T2_MODAL",
                "line": ev.line_no,
                "detail": f"T2ModalOpen seq={ev.seq} never closed",
            }
        )

    return {
        "total_events": len(events),
        "trace_v2_events": sum(1 for e in events if e.format == "trace_v2"),
        "legacy_events": sum(1 for e in events if e.format == "legacy_lifecycle"),
        "total_reclaimed_pages": total_reclaimed_pages,
        "focus_transitions": len(focus_timeline),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "causal_children": {str(k): v for k, v in children_by_parent.items()},
        "focus_timeline": focus_timeline,
        "reclaim_ledger": reclaim_ledger,
        "events": [asdict(e) for e in events],
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="GateOS 4-ring TRACE_V2 serial replay & hang diagnostics")
    ap.add_argument("log_path", help="Path to COM1 serial log file (or '-' for stdin)")
    ap.add_argument("--json", action="store_true", help="Emit full machine-readable JSON report")
    ap.add_argument("--diagnose-hang", action="store_true", help="Print structured hang/leak diagnostic summary")
    ap.add_argument("--strict", action="store_true", help="Exit 1 if any hang/leak/fault anomaly is found")
    args = ap.parse_args(argv)

    if args.log_path == "-":
        text = sys.stdin.read()
    else:
        with open(args.log_path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()

    report = analyze_log(text)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"[trace_replay] events={report['total_events']} "
            f"(trace_v2={report['trace_v2_events']}, legacy={report['legacy_events']}) "
            f"focus_transitions={report['focus_transitions']} "
            f"reclaimed_pages={report['total_reclaimed_pages']} "
            f"anomalies={report['anomaly_count']}"
        )
        if args.diagnose_hang or report["anomaly_count"] > 0:
            for e in report["events"]:
                print(
                    f"  L{e['line_no']:04d} [{e['ring']}/{e['severity']}] "
                    f"seq={e['seq']} pseq={e['parent_seq']} {e['kind']} "
                    f"slot={e['slot']} pid={e['pid']} code={e['code']} "
                    f"gen={e['gen_id']} arg0={e['arg0']} arg1={e['arg1']}"
                )
            for a in report["anomalies"]:
                print(f"  [ANOMALY:{a['class']}] L{a['line']}: {a['detail']}")

    if args.strict and report["anomaly_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
