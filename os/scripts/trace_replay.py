#!/usr/bin/env python3
"""GateOS 4-ring causal trace & COM1 serial log replay / hang diagnostics tool.

Zero external dependencies (Python 3 stdlib only). Decodes:
- Legacy `LIFECYCLE_EVT` (bit 63 == 0)
- `TRACE_V2` lossless 3x64-bit `LIFECYCLE_EVT` frames (bit 63 == 1, exact mirror of `os-abi::trace_log`)
- `RESCUE_EVT`, `RESCUE_PT`, `DAG`, `OS_BOOT_UEFI_H0_OK` boot boundaries, and `OS_KERNEL_TRAP_UNHANDLED` lines.

Causal honesty guarantees:
- Tracks `boot_epoch` per `OS_BOOT_UEFI_H0_OK` boundary and 20-bit `wrap_epoch` per boot.
- Keys causal graph nodes by `(boot_epoch, wrap_epoch, seq)` — never guesses parents across boots,
  never falls back to arbitrary open spans on missing `parent_seq`, and explicitly records
  `uncertain_edges` + `CAUSAL_UNCERTAINTY` anomalies on cross-boot collisions, wrap conflicts,
  duplicate sequence numbers, or unresolved parent links.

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
SEQ_WRAP_HIGH = 0xF0000
SEQ_WRAP_LOW = 0x10000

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
    raw: str


def decode_lifecycle(
    line_no: int,
    boot_epoch: int,
    wrap_epoch: int,
    w0: int,
    w1: int,
    w2: int,
    raw: str,
) -> DecodedEvent:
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
        raw=raw.strip(),
    )


def _fmt_key(k: tuple[int, int, int]) -> str:
    return f"b{k[0]}:w{k[1]}:s{k[2]}"


def analyze_log(text: str) -> dict[str, Any]:
    events: list[DecodedEvent] = []
    anomalies: list[dict[str, Any]] = []
    uncertain_edges: list[dict[str, Any]] = []
    focus_timeline: list[dict[str, Any]] = []
    reclaim_ledger: list[dict[str, Any]] = []
    children_by_parent: dict[str, list[str]] = defaultdict(list)

    boot_epoch = 0
    seen_boot_boundary = False
    wrap_epoch = 0
    last_v2_seq: int | None = None
    seen_keys: set[tuple[int, int, int]] = set()
    seqs_in_prior_boots: set[int] = set()
    seqs_in_current_boot: set[int] = set()

    open_replaces: dict[tuple[int, int, int], DecodedEvent] = {}
    open_modals: list[DecodedEvent] = []
    consecutive_denies = 0
    total_reclaimed_pages = 0

    def resolve_parent_key(cur_boot: int, cur_wrap: int, cur_seq: int, pseq: int) -> tuple[int, int, int] | None:
        if (cur_boot, cur_wrap, pseq) in seen_keys:
            return (cur_boot, cur_wrap, pseq)
        # Allow a child immediately after 20-bit seq wrap (e.g. 1048575 -> 0 -> 1) to reference
        # a high-range parent from the immediately preceding wrap_epoch within the SAME boot.
        if cur_wrap > 0 and pseq >= SEQ_WRAP_HIGH and cur_seq < SEQ_WRAP_LOW:
            prev_k = (cur_boot, cur_wrap - 1, pseq)
            if prev_k in seen_keys:
                return prev_k
        return None

    for idx, line in enumerate(text.splitlines(), start=1):
        if RE_BOOT_BOUNDARY.search(line):
            if seen_boot_boundary or events:
                seqs_in_prior_boots.update(seqs_in_current_boot)
                seqs_in_current_boot.clear()
                boot_epoch += 1
                wrap_epoch = 0
                last_v2_seq = None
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
        m = RE_LIFECYCLE.search(line)
        if not m:
            continue
        w0 = int(m.group(1), 16)
        w1 = int(m.group(2), 16)
        w2 = int(m.group(3), 16)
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

        ev = decode_lifecycle(idx, boot_epoch, wrap_epoch, w0, w1, w2, line)
        events.append(ev)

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
                # Only close an open replace when parent_seq explicitly resolves in the same boot.
                p_ref = resolved_parent
                if p_ref is None and ev.arg1 != 0:
                    # `ConsoleReplaceDone` may encode begin seq in `parent_seq` or `w2_hi` (`arg0`/`arg1`)
                    # only when explicit `parent_seq` is present; never guess an arbitrary open span.
                    pass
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
            elif ev.kind in ("ConsoleLaunchDenied", "IdlCallReject"):
                consecutive_denies += 1
                if resolved_parent is not None and resolved_parent in open_replaces:
                    open_replaces.pop(resolved_parent, None)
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
        "total_reclaimed_pages": total_reclaimed_pages,
        "focus_transitions": len(focus_timeline),
        "uncertain_edge_count": len(uncertain_edges),
        "uncertain_edges": uncertain_edges,
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "causal_children": dict(children_by_parent),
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
            f"[trace_replay] boots={report['boot_epochs']} events={report['total_events']} "
            f"(trace_v2={report['trace_v2_events']}, legacy={report['legacy_events']}) "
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
