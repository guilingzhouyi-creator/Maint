#!/usr/bin/env python3
"""Parity and LiveAuditEngine contract tests for `os/scripts/trace_replay.py`."""

from __future__ import annotations

import pathlib
import re
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
OS_ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))
import trace_replay  # noqa: E402


def _parse_rust_enum_variants(path: pathlib.Path, enum_name: str) -> dict[int, str]:
    text = path.read_text(encoding="utf-8")
    m = re.search(rf"pub enum {re.escape(enum_name)}\s*\{{(.*?)\n\}}", text, re.S)
    assert m is not None, f"Could not find pub enum {enum_name} in {path}"
    body = m.group(1)
    out: dict[int, str] = {}
    for vm in re.finditer(r"^\s*([A-Z][A-Za-z0-9_]*)\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*,", body, re.M):
        out[int(vm.group(2), 0)] = vm.group(1)
    return out


def test_rust_abi_enum_parity() -> None:
    abi_proc = OS_ROOT / "crates/kernel/os-abi/src/process"
    trace_kinds = _parse_rust_enum_variants(abi_proc / "trace_log.rs", "TraceEventKind")
    assert trace_kinds == trace_replay.TRACE_KINDS, (
        f"TraceEventKind drift: rust={trace_kinds} py={trace_replay.TRACE_KINDS}"
    )

    diag_sites = _parse_rust_enum_variants(abi_proc / "diag_site.rs", "DiagSiteId")
    py_sites = {k: v[0] for k, v in trace_replay.DIAG_SITE_MAP.items()}
    assert diag_sites == py_sites, f"DiagSiteId drift: rust={diag_sites} py={py_sites}"

    hit_targets = _parse_rust_enum_variants(abi_proc / "diag_site.rs", "UiHitTargetKind")
    assert hit_targets == trace_replay.UI_HIT_TARGETS

    click_outcomes = _parse_rust_enum_variants(abi_proc / "diag_site.rs", "PointerClickOutcome")
    assert click_outcomes == trace_replay.CLICK_OUTCOMES

    menu_sources = _parse_rust_enum_variants(abi_proc / "diag_site.rs", "MenuSyncSource")
    assert menu_sources == trace_replay.MENU_SOURCES

    focus_reasons = _parse_rust_enum_variants(abi_proc / "diag_site.rs", "FocusSwitchReason")
    assert focus_reasons == trace_replay.FOCUS_REASONS

    comp_abi = OS_ROOT / "crates/kernel/os-abi/src/display/compositor_abi.rs"
    z_tiers = _parse_rust_enum_variants(comp_abi, "CompositorZTier")
    assert z_tiers == trace_replay.Z_TIERS


def _pack_v2(
    *,
    ring: int,
    kind: int,
    sev: int,
    slot: int,
    seq: int,
    parent_seq: int,
    pid: int,
    code: int,
    gen_id: int,
    arg0: int,
    arg1: int,
    tick_lo: int,
    origin: int,
    site: int,
    drop: int = 0,
) -> str:
    meta = ((ring & 0xF) << 19) | ((kind & 0xFF) << 11) | ((sev & 0x7) << 8) | (slot & 0xFF)
    w0 = trace_replay.TRACE_V2_MARKER_BIT | (meta << 40) | ((seq & 0xFFFFF) << 20) | (parent_seq & 0xFFFFF)
    w1 = ((pid & 0xFFFF) << 48) | ((code & 0xFFFF) << 32) | (gen_id & 0xFFFFFFFF)
    w2 = ((arg0 & 0xFFFFFFFF) << 32) | (arg1 & 0xFFFFFFFF)
    w3 = (tick_lo & 0xFFFFFFFF) | ((origin & 0xFF) << 32) | ((site & 0xFFFF) << 40) | ((drop & 0xFF) << 56)
    return f"TELEM_EVT 0x{w0:016x} 0x{w1:016x} 0x{w2:016x} 0x{w3:016x}"


def _pack_mem(
    *,
    used: int,
    free: int,
    quar: int,
    slot_pages: int,
    slot: int,
    ev_kind: int,
    pid: int,
    gen_id: int,
    tick_lo: int,
    site: int,
    verdict: int = 0,
) -> str:
    w0 = (used & 0xFFFFFFFF) | ((free & 0xFFFFFFFF) << 32)
    w1 = (quar & 0xFFFF) | ((slot_pages & 0xFFFFFFFF) << 32)
    w2 = (slot & 0xFF) | ((ev_kind & 0xFF) << 8) | ((pid & 0xFFFF) << 16) | ((gen_id & 0xFFFFFFFF) << 32)
    w3 = (tick_lo & 0xFFFFFFFF) | ((site & 0xFFFF) << 40) | ((verdict & 0xFF) << 56)
    return f"MEM_LEDGER 0x{w0:016x} 0x{w1:016x} 0x{w2:016x} 0x{w3:016x}"


def test_live_audit_clean_ui_and_zero_page_conservation() -> None:
    lines = [
        _pack_v2(
            ring=1, kind=27, sev=2, slot=4, seq=1, parent_seq=0,
            pid=7, code=0x11, gen_id=0, arg0=0, arg1=0x11,
            tick_lo=10, origin=6, site=0x0602,
        ),
        _pack_mem(used=347, free=40560, quar=0, slot_pages=190, slot=3, ev_kind=1, pid=5, gen_id=1, tick_lo=20, site=0x0103),
        _pack_v2(
            ring=1, kind=28, sev=2, slot=1, seq=2, parent_seq=0,
            pid=2, code=(3 | (2 << 8)), gen_id=1, arg0=(565 | (702 << 16)), arg1=3,
            tick_lo=30, origin=4, site=0x0503,
        ),
        _pack_v2(
            ring=1, kind=9, sev=2, slot=1, seq=3, parent_seq=2,
            pid=2, code=(1 | (2 << 8)), gen_id=0, arg0=1, arg1=2,
            tick_lo=31, origin=1, site=0x0505,
        ),
        _pack_mem(used=157, free=40750, quar=0, slot_pages=190, slot=3, ev_kind=2, pid=5, gen_id=1, tick_lo=40, site=0x0104),
    ]
    eng = trace_replay.LiveAuditEngine()
    emitted = []
    for i, ln in enumerate(lines, start=1):
        emitted.extend(eng.feed_line(i, ln))
    rep = eng.finalize()
    assert rep["anomaly_count"] == 0, f"expected 0 anomalies, got {rep['anomalies']}"
    assert any(r["type"] == "telemetry" and "GateOSBadge" in r["step_summary"] for r in emitted)
    assert any(r["type"] == "telemetry" and "virtio-tablet-abs" in r["step_summary"] for r in emitted)


def test_live_audit_catches_1page_pool_drift_and_input_fallback_and_menu_desync() -> None:
    eng = trace_replay.LiveAuditEngine()
    # 1) Isolated Spawn (157->347) -> Reap (347->158) with matching slot_pages=190: catches +1 page outside ledger!
    eng.feed_line(1, _pack_mem(used=347, free=40560, quar=0, slot_pages=190, slot=3, ev_kind=1, pid=5, gen_id=1, tick_lo=10, site=0x0103))
    out2 = eng.feed_line(2, _pack_mem(used=158, free=40749, quar=0, slot_pages=190, slot=3, ev_kind=2, pid=5, gen_id=1, tick_lo=20, site=0x0104))
    assert any(r["type"] == "anomaly" and r["class"] == "MEM_LEAK_CYCLE_DRIFT" for r in out2)

    # 2) Input transport fallback from virtio-tablet-abs to PS/2
    out3 = eng.feed_line(
        3,
        _pack_v2(
            ring=1, kind=27, sev=3, slot=4, seq=1, parent_seq=0,
            pid=7, code=0x01, gen_id=0, arg0=0x11, arg1=0x01,
            tick_lo=30, origin=6, site=0x0603,
        ),
    )
    assert any(r["type"] == "anomaly" and r["class"] == "INPUT_FALLBACK_TO_PS2" for r in out3)

    # 3) Conflicting badge click + desktop IDL double-toggle within 2 ticks
    eng.feed_line(
        4,
        _pack_v2(
            ring=1, kind=9, sev=2, slot=1, seq=2, parent_seq=0,
            pid=2, code=(1 | (2 << 8)), gen_id=0, arg0=1, arg1=2,
            tick_lo=40, origin=1, site=0x0505,
        ),
    )
    out5 = eng.feed_line(
        5,
        _pack_v2(
            ring=1, kind=9, sev=2, slot=1, seq=3, parent_seq=0,
            pid=2, code=(0 | (5 << 8)), gen_id=0, arg0=2, arg1=5,
            tick_lo=42, origin=1, site=0x0505,
        ),
    )
    assert any(r["type"] == "anomaly" and r["class"] == "MENU_STATE_DESYNC" for r in out5)


if __name__ == "__main__":
    test_rust_abi_enum_parity()
    test_live_audit_clean_ui_and_zero_page_conservation()
    test_live_audit_catches_1page_pool_drift_and_input_fallback_and_menu_desync()
    print("[PASS] test_trace_replay.py (Rust ABI parity + LiveAuditEngine 1-page leak/fallback/desync)")
