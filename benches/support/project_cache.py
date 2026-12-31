"""Run the native Maint stdio probe on an isolated tree, with no installed agents."""
import argparse
import ctypes
import json
import math
import os
import platform
import statistics
import subprocess
import tempfile
import time
from ctypes import wintypes
from pathlib import Path


def memory_kib(process):
    if platform.system() == "Linux":
        lines = Path(f"/proc/{process.pid}/status").read_text().splitlines()
        return int(next(s for s in lines if s.startswith("VmRSS:")).split()[1])
    if os.name != "nt":
        return None

    class Counters(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
            (name, ctypes.c_size_t)
            for name in ("peak", "working", "pp", "p", "np", "n", "page", "peak_page")
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD
    ]
    # Query only the benchmark child, using PROCESS_QUERY_LIMITED_INFORMATION.
    handle = kernel.OpenProcess(0x1000, False, process.pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        data = Counters()
        data.size = ctypes.sizeof(data)
        if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(data), data.size):
            raise ctypes.WinError(ctypes.get_last_error())
        return data.working // 1024
    finally:
        kernel.CloseHandle(handle)


def fixture(home, watch):
    root = home / "work"
    rule = dict(id="fixture", markers=["project"], artifact_dir="out",
                evidence_files=["stamp", "proof"], partition_dir="build/parts",
                idle_days=30, protect_if_present=[".keep"])
    probe = dict(rules=[rule], timeout_ms=15000)
    if watch:
        probe["watch_ttl_ms"] = 30000
    policy = dict(code_roots=[str(root)], project_cache_probe=probe,
                  output_dir=str(home / "results"),
                  mcp=dict(profile="standard", expose_mutation_tools=False))
    cfg = home / "config"
    cfg.mkdir()
    (cfg / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    (cfg / "logging-policy.json").write_text("{}", encoding="utf-8")
    aged = time.time() - 45 * 86400
    for i in range(100):
        project = root / str(i)
        parts = project / "out/build/parts"
        parts.mkdir(parents=True)
        for name in ["project", "out/stamp", "out/proof"] + [f"note-{j}" for j in range(48)]:
            (project / name).touch()
        for j in range(3):
            unit = parts / str(j)
            unit.mkdir()
            for k in range(5):
                obj = unit / f"object-{k}"
                obj.write_bytes(bytes(i + 1))
                if j < 2:
                    os.utime(obj, (aged, aged))
            if j < 2:
                os.utime(unit, (aged, aged))
    if os.name == "nt":
        # Flush NTFS delayed directory-index metadata propagation before arming a subtree watch.
        for _ in os.walk(root):
            pass
    return root / "99/out/build/parts/0/object-0"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def measure(proc, changed, mode, rounds):
    serial = 0

    def call(**extra):
        nonlocal serial
        serial += 1
        args = dict(action="inspect", target="project_caches", rootIndex=0, limit=10)
        args.update(extra)
        meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
        params = dict(name="maint_observe", arguments=args, _meta=meta)
        query = dict(jsonrpc="2.0", id=serial, method="tools/call", params=params)
        start = time.perf_counter_ns()
        proc.stdin.write(json.dumps(query) + "\n")
        proc.stdin.flush()
        while True:
            wire = proc.stdout.readline()
            require(wire, "MCP process stopped before replying")
            msg = json.loads(wire)
            if msg.get("id") == serial:
                break
        elapsed = (time.perf_counter_ns() - start) / 1e6
        require("result" in msg and not msg["result"]["isError"], str(msg)[:300])
        return msg["result"]["structuredContent"], elapsed

    reuse = mode == "reuse"
    opts = {"cacheMode": "reuse"} if reuse else {}
    samples = []
    memory = {}
    sources = {}
    for n in range(-3, rounds):
        r, ms = call(**opts)
        require(r["complete"] and r["eligibleCount"] == 200 and r["skipped"]["recent"] == 100,
                "workload mismatch")
        require([v["logicalBytes"] for v in r["items"]] == [500 - 5*(i//2) for i in range(10)],
                "incorrect ranking")
        if n == -3:
            first = ms
        if n >= 0:
            samples.append(round(ms, 4))
            source = r.get("source", "scan")
            sources[source] = sources.get(source, 0) + 1
            if source == "watch":
                require(r["entriesVisited"] == 0, "unexpected enumeration on hit")
            if n in (0, 99, rounds - 1):
                memory[n + 1] = memory_kib(proc)
    ordered = sorted(samples)
    stats = dict(firstCallMs=first, medianMs=statistics.median(samples),
                 p95Ms=ordered[math.ceil(.95*rounds)-1], p99Ms=ordered[math.ceil(.99*rounds)-1],
                 rssKiB=memory, sources=sources, samplesMs=samples)
    if reuse:
        require(sources.get("watch", 0) > 0, "watch unavailable or disabled")
        compact, _ = call(cacheMode="reuse", columnar=True)
        size = lambda v: len(json.dumps(v, separators=(",", ":")).encode())
        stats["objectBytes"] = size(r)
        stats["columnarBytes"] = size(compact)
        changed.write_bytes(b"updated")
        result, _ = call(cacheMode="reuse", afterSnapshot=compact["snapshotId"])
        require(result["changeCount"] == 1 and result["items"][0]["op"] == "remove",
                "missing invalidation after writing an object")
        stats["mutation"] = {k: result[k] for k in ("source", "entriesVisited", "directoriesRead")}
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--rounds", type=int, default=200)
    parser.add_argument("--mode", choices=("fresh", "reuse"), default="reuse")
    args = parser.parse_args()
    if not 1 <= args.rounds <= 10000:
        parser.error("rounds must be 1..10000")
    with tempfile.TemporaryDirectory() as temp:
        home = Path(temp).resolve()
        changed = fixture(home, args.mode == "reuse")
        command = [str(args.binary.resolve()), "--home", str(home), "mcp-serve",
                   "--profile", "standard", "--transport", "stdio"]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True, encoding="utf-8") as child:
            try:
                result = measure(child, changed, args.mode, args.rounds)
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            require(child.returncode == 0, "MCP process did not exit cleanly")
        print(json.dumps(dict(platform=platform.platform(), mode=args.mode, **result)))


if __name__ == "__main__":
    main()
