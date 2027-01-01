"""Profile cold GC and fresh, warm MCP inventories on disposable small files."""
import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time


def run(binary, rounds, count, profile):
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        root = home / "work"
        out = root / "art"
        out.mkdir(parents=True)
        (home / "config").mkdir()
        rule = dict(id="units", markers=["project"], artifact_dir="art",
                    evidence_files=["proof"], idle_days=3)
        policy = dict(code_roots=[str(root)], output_dir=str(home / "results"),
                      project_cache_probe=dict(max_entries=500000, timeout_ms=30000, rules=[rule]),
                      mcp=dict(profile="standard", expose_mutation_tools=False))
        (home / "config/policy.json").write_text(json.dumps(policy))
        (home / "config/logging-policy.json").write_text("{}")
        (root / "project").touch()
        age = 1600000000
        for i in range(count):
            f = out / f"obj-{i:06}"
            f.write_bytes(b"x")
            os.utime(f, (age, age))
        cmd = [str(binary), "--home", str(home), "mcp-serve", "--transport", "stdio"]
        if profile:
            cmd = ["strace", "-fc", "-o", profile + ".scan", *cmd]
        stats = {}
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True) as child:
            try:
                for proof in (True, False):
                    if proof:
                        (out / "proof").touch()
                        os.utime(out / "proof", (age, age))
                    else:
                        (out / "proof").unlink()
                    os.utime(out, (age, age))
                    times = []
                    for i in range(rounds + 1):
                        args = dict(action="inspect", target="project_caches")
                        meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
                        params = dict(name="maint_observe", arguments=args, _meta=meta)
                        msg = json.dumps(dict(jsonrpc="2.0", id=i+1, method="tools/call", params=params))
                        start = time.perf_counter_ns()
                        print(msg, file=child.stdin, flush=True)
                        result = json.loads(child.stdout.readline())
                        times.append((time.perf_counter_ns() - start) / 1e6)
                        page = result["result"]["structuredContent"]
                        assert page["complete"] and page["eligibleCount"] == int(proof), page
                        if proof:
                            assert page["items"][0]["logicalBytes"] == count
                            assert page["items"][0]["files"] == count + 1
                        else:
                            assert page["skipped"]["missingEvidence"] == 1
                    stats["valid" if proof else "absent"] = dict(
                        entries=page["entriesVisited"], ms=times[1:], first=times[0])
                status = Path(f"/proc/{child.pid}/status")
                if status.exists():
                    stats["rssKiB"] = int(next(s for s in status.read_text().splitlines()
                                               if s.startswith("VmRSS:")).split()[1])
            finally:
                child.stdin.close()
                assert child.wait(timeout=15) == 0
        folder = home / "bin"
        folder.mkdir()
        exe = shutil.copy2(binary, folder)
        cmd = [exe, "--home", str(home), "--format", "json", "zones", "list"]
        if profile:
            cmd = ["strace", "-fc", "-o", profile + ".gc", *cmd]
        for i in range(2000):
            (folder / f"{i}.keep").touch()
        (folder / "fresh.tmp-sync").touch()
        if os.name == "posix":
            (folder / "alias.old-sync").symlink_to(folder / "0.keep")
        expected = set(folder.iterdir())
        times = []
        for _ in range(rounds):
            for i in range(2000):
                (folder / f"{i}.OLD-sync").touch()
                f = folder / f"{i}.tmp-sync"
                f.touch()
                os.utime(f, (age, age))
            start = time.perf_counter_ns()
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            times.append((time.perf_counter_ns() - start) / 1e6)
            assert set(folder.iterdir()) == expected
        stats["cleanup"] = dict(ms=times)
        return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--count", type=int, default=20000)
    parser.add_argument("--profile")
    args = parser.parse_args()
    report = run(args.binary.resolve(), args.rounds, args.count, args.profile)
    for key in ["valid", "absent", "cleanup"]:
        report[key]["medianMs"] = statistics.median(report[key]["ms"])
    print(json.dumps(report))
