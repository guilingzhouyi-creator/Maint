"""Compare Git ancestry per ref with a complete native Maint page on shared tips."""
import argparse
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from project_cache import memory_kib, require


def measure(home, binary, rounds):
    git = shutil.which("git")
    require(git and Path(git).is_absolute(), "Git is required")
    repo = home / "work"
    repo.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_AUTHOR_DATE="2020-01-01T00:00:00Z",
               GIT_COMMITTER_DATE="2020-01-01T00:00:00Z")

    def run(*args, stdin=None):
        data = stdin.encode("utf-8") if stdin is not None else None
        out = subprocess.check_output(
            [git, "-c", "user.name=fixture", "-c", "user.email=test@example.org",
             "-c", "core.hooksPath=", *args], cwd=repo, env=env,
            input=data, timeout=15)
        return out.decode("utf-8").strip()

    run("init", "-b", "trunk")
    run("commit", "--allow-empty", "-m", "base")
    trunk = run("rev-parse", "HEAD")
    tip = run("commit-tree", run("rev-parse", "HEAD^{tree}"), "-p", trunk, "-m", "ahead")
    run("update-ref", "--stdin", stdin="".join(
        f"create refs/heads/topic-{i:04} {trunk if i < 40 else tip}\n" for i in range(1, 80)))
    names = run("for-each-ref", "--format=%(refname:short)", "refs/heads").splitlines()
    cfg = home / "config"
    cfg.mkdir()
    policy = dict(code_roots=[str(repo)], output_dir=str(home / "results"),
                  mcp=dict(profile="standard", expose_mutation_tools=False),
                  git_probe=dict(executable=git, root_indices=[0], base_ref="refs/heads/trunk"))
    (cfg / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    (cfg / "logging-policy.json").write_text("{}", encoding="utf-8")
    args = [binary, "--home", home, "mcp-serve", "--transport", "stdio", "--profile", "standard"]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8", env=env) as proc:
        serial = 0

        def inspect(columnar=False):
            nonlocal serial
            serial += 1
            request = dict(action="inspect", target="git_repositories", limit=100, columnar=columnar)
            meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
            params = dict(name="maint_observe", _meta=meta, arguments=request)
            query = dict(jsonrpc="2.0", id=serial, method="tools/call", params=params)
            print(json.dumps(query), file=proc.stdin, flush=True)
            reply = json.loads(proc.stdout.readline())
            require(reply.get("id") == serial, "unexpected response")
            result = reply["result"]["structuredContent"]
            require(result["complete"] and len(result["items"]) == 80, "incomplete inventory")
            return result

        try:
            page = inspect()
            before = memory_kib(proc)
            baseline, observed = [], []
            for _ in range(rounds):
                start = time.perf_counter_ns()
                expected = set()
                for name in names:
                    result = subprocess.run([git, "merge-base", "--is-ancestor", name, trunk],
                                            env=env, cwd=repo, timeout=15, check=False)
                    require(result.returncode in (0, 1), "reference query failed")
                    if result.returncode == 0:
                        expected.add(name)
                middle = time.perf_counter_ns()
                page = inspect()
                end = time.perf_counter_ns()
                baseline.append((middle - start) / 1e6)
                observed.append((end - middle) / 1e6)
                actual = {r["name"] for r in page["items"] if r["relation"] in ("equal", "merged")}
                require(len(expected) == 40 and expected == actual, "ancestry mismatch")
            columns = inspect(True)
            decoded = [dict(zip(columns["columns"], row)) for row in columns["items"]]
            require(decoded == page["items"], "column mismatch")
            require(page["commands"] < len(names), "per-ref command regression")
            sizes = [len(json.dumps(x, separators=(",", ":")).encode()) for x in (page, columns)]
            print(json.dumps(dict(refs=len(names), rounds=rounds, commands=page["commands"],
                                  baselineMedianMs=statistics.median(baseline),
                                  inventoryMedianMs=statistics.median(observed),
                                  pageBytes=sizes, hostKiB=[before, memory_kib(proc)])))
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            require(proc.returncode == 0, "Maint failed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--rounds", type=int, default=5)
    options = parser.parse_args()
    require(options.rounds > 0, "rounds must be positive")
    with tempfile.TemporaryDirectory() as tmp:
        measure(Path(tmp).resolve(), options.binary.resolve(), options.rounds)
