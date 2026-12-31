#!/usr/bin/env python3
"""
memory_bridge_sync.py - Optional Session Distillation -> Memory Bridge Sync.
Machine-agnostic implementation: resolves `dev_memory` via active environment,
`DEVMEM_SRC` / `DEV_MEMORY_HOME`, or `policy(.local).json` (`memory_bridge.projects_dir`
/ `dev_drive_root`). Never hardcodes personal workspaces or `R:\\`.
"""
from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import os
from pathlib import Path
import re
import sys
import urllib.parse

REDACT_PATTERNS = [
    (re.compile(r"(?i)(token|secret|password|apikey|api_key|authorization|bearer|cookie|session_key)\s*[:=]\s*['\"]?([A-Za-z0-9._\-+/=]{8,})['\"]?"), r"\1=[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "sk-[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "AIza[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "gh_[REDACTED]"),
    (re.compile(r"(?i)([?&](?:token|key|secret|auth|sig|password)=)[^&\s'\"]+"), r"\1[REDACTED]"),
]

NOISY_TITLES = {"", "guardian review", "/compact", "new chat", "untitled"}


def _deep_merge(base: dict, overlay: dict) -> dict:
    for k, v in overlay.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v
    return base


def load_policy_with_local(policy_path_str: str) -> dict:
    if not policy_path_str:
        return {}
    p = Path(os.path.expandvars(policy_path_str))
    if not p.is_file():
        return {}
    try:
        base = json.loads(p.read_text("utf-8-sig", errors="replace"))
        if not isinstance(base, dict):
            base = {}
    except Exception:
        return {}
    local_p = p.with_name(f"{p.stem}.local{p.suffix}")
    if local_p.is_file():
        try:
            ov = json.loads(local_p.read_text("utf-8-sig", errors="replace"))
            if isinstance(ov, dict):
                _deep_merge(base, ov)
        except Exception:
            pass
    return base


def _import_devmem_db(pol: dict):
    try:
        from dev_memory import db as dm_db  # type: ignore
        return dm_db
    except ImportError:
        pass

    candidates: list[Path] = []
    for env_key in ("DEVMEM_SRC", "DEV_MEMORY_SRC"):
        val = os.environ.get(env_key, "").strip()
        if val:
            candidates.append(Path(os.path.expandvars(val)))
    for env_key in ("DEV_MEMORY_HOME",):
        val = os.environ.get(env_key, "").strip()
        if val:
            candidates.append(Path(os.path.expandvars(val)) / "src")

    dms = pol.get("memory_bridge") or {}
    proj_dir = str(dms.get("projects_dir") or os.environ.get("MAINT_MEMORY_BRIDGE_PROJECTS_DIR", "") or os.environ.get("DEV_MEMORY_PROJECTS_DIR", "")).strip()
    if proj_dir:
        expanded_proj = Path(os.path.expandvars(proj_dir))
        candidates.append(expanded_proj.parent / "src")

    dev_root = str(pol.get("dev_drive_root") or "").strip()
    if dev_root:
        candidates.append(Path(os.path.expandvars(dev_root)) / "dev-memory" / "src")

    for src_dir in candidates:
        if (src_dir / "dev_memory").is_dir():
            if str(src_dir) not in sys.path:
                sys.path.insert(0, str(src_dir))
            try:
                from dev_memory import db as dm_db  # type: ignore
                return dm_db
            except ImportError:
                continue
    return None


def redact_text(s: str, limit: int = 800, collapse_ws: bool = True) -> str:
    if not s:
        return ""
    for pat, rep in REDACT_PATTERNS:
        s = pat.sub(rep, s)
    if collapse_ws:
        s = re.sub(r"\s+", " ", s).strip()
    else:
        s = s.strip()
    if limit > 0 and len(s) > limit:
        return s[: limit - 3] + "..."
    return s


def decode_uri_or_path(raw: str) -> str:
    if not raw:
        return ""
    u = str(raw).strip().strip('"').strip("'")
    if u.startswith("\\\\?\\"):
        u = u[4:]
    if u.lower().startswith("file:///"):
        u = urllib.parse.unquote(u[8:])
    u = u.replace("/", "\\").rstrip("\\")
    if len(u) >= 2 and u[0].isalpha() and u[1] == ":":
        u = u[0].lower() + u[1:]
    return u


def _canon_slash(p: str) -> str:
    return p.replace("\\", "/").rstrip("/").lower()


def build_norm_context(pol: dict, out_dir: Path) -> tuple[list[tuple[str, str]], list[str], list[str], set[str]]:
    aliases: list[tuple[str, str]] = []
    for item in pol.get("workspace_aliases") or []:
        if isinstance(item, dict):
            fr = _canon_slash(os.path.expandvars(str(item.get("from") or "")))
            to = str(item.get("to") or "").strip()
            if fr and to:
                aliases.append((fr, os.path.expandvars(to)))

    code_roots: list[str] = []
    for cr in pol.get("code_roots") or []:
        exp = _canon_slash(os.path.expandvars(str(cr)))
        if exp:
            code_roots.append(exp + "/")

    extra_roots: list[str] = [_canon_slash(str(out_dir))]
    for er in pol.get("extra_workspace_roots") or []:
        exp = _canon_slash(os.path.expandvars(str(er)))
        if exp:
            extra_roots.append(exp)

    dms = pol.get("memory_bridge") or {}
    core_repos: set[str] = set()
    for cr in dms.get("core_repos") or []:
        exp = _canon_slash(os.path.expandvars(str(cr)))
        if exp:
            core_repos.add(exp)

    return aliases, code_roots, extra_roots, core_repos


def normalize_to_repo_root(
    path_str: str,
    aliases: list[tuple[str, str]],
    code_roots: list[str],
    extra_roots: list[str],
) -> str:
    p = decode_uri_or_path(path_str)
    if not p:
        return ""
    low = p.replace("\\", "/").lower()
    for wt_marker in ("/.gemini/antigravity/worktrees/", "/workbuddy/worktrees/", "/.workbuddy/worktrees/"):
        if wt_marker in low:
            seg = low.split(wt_marker, 1)[1].lstrip("/").split("/", 1)[0]
            if seg:
                for prefix, target in aliases:
                    if prefix.endswith("/" + seg):
                        return decode_uri_or_path(target)
                for cont in code_roots:
                    cand = Path(cont + seg)
                    if cand.is_dir():
                        return decode_uri_or_path(str(cand))
            return f"(worktree:{seg})" if seg else p
    for prefix, target in aliases:
        if low == prefix or low.startswith(prefix + "/"):
            return decode_uri_or_path(target)
    for kroot in extra_roots:
        if low == kroot or low.startswith(kroot + "/"):
            return decode_uri_or_path(kroot)
    for cont in code_roots:
        if low.startswith(cont):
            rest = low[len(cont):].strip("/")
            seg = rest.split("/", 1)[0]
            if seg and not seg.startswith("."):
                base = cont + seg
                if len(base) >= 2 and base[1] == ":":
                    return base[0].lower() + base[1:].replace("/", "\\")
                return base.replace("/", "\\")
    return p


def canonical_devmem_root(
    workspace_path: str,
    aliases: list[tuple[str, str]],
    code_roots: list[str],
    extra_roots: list[str],
) -> str:
    if not workspace_path or workspace_path == "(no-workspace)":
        return ""
    norm = normalize_to_repo_root(workspace_path, aliases, code_roots, extra_roots)
    low = norm.replace("\\", "/").lower()
    for prefix, target in aliases:
        if low == prefix or low.startswith(prefix + "/"):
            return target.replace("/", "\\")
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        norm = norm[0].upper() + norm[1:]
    return norm


def _existing_sources(dm_db, db_path: Path) -> set[str]:
    if not db_path.exists():
        return set()
    try:
        with dm_db._connect(db_path) as conn:
            rows = conn.execute("SELECT source FROM memories WHERE source IS NOT NULL AND status = 'active'").fetchall()
            return {str(r[0]) for r in rows if r[0]}
    except Exception:
        return set()


def _probe_qwen_ready(wake_gpu: bool = False) -> bool:
    try:
        import httpx
        from dev_memory.config import SERVER_URL  # type: ignore
        r = httpx.get(f"{SERVER_URL}/health", timeout=0.8, trust_env=False)
        if r.status_code == 200:
            info = r.json()
            if info.get("ready"):
                return True
            if wake_gpu and info.get("unloaded_reason"):
                return True
    except Exception:
        pass
    return False


def _embed_batch(texts: list[str]) -> list[list[float]] | None:
    if not texts:
        return []
    try:
        import httpx
        from dev_memory.config import SERVER_URL  # type: ignore
        resp = httpx.post(
            f"{SERVER_URL}/embed",
            json={"texts": texts, "is_query": False, "instruct": None},
            timeout=120.0,
            trust_env=False,
        )
        resp.raise_for_status()
        return resp.json().get("vectors")
    except Exception:
        return None


def build_memory_record(dm_db, row: dict, detail: dict) -> dict | None:
    title_raw = str(detail.get("title") or row.get("title") or "").strip()
    if title_raw.lower() in NOISY_TITLES or len(title_raw) < 6:
        heads = detail.get("headings") or []
        uh = detail.get("userHead") or []
        title_raw = str(heads[0] if heads else (uh[0] if uh else "")).strip()
    title_raw = redact_text(title_raw, 125)
    if len(title_raw) < 8 or title_raw.lower() in NOISY_TITLES:
        return None

    agent = str(row.get("agent") or "agent")
    concs = [str(c).strip() for c in (detail.get("conclusions") or []) if str(c).strip()]
    uh = [str(u).strip() for u in (detail.get("userHead") or []) if str(u).strip()]
    heads = [str(h).strip() for h in (detail.get("headings") or []) if str(h).strip()]
    cmds = [str(c).strip() for c in (detail.get("commands") or []) if str(c).strip()]

    body_parts: list[str] = []
    if uh:
        body_parts.append(f"Goal: {redact_text(uh[0], 300)}")
    if heads:
        body_parts.append("Key Sections: " + " | ".join(heads[:8]))
    if concs:
        merged_c = "\n".join(concs)
        body_parts.append("Outcome:\n" + redact_text(merged_c, 1200, collapse_ws=False))
    if cmds:
        body_parts.append("Commands: " + "; ".join(cmds[:5]))

    content = "\n\n".join(body_parts).strip()
    if len(content) < 220 or not concs:
        return None

    kind = str(detail.get("kindHint") or row.get("kindHint") or "note")
    if kind not in dm_db.VALID_KINDS:
        kind = "note"

    ts = float(row.get("lastModifiedTs") or 0)
    date_tag = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%d") if ts > 0 else "unknown"
    return {
        "kind": kind,
        "title": f"[{agent} {date_tag}] {title_raw}",
        "content": content,
        "file_paths": [str(x) for x in (detail.get("filePaths") or [])[:8]],
        "symbols": [str(x) for x in (detail.get("symbols") or [])[:10]],
        "tags": ["session-distill", agent, kind],
        "source": f"session:{agent}:{row['id']}",
        "signalScore": int(detail.get("signalScore") or row.get("signalScore") or 0),
        "ageDays": float(row.get("ageDays") or 0),
    }


def _notify_gateway_enqueue(db_path: str, memory_id: int, text: str) -> bool:
    try:
        import httpx
        from dev_memory.config import SERVER_URL  # type: ignore
        r = httpx.post(
            f"{SERVER_URL}/embed/enqueue",
            json={"db_path": db_path, "memory_id": memory_id, "text": text},
            timeout=1.0,
            trust_env=False,
        )
        return r.status_code == 200
    except Exception:
        return False


def _notify_gateway_scan(project_root: str) -> bool:
    try:
        import httpx
        from dev_memory.config import SERVER_URL  # type: ignore
        r = httpx.post(
            f"{SERVER_URL}/consolidate/scan",
            json={"project_root": project_root, "force": False, "auto_policy": "safe"},
            timeout=2.0,
            trust_env=False,
        )
        return r.status_code == 200
    except Exception:
        return False


def run_sync(
    dm_db,
    out_dir: Path,
    pol: dict,
    apply: bool = False,
    min_score: int = 72,
    max_insert: int = 40,
    all_repos: bool = False,
    wake_gpu: bool = False,
    enqueue_gateway: bool = False,
    post_scan: bool = False,
) -> dict:
    sess_dir = out_dir / "analytics" / "sessions"
    idx_path = sess_dir / "sessions-index.jsonl"
    if not idx_path.exists():
        raise FileNotFoundError(f"Missing unified sessions index: {idx_path}")

    aliases, code_roots, extra_roots, core_repos = build_norm_context(pol, out_dir)
    rows: list[dict] = []
    with idx_path.open("r", encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            ln = ln.strip()
            if not ln:
                continue
            try:
                rows.append(json.loads(ln))
            except Exception:
                continue

    candidates_by_repo: dict[str, list[dict]] = {}
    existing_cache: dict[Path, set[str]] = {}
    skipped_reasons: dict[str, int] = {
        "subagent": 0, "low_signal": 0, "non_core_repo": 0, "missing_distilled": 0, "already_synced": 0, "low_content": 0
    }

    sorted_rows = sorted(rows, key=lambda r: (int(r.get("signalScore") or 0), float(r.get("lastModifiedTs") or 0)), reverse=True)
    for r in sorted_rows:
        if r.get("role") == "subagent":
            skipped_reasons["subagent"] += 1
            continue
        score = int(r.get("signalScore") or 0)
        if score < min_score:
            skipped_reasons["low_signal"] += 1
            continue
        ws_raw = str(r.get("workspace") or "")
        canon_ws = canonical_devmem_root(ws_raw, aliases, code_roots, extra_roots)
        if not canon_ws or not Path(canon_ws).exists():
            skipped_reasons["non_core_repo"] += 1
            continue
        if not all_repos and core_repos and _canon_slash(canon_ws) not in core_repos:
            skipped_reasons["non_core_repo"] += 1
            continue
        if not all_repos and not core_repos:
            skipped_reasons["non_core_repo"] += 1
            continue
        dp = str(r.get("distilledPath") or "")
        if not dp or not Path(dp).exists():
            skipped_reasons["missing_distilled"] += 1
            continue

        resolved_root = dm_db.resolve_project_root(canon_ws)
        db_path = dm_db.project_db_path(resolved_root)
        if db_path not in existing_cache:
            existing_cache[db_path] = _existing_sources(dm_db, db_path)

        source_key = f"session:{r.get('agent')}:{r.get('id')}"
        if source_key in existing_cache[db_path]:
            skipped_reasons["already_synced"] += 1
            continue

        try:
            detail = json.loads(gzip.decompress(Path(dp).read_bytes()).decode("utf-8", errors="replace"))
        except Exception:
            skipped_reasons["missing_distilled"] += 1
            continue

        rec = build_memory_record(dm_db, r, detail)
        if rec is None:
            skipped_reasons["low_content"] += 1
            continue

        rec["projectRoot"] = str(resolved_root)
        rec["dbName"] = db_path.name
        rec["dbPath"] = str(db_path)
        candidates_by_repo.setdefault(str(resolved_root), []).append(rec)

    flat_cands: list[dict] = []
    for _root_str, items in candidates_by_repo.items():
        flat_cands.extend(items[:max_insert])
    flat_cands.sort(key=lambda x: (x["signalScore"], -x["ageDays"]), reverse=True)
    selected = flat_cands[:max_insert]

    inserted = 0
    deduplicated = 0
    embedded = 0
    if apply and selected:
        use_embed = _probe_qwen_ready(wake_gpu=wake_gpu)
        vectors: list[list[float]] | None = None
        if use_embed:
            doc_texts = [
                dm_db.format_memory_for_embedding(
                    it["kind"], it["title"], it["content"], it["file_paths"], it["symbols"], it["tags"]
                )
                for it in selected
            ]
            vectors = _embed_batch(doc_texts)
            if vectors and len(vectors) == len(selected):
                embedded = len(vectors)
            else:
                vectors = None

        for i, it in enumerate(selected):
            vec = vectors[i] if vectors else None
            res = dm_db.insert_memory(
                db_path=Path(it["dbPath"]),
                kind=it["kind"],
                title=it["title"],
                content=it["content"],
                file_paths=it["file_paths"],
                symbols=it["symbols"],
                tags=it["tags"],
                source=it["source"],
                embedding=vec,
            )
            it["insertResult"] = res
            if res.get("deduplicated"):
                deduplicated += 1
            else:
                inserted += 1
                if enqueue_gateway and vec is None and res.get("id"):
                    doc_txt = dm_db.format_memory_for_embedding(
                        it["kind"], it["title"], it["content"], it["file_paths"], it["symbols"], it["tags"]
                    )
                    _notify_gateway_enqueue(it["dbPath"], int(res["id"]), doc_txt)
        if post_scan and inserted > 0:
            for proj_root in {it["projectRoot"] for it in selected if not (it.get("insertResult") or {}).get("deduplicated")}:
                _notify_gateway_scan(proj_root)

    rep = {
        "schema": 1,
        "generatedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
        "mode": "APPLY" if apply else "DRY_RUN",
        "minScore": min_score,
        "totalCandidates": sum(len(v) for v in candidates_by_repo.values()),
        "selectedCount": len(selected),
        "inserted": inserted,
        "deduplicated": deduplicated,
        "embeddedNow": embedded,
        "skippedReasons": skipped_reasons,
        "byProject": {k: len(v) for k, v in candidates_by_repo.items()},
        "items": [
            {
                "projectRoot": it["projectRoot"],
                "dbName": it["dbName"],
                "kind": it["kind"],
                "signalScore": it["signalScore"],
                "title": it["title"],
                "filePaths": it["file_paths"][:5],
                "symbols": it["symbols"][:5],
                "source": it["source"],
                "status": "INSERTED" if (apply and not (it.get("insertResult") or {}).get("deduplicated")) else ("DEDUP" if apply else "PREVIEW"),
            }
            for it in selected
        ],
    }

    j_out = sess_dir / "memory-bridge-sync-latest.json"
    j_tmp = j_out.with_suffix(".tmp")
    j_tmp.write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    j_tmp.replace(j_out)

    md_lines = [
        f"# Dev-Memory 会话工程记忆同步报告 ({rep['mode']})",
        f"- 生成时间：{rep['generatedAt']} ｜ 阈值：`signalScore >= {min_score}`（仅 Root 工程会话）",
        f"- 合格候选：**{rep['totalCandidates']}** ｜ 本次入选：**{len(selected)}** ｜ 新写入：**{inserted}** ｜ 向量化：{embedded} ｜ 去重跳过：{deduplicated}（已同步源={skipped_reasons['already_synced']}）",
        "",
        "## 按工作区分布",
    ]
    for k, cnt in sorted(rep["byProject"].items(), key=lambda x: x[1], reverse=True):
        md_lines.append(f"- `{k}`：**{cnt}** 条候选")
    md_lines += [
        "",
        "## 入选条目预览",
        "| 状态 | 分数 | 类别 | 目标库 | 标题 | 文件/符号 |",
        "|---|---:|---|---|---|---|",
    ]
    for it in rep["items"][:40]:
        hint = ", ".join((it["filePaths"][:2] + it["symbols"][:2])) or "-"
        md_lines.append(f"| {it['status']} | {it['signalScore']} | `{it['kind']}` | `{it['dbName']}` | {it['title']} | `{hint}` |")

    m_out = sess_dir / "memory-bridge-sync-latest.md"
    m_tmp = m_out.with_suffix(".tmp")
    m_tmp.write_text("\n".join(md_lines) + "\n", encoding="utf-8", newline="\n")
    m_tmp.replace(m_out)

    return rep


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--min-score", type=int, default=72)
    ap.add_argument("--max-insert", type=int, default=40)
    ap.add_argument("--all-repos", action="store_true")
    ap.add_argument("--wake-gpu", action="store_true")
    ap.add_argument("--enqueue-gateway", action="store_true")
    ap.add_argument("--post-scan", action="store_true")
    ap.add_argument("--policy-json", default="")
    args = ap.parse_args()

    pol = load_policy_with_local(args.policy_json)
    dms = pol.get("memory_bridge") or {}
    if dms.get("min_signal_score"):
        args.min_score = int(dms["min_signal_score"])

    dm_db = _import_devmem_db(pol)
    if dm_db is None:
        print(json.dumps({
            "ok": True,
            "skipped": True,
            "reason": "dev_memory package unavailable (set DEVMEM_SRC or dev_drive_root)",
        }, ensure_ascii=False))
        return 0

    rep = run_sync(
        dm_db=dm_db,
        out_dir=Path(args.out_dir),
        pol=pol,
        apply=args.apply,
        min_score=args.min_score,
        max_insert=args.max_insert,
        all_repos=args.all_repos,
        wake_gpu=args.wake_gpu,
        enqueue_gateway=args.enqueue_gateway,
        post_scan=args.post_scan,
    )
    print(json.dumps({
        "ok": True,
        "mode": rep["mode"],
        "totalCandidates": rep["totalCandidates"],
        "selectedCount": rep["selectedCount"],
        "inserted": rep["inserted"],
        "deduplicated": rep["deduplicated"],
        "embeddedNow": rep["embeddedNow"],
        "byProject": rep["byProject"],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
