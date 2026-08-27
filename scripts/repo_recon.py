#!/usr/bin/env python3
"""化石取证：从版本历史和注释痕迹里找设计缺陷留下的印子。

设计缺陷不会让 CI 变红，但它会在历史里留下化石：某个文件被反复 hotfix、
同一处不断叠补丁、两个文件总是被一起改（说明边界切错了）、成堆的 HACK 注释。
本脚本把这些痕迹量化出来。

输出的都是**线索不是结论**：churn 高也可能只是因为那里是活跃开发区，
大文件也可能天然就该大。要拿这些线索去代码里找机制，再判断合理性。

用法:
    python3 repo_recon.py [仓库路径] [--since "12 months ago"] [--top 12] [--json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict

EXCLUDE_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "dist", "build", "out",
    "target", "__pycache__", ".next", ".nuxt", "vendor", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".tox", "coverage", "htmlcov", ".cache",
    "site-packages", ".idea", ".gradle", "Pods", ".terraform", ".eggs",
    "bower_components",
}
CODE_EXT = {
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs",
    ".java", ".kt", ".rb", ".php", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs",
    ".swift", ".m", ".scala", ".sh", ".bash", ".sql", ".vue", ".svelte",
    ".lua", ".dart", ".ex", ".exs", ".erl", ".clj", ".hs", ".r", ".jl",
}
# 「这是在救火」的提交信息特征。中英文混排，覆盖国内团队常见写法。
FIX_RE = re.compile(
    r"(fix|bug|hotfix|patch|revert|rollback|workaround|temp\b|tmp\b|urgent|"
    r"修复|修正|临时|回滚|兜底|补丁|救火|应急|急修|规避|绕过|还原)", re.I,
)
MARKER_RE = re.compile(
    r"(TODO|FIXME|HACK|XXX|WORKAROUND|KLUDGE|DEPRECATED|临时|待重构|待优化|"
    r"先这样|不优雅|坑|历史原因|遗留)", re.I,
)
GENERATED_RE = re.compile(r"(lock|min\.js|\.map$|snapshot|__generated__|\.pb\.)", re.I)
MAX_FILE_BYTES = 2_000_000


def git(root: str, *args: str) -> str | None:
    try:
        out = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    return out.stdout


def is_interesting(path: str) -> bool:
    if any(part in EXCLUDE_DIRS for part in path.split("/")):
        return False
    if GENERATED_RE.search(path):
        return False
    return True


def collect_history(root: str, since: str):
    raw = git(root, "log", f"--since={since}", "--no-merges", "--name-only",
              "--pretty=format:@@%H|%s")
    if raw is None:
        return None
    churn: Counter[str] = Counter()
    fix_churn: Counter[str] = Counter()
    fix_subjects: dict[str, list[str]] = defaultdict(list)
    pairs: Counter[tuple[str, str]] = Counter()
    commits = 0
    subject = ""
    files: list[str] = []

    def flush():
        nonlocal files, subject
        kept = [f for f in files if is_interesting(f)]
        if kept:
            churn.update(kept)
            if FIX_RE.search(subject):
                fix_churn.update(kept)
                for f in kept:
                    if len(fix_subjects[f]) < 3:
                        fix_subjects[f].append(subject[:80])
            # 只统计小提交里的同变关系：大提交（重命名、格式化）会污染信号
            if 2 <= len(kept) <= 8:
                uniq = sorted(set(kept))
                for i in range(len(uniq)):
                    for j in range(i + 1, len(uniq)):
                        pairs[(uniq[i], uniq[j])] += 1
        files = []

    for line in raw.splitlines():
        if line.startswith("@@"):
            flush()
            commits += 1
            subject = line[2:].split("|", 1)[1] if "|" in line else ""
        elif line.strip():
            files.append(line.strip())
    flush()
    return {"commits": commits, "churn": churn, "fix_churn": fix_churn,
            "fix_subjects": fix_subjects, "pairs": pairs}


def collect_files(root: str):
    sizes: list[tuple[str, int]] = []
    markers: list[tuple[str, int, list[str]]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS and not d.startswith(".git")]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in CODE_EXT:
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if not is_interesting(rel):
                continue
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
                with open(full, "r", encoding="utf-8", errors="ignore") as fh:
                    lines = fh.read().splitlines()
            except OSError:
                continue
            sizes.append((rel, len(lines)))
            hits = [f"L{i}: {ln.strip()[:70]}" for i, ln in enumerate(lines, 1) if MARKER_RE.search(ln)]
            if hits:
                markers.append((rel, len(hits), hits[:3]))
    return sizes, markers


def table(headers: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    for r in rows:
        out.append("| " + " | ".join(str(c).replace("|", "\\|") for c in r) + " |")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="git + 注释层面的设计缺陷线索取证")
    ap.add_argument("root", nargs="?", default=".", help="仓库路径（默认当前目录）")
    ap.add_argument("--since", default="12 months ago", help='历史回溯窗口，默认 "12 months ago"')
    ap.add_argument("--top", type=int, default=12, help="每张表最多几行（默认 12）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print(f"路径不存在或不是目录: {root}", file=sys.stderr)
        return 2

    hist = collect_history(root, args.since)
    sizes, markers = collect_files(root)
    sizes.sort(key=lambda x: -x[1])
    markers.sort(key=lambda x: -x[1])
    top = args.top

    if args.json:
        payload = {
            "root": root,
            "since": args.since,
            "git": None if hist is None else {
                "commits": hist["commits"],
                "churn": hist["churn"].most_common(top),
                "fix_churn": [(f, c, hist["fix_subjects"].get(f, [])) for f, c in hist["fix_churn"].most_common(top)],
                "pairs": [[a, b, c] for (a, b), c in hist["pairs"].most_common(top)],
            },
            "largest_files": sizes[:top],
            "marker_hotspots": [(f, n, ex) for f, n, ex in markers[:top]],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print("## 化石取证（repo_recon）\n")
    print(f"仓库：`{root}`　窗口：{args.since}\n")
    print("> 以下都是**线索不是结论**。churn 高也可能只是活跃开发区；大文件也可能天然就该大。"
          "拿线索去代码里找机制，再判断设计是否合理。\n")

    if hist is None:
        print("_不是 git 仓库（或 git 不可用），跳过历史类信号。_\n")
    else:
        print(f"窗口内非合并提交 {hist['commits']} 个。\n")
        if hist["fix_churn"]:
            print("### 被「修复类」提交反复触碰的文件（最强信号：这里的设计在持续漏水）\n")
            rows = [[f"`{f}`", c, hist["churn"][f], "; ".join(hist["fix_subjects"].get(f, []))[:100]]
                    for f, c in hist["fix_churn"].most_common(top)]
            print(table(["文件", "修复类提交数", "总改动数", "提交信息样本"], rows) + "\n")
        if hist["churn"]:
            print("### 改动最频繁的文件\n")
            rows = [[f"`{f}`", c] for f, c in hist["churn"].most_common(top)]
            print(table(["文件", "改动次数"], rows) + "\n")
        pairs = [p for p in hist["pairs"].most_common(top * 2) if p[1] >= 3][:top]
        if pairs:
            print("### 总是被一起修改的文件对（边界可能切错了：一个概念被劈成两半）\n")
            rows = [[f"`{a}`", f"`{b}`", c] for (a, b), c in pairs]
            print(table(["文件 A", "文件 B", "同时改动次数"], rows) + "\n")

    if markers:
        total = sum(n for _, n, _ in markers)
        print(f"### TODO / HACK / 临时 标记聚集点（全库 {total} 处）\n")
        rows = [[f"`{f}`", n, ex[0] if ex else ""] for f, n, ex in markers[:top]]
        print(table(["文件", "标记数", "示例"], rows) + "\n")
        if len(markers) > top:
            print(f"（另有 {len(markers) - top} 个文件含标记未列出）\n")

    if sizes:
        print("### 最大的代码文件（体积常与责任过载相关）\n")
        rows = [[f"`{f}`", n] for f, n in sizes[:top]]
        print(table(["文件", "行数"], rows) + "\n")

    if not sizes and hist is None:
        print("没采集到任何信号：确认路径对不对，或该仓库是否只含非代码文件。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
