#!/usr/bin/env python3
"""把文档里对代码世界的「声明」抽出来，检查它们指向的东西是否还存在。

只做一件确定性的事，不做定性判断：把文档中**写在反引号或代码块里**的
文件路径 / CLI 长选项 / 环境变量 / 代码标识符 抽出来，回代码库里找，
把找不到的列成疑点。

为什么只看反引号和代码块：真实的技术引用几乎总被写成代码格式，而散文里
出现的大写词、带点的短语大多是普通表达。这个限制把噪音降了一个数量级。

「找不到」不等于漂移——可能是外部工具的参数、示意用的占位名、第三方服务
字段、运行期才生成的产物。但「文档还在描述已经删掉或改名的东西」这类残留型
漂移几乎都会在这里露头，所以它是人工核对的起点，而不是结论。

默认跳过 CHANGELOG / release notes / ADR 等时间快照类文档：它们记录的是
"当时是这样"，与现状不符是正常的，扫它们只会制造假阳性。需要时加
--include-history。

用法:
    python3 scan_claims.py [仓库路径] [--top N] [--json] [--include-history]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

DOC_EXT = {".md", ".mdx", ".rst", ".txt", ".adoc"}
CODE_EXT = {
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs",
    ".java", ".kt", ".kts", ".rb", ".php", ".c", ".h", ".cc", ".cpp", ".hpp",
    ".cs", ".swift", ".m", ".mm", ".scala", ".sh", ".bash", ".zsh", ".fish",
    ".sql", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".json", ".env",
    ".tf", ".tfvars", ".gradle", ".vue", ".svelte", ".proto", ".graphql",
    ".lua", ".pl", ".r", ".jl", ".dart", ".ex", ".exs", ".erl", ".clj", ".hs",
    ".tpl", ".j2", ".html", ".css", ".scss", ".xml", ".plist", ".mk",
}
CODE_NAMES = {"Makefile", "Dockerfile", "Justfile", "Procfile", "Rakefile", "CMakeLists.txt"}
EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "dist",
    "build", "out", "target", "__pycache__", ".next", ".nuxt", "vendor",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", "coverage",
    "htmlcov", ".cache", "site-packages", ".idea", ".gradle", "Pods",
    ".terraform", ".eggs", "bower_components", ".serverless",
    # 机器产出目录：里面的 .txt / .md 是运行日志与 diff 快照，不是给人读的声明，
    # 扫它们会用几百条无意义疑点淹没真正的漂移
    "mlruns", "wandb", "lightning_logs", ".ipynb_checkpoints", "artifacts",
    "checkpoints", "runs", "logs", ".conda", ".ruff", ".parcel-cache",
}
HISTORY_RE = re.compile(r"(change ?log|history|release[-_ ]?notes?|news|/adr/|decision[-_ ]?record)", re.I)

FENCE_RE = re.compile(r"^\s*(```+|~~~+)\s*([\w+-]*)")
INLINE_RE = re.compile(r"`([^`\n]{2,160})`")
# 目录树示意图（├ └ │ ─）里的 token 全是排版产物，不是真引用
TREE_RE = re.compile(r"[─-╿]")
CJK_RE = re.compile(r"[　-〿一-鿿＀-￯]")

PATH_RE = re.compile(r"(?<![\w./-])(?:\./)?(?:[\w@.-]+/)+[\w@.-]+")
FILE_RE = re.compile(
    r"(?<![\w./-])[\w@-]+\.(?:py|pyi|js|jsx|mjs|ts|tsx|go|rs|java|kt|rb|php|c|h|cc|cpp|cs|swift|"
    r"scala|sh|bash|sql|ya?ml|toml|ini|cfg|conf|json|env|tf|proto|graphql|vue|svelte|lua|dart|md)"
    r"(?![\w/])"
)
FLAG_RE = re.compile(r"(?<![\w-])--[a-zA-Z][\w-]{1,40}")
ENV_RE = re.compile(r"(?<![\w])[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+(?![\w])")
IDENT_RE = re.compile(r"(?<![\w.])([A-Za-z_][\w]{2,}(?:\.[A-Za-z_][\w]{2,})*)\s*\(")
CMD_HEAD_RE = re.compile(r"^[a-zA-Z_][\w.-]*$")

SHELL_LANGS = {"bash", "sh", "shell", "zsh", "console", "shell-session", "shellsession", "terminal"}
# 运行期产物目录：文档提到它们时目录还不存在是正常的
OUTPUT_FIRST = {
    "out", "output", "outputs", "tmp", "temp", "logs", "log", "dist", "build",
    "target", "artifacts", "results", "coverage", "node_modules", "cache",
    ".venv", "venv", "env", "__pycache__", ".git",
}
FLAG_STOP = {
    "--help", "--version", "--verbose", "--quiet", "--force", "--dry-run",
    "--output", "--input", "--config", "--debug", "--all", "--recursive",
    "--global", "--save-dev", "--upgrade", "--user", "--yes", "--no-cache",
    "--name", "--file", "--path", "--port", "--host", "--env", "--build",
    "--rm", "--it", "--detach", "--follow", "--tail", "--json", "--format",
    "--editable", "--system", "--prod", "--watch", "--fix", "--check",
    "--no-verify", "--hard", "--soft", "--depth", "--branch", "--tags",
}
SQL_STOP = {
    "select", "from", "where", "and", "or", "not", "in", "left", "right",
    "inner", "outer", "join", "on", "group", "order", "by", "having", "limit",
    "offset", "union", "case", "when", "then", "else", "end", "as", "distinct",
    "count", "sum", "avg", "min", "max", "mean", "median", "coalesce", "cast",
    "date", "current_date", "current_timestamp", "now", "interval", "strftime",
    "date_trunc", "substr", "substring", "concat", "trim", "upper", "lower",
    "round", "abs", "nullif", "over", "partition", "row_number", "rank",
    "with", "insert", "update", "values", "create", "table", "exists", "like",
}
IDENT_STOP = {
    "print", "len", "range", "list", "dict", "set", "str", "int", "float",
    "bool", "open", "type", "isinstance", "getattr", "setattr", "format",
    "main", "init", "self", "super", "return", "if", "for", "while", "def",
    "class", "function", "require", "import", "export", "console.log", "log",
    "describe", "test", "expect", "assert", "new", "await", "async", "try",
    "catch", "throw", "map", "filter", "reduce", "join", "split", "append",
    "get", "post", "put", "delete", "run", "call", "exec", "echo", "cat",
    "sudo", "sorted", "enumerate", "zip", "any", "all", "input", "output",
    "example", "foo", "bar", "baz", "todo", "note", "and", "not", "the",
} | SQL_STOP
ENV_STOP = {"YOUR_API_KEY", "YOUR_TOKEN", "SOME_VAR", "MY_VAR", "FOO_BAR", "XXX_XXX"}
PLACEHOLDER_RE = re.compile(
    r"(your[-_.]|my[-_.]|example\.com|path/to|/path/|<[^>]+>|\.\.\.|xxx|placeholder|"
    r"^foo|^bar|^baz|\{\{|\$\{)", re.I,
)

MAX_FILE_BYTES = 1_500_000


def is_code_file(name: str) -> bool:
    return name in CODE_NAMES or os.path.splitext(name)[1].lower() in CODE_EXT


def read(path: str) -> str:
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return ""
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return ""


def code_spans(text: str):
    """产出 (行号, 代码文本, 是否在代码块内, 代码块语言)。目录树示意行直接丢弃。"""
    in_fence = False
    fence_marker = ""
    lang = ""
    for i, line in enumerate(text.splitlines(), 1):
        m = FENCE_RE.match(line)
        if m:
            marker = m.group(1)[:3]
            if not in_fence:
                in_fence, fence_marker, lang = True, marker, (m.group(2) or "").lower()
            elif marker == fence_marker:
                in_fence, fence_marker, lang = False, "", ""
            continue
        if TREE_RE.search(line):
            continue
        if in_fence:
            yield i, line, True, lang
        else:
            for span in INLINE_RE.findall(line):
                yield i, span, False, ""


def extract(span: str):
    """从一段代码文本里抽出候选声明，产出 (kind, token)。含中日韩字符的一律丢弃。"""
    def ok(tok: str) -> bool:
        return not CJK_RE.search(tok)

    for m in PATH_RE.finditer(span):
        tok = m.group(0)
        if "://" in tok or tok.startswith(("http", "www.")):
            continue
        if ok(tok):
            yield "path", tok
    for m in FILE_RE.finditer(span):
        if ok(m.group(0)):
            yield "path", m.group(0)
    for m in FLAG_RE.finditer(span):
        if ok(m.group(0)):
            yield "flag", m.group(0)
    for m in ENV_RE.finditer(span):
        if ok(m.group(0)):
            yield "env", m.group(0)
    for m in IDENT_RE.finditer(span):
        if ok(m.group(1)):
            yield "ident", m.group(1)


def main() -> int:
    ap = argparse.ArgumentParser(description="扫描文档声明是否仍指向存在的东西")
    ap.add_argument("root", nargs="?", default=".", help="仓库路径（默认当前目录）")
    ap.add_argument("--top", type=int, default=25, help="每类最多列出多少条（默认 25）")
    ap.add_argument("--json", action="store_true", help="输出 JSON 而非 markdown")
    ap.add_argument("--include-history", action="store_true",
                    help="连 CHANGELOG / release notes / ADR 一起扫（默认跳过，它们是时间快照）")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print(f"路径不存在或不是目录: {root}", file=sys.stderr)
        return 2

    # 一次遍历同时建立：文档清单、代码清单、路径索引
    docs: list[str] = []
    codes: list[str] = []
    rel_paths: set[str] = set()
    basenames: dict[str, list[str]] = {}
    dir_names: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        if rel_dir != ".":
            rel_paths.add(rel_dir)
            dir_names.add(rel_dir.rsplit("/", 1)[-1])
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            rel_paths.add(rel)
            basenames.setdefault(fn, []).append(rel)
            ext = os.path.splitext(fn)[1].lower()
            if ext in DOC_EXT:
                docs.append(full)
            elif is_code_file(fn):
                codes.append(full)

    if not args.include_history:
        docs = [d for d in docs if not HISTORY_RE.search(os.path.relpath(d, root))]

    haystack = "\n".join(read(p) for p in codes)

    def path_resolves(doc_rel: str, norm: str) -> bool:
        # 文档里的相对路径可能相对于文档自身目录、也可能相对于它的任一祖先目录
        # （常见写法：子目录文档引用「项目根/xxx」）。逐级试一遍再判定找不到。
        cands = [norm]
        doc_dir = os.path.dirname(doc_rel)
        parts = doc_dir.split("/") if doc_dir else []
        for i in range(len(parts), 0, -1):
            cands.append(os.path.normpath(os.path.join("/".join(parts[:i]), norm)).replace(os.sep, "/"))
        for c in cands:
            if c in rel_paths or os.path.exists(os.path.join(root, c)):
                return True
        return False

    seen: set[tuple[str, str]] = set()
    suspects: dict[str, list[dict]] = {"path": [], "path_moved": [], "flag": [], "env": [], "ident": []}
    commands: list[dict] = []
    total_claims = 0

    for doc in docs:
        rel_doc = os.path.relpath(doc, root).replace(os.sep, "/")
        text = read(doc)
        if not text:
            continue
        if "diff --git" in text[:500]:
            continue  # 落盘的 diff / patch 快照，不是声明
        for lineno, span, in_fence, lang in code_spans(text):
            if in_fence and lang in SHELL_LANGS:
                cmd = span.strip().lstrip("$").strip()
                head = cmd.split()[0] if cmd.split() else ""
                if cmd and not cmd.startswith("#") and len(cmd) < 200 and CMD_HEAD_RE.match(head):
                    commands.append({"doc": rel_doc, "line": lineno, "cmd": cmd})
            for kind, tok in extract(span):
                total_claims += 1
                key = (kind, tok)
                if key in seen:
                    continue
                seen.add(key)
                if PLACEHOLDER_RE.search(tok):
                    continue
                item = {"doc": rel_doc, "line": lineno, "token": tok, "context": span.strip()[:160]}
                if kind == "path":
                    norm = re.sub(r"^\./", "", tok).replace(os.sep, "/")
                    if len(norm) < 3:
                        continue
                    if norm.split("/", 1)[0] in OUTPUT_FIRST:
                        continue
                    # 斜杠并列的散文（"是/否"、"OVERWRITE/INTO"、字段枚举
                    # "a_cnt/b_cnt/c_cnt"）不是路径。无扩展名的候选，要求首段确实是
                    # 仓库里存在的目录名，否则丢弃——这是假阳性的最大来源。
                    if "." not in norm.rsplit("/", 1)[-1] and norm.split("/", 1)[0] not in dir_names:
                        continue
                    if path_resolves(rel_doc, norm):
                        continue
                    base = norm.rsplit("/", 1)[-1]
                    if base in basenames:
                        item["found_at"] = ", ".join(basenames[base][:3])
                        suspects["path_moved"].append(item)
                    elif norm in haystack:
                        continue  # 代码里出现过这个路径字符串，可能是运行期构造
                    else:
                        suspects["path"].append(item)
                elif kind == "flag":
                    if tok in FLAG_STOP or tok in haystack or tok.lstrip("-").replace("-", "_") in haystack:
                        continue
                    suspects["flag"].append(item)
                elif kind == "env":
                    if tok in ENV_STOP or tok.lower() in SQL_STOP or tok in haystack:
                        continue
                    suspects["env"].append(item)
                elif kind == "ident":
                    last = tok.rsplit(".", 1)[-1]
                    if tok.lower() in IDENT_STOP or last.lower() in IDENT_STOP:
                        continue
                    if last.isupper():  # 全大写 + 括号，基本都是 SQL 函数或宏
                        continue
                    if last in haystack:
                        continue
                    suspects["ident"].append(item)

    result = {
        "root": root,
        "docs_scanned": len(docs),
        "code_files_scanned": len(codes),
        "claims_extracted": total_claims,
        "unique_claims": len(seen),
        "suspects": suspects,
        "commands": commands,
    }

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    n_suspect = sum(len(v) for v in suspects.values())
    print("## 声明疑点扫描（scan_claims）\n")
    print(f"扫了 {len(docs)} 个文档文件、{len(codes)} 个代码文件；抽出 {len(seen)} 条唯一声明，"
          f"其中 **{n_suspect} 条在代码库里找不到**。\n")
    print("> 找不到不等于漂移：可能是外部工具的参数、示意名或运行期动态构造。逐条看一眼上下文再定性。\n")

    sections = [
        ("path", "找不到的文件路径（可能已删除）", ["文档位置", "声明的路径", "上下文"]),
        ("path_moved", "路径对不上但同名文件存在（可能已移动）", ["文档位置", "声明的路径", "实际在"]),
        ("flag", "找不到的 CLI 长选项", ["文档位置", "选项", "上下文"]),
        ("env", "找不到的环境变量 / 配置键", ["文档位置", "变量", "上下文"]),
        ("ident", "找不到的代码标识符", ["文档位置", "标识符", "上下文"]),
    ]
    for kind, title, headers in sections:
        rows = suspects[kind]
        if not rows:
            continue
        shown = rows[: args.top]
        print(f"### {title}（{len(rows)} 条）\n")
        print("| " + " | ".join(headers) + " |")
        print("|" + "---|" * len(headers))
        for r in shown:
            third = r.get("found_at", r["context"]).replace("|", "\\|")
            print(f"| `{r['doc']}:{r['line']}` | `{r['token']}` | {third} |")
        if len(rows) > len(shown):
            print(f"\n（另有 {len(rows) - len(shown)} 条同类未列出，加 --top 调整）")
        print()

    if commands:
        uniq: dict[str, dict] = {}
        for c in commands:
            uniq.setdefault(c["cmd"], c)
        shown = list(uniq.values())[: args.top]
        print(f"### 文档里的可执行命令（{len(uniq)} 条唯一，建议实跑验证）\n")
        print("| 文档位置 | 命令 |")
        print("|---|---|")
        for c in shown:
            print(f"| `{c['doc']}:{c['line']}` | `{c['cmd'][:120]}` |")
        if len(uniq) > len(shown):
            print(f"\n（另有 {len(uniq) - len(shown)} 条未列出）")
        print()

    if n_suspect == 0:
        print("没有发现指向不存在对象的声明。这只排除了「残留型」漂移，"
              "行为描述是否与实现一致仍需人工核对。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
