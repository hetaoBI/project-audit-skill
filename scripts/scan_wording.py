#!/usr/bin/env python3
"""把声明里**容易被读错**的语言信号定位出来（模式 C · 语义清晰度审查的起点）。

与 scan_claims.py 的分工：那个问「声明指向的东西还在不在」（真假），
这个问「这句话读的人会不会理解成另一个意思」（清不清楚）。两者互不覆盖——
一句话可以完全属实，同时把人带沟里。

只做确定性的字符串定位，**不做任何语义判断**。四类信号：

1. **排他性断言**（只 / 仅 / 唯一 / 一律 / 永不 / 总是 / 全部 / 保证…）
   ——排他词把边界画死了，而边界最容易写窄或写宽。「库账号名只对团队管理员可见」
   这类句子的错，永远错在那个「只」上。逐条回代码核对边界是不是真的那么绝对。
2. **不可行动的模糊措辞**（尽快 / 适当 / 若干 / 定期 / 及时 / 合理…）
   ——读者无法据此做任何判断。该给数的地方给了词，就是在把决定权推给读者。
3. **同一名词被冠以不同数量**（「八个透镜」与「九个透镜」同时存在）
   ——文档内部的自相冲突，纯字符串就能发现，命中率高且几乎没有争议。
4. **同一概念的多种叫法**（「取数账号」/「库账号」/「团队账号」）
   ——读者要自己猜这几个是不是同一个东西，猜错就找错地方。

四类都是**候选**不是结论：排他词大多数时候是对的，模糊词在非承诺句里无害，
数量差异可能本就指两件事，叫法相近也可能确实是两个概念。判定标准、
「必须造得出错误读法」这条铁律，见 references/semantic-clarity.md。

用法:
    python3 scan_wording.py [仓库路径] [--top N] [--json] [--include-history]
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import sys

DOC_EXT = {".md", ".mdx", ".rst", ".txt", ".adoc"}
# 面向用户的文案主要住在这些文件里（只取其中含中文的行）
CODE_EXT = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs", ".java",
    ".kt", ".rb", ".php", ".swift", ".vue", ".svelte", ".sh", ".bash",
    ".ini", ".cfg", ".conf", ".yaml", ".yml", ".toml", ".json", ".html",
}
EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "dist",
    "build", "out", "target", "__pycache__", ".next", ".nuxt", "vendor",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", "coverage",
    "htmlcov", ".cache", "site-packages", ".idea", ".gradle", "Pods",
    ".terraform", ".eggs", "bower_components", ".serverless",
    "mlruns", "wandb", "lightning_logs", ".ipynb_checkpoints", "artifacts",
    "checkpoints", "runs", "logs", ".conda", ".ruff", ".parcel-cache",
}
HISTORY_RE = re.compile(
    r"(change ?log|history|release[-_ ]?notes?|news|/adr/|decision[-_ ]?record)", re.I
)
CJK_RE = re.compile(r"[　-〿一-鿿＀-￯]")
FENCE_RE = re.compile(r"^\s*(```+|~~~+)")

# ---------------------------------------------------------------- 词表

# 1) 排他性断言：**划范围**的那一类词。刻意不收「必须 / 无法 / 不允许」（祈使或事实陈述，
#    很少产生两种读法），也不收「只是 / 只在 / 只需 / 只会」（多为语气词，收了就是刷屏）。
#    留下的都是「谁能 / 谁不能、有几个、是不是全部」——错就错在这里。
ABSOLUTE = [
    "只有", "只对", "只能", "只允许", "仅对", "仅限", "仅有", "仅供", "仅在",
    "唯一", "一律", "永不", "绝不", "从不", "从来不", "总是", "任何人", "所有人",
    "全体", "全部", "不可能", "保证",
    "everyone", "anyone", "always", "never", "only ", "guarantee", "guaranteed",
    "all users", "exclusively",
]
# 2) 不可行动的模糊措辞：读者据此做不出任何判断
VAGUE = [
    "尽快", "尽量", "适当", "适时", "若干", "少量", "大量", "较多", "较少", "较快",
    "较慢", "定期", "及时", "足够", "合理", "必要时", "原则上", "视情况", "酌情",
    "一般来说", "通常情况下", "相应地", "等等", "之类", "尽可能", "适度", "尽早",
    "soon", "asap", "appropriate", "reasonable", "as needed", "periodically",
    "several", "some time", "if necessary",
]
# 3) 数量词：中文数字 → int
CN_NUM = {
    "零": 0, "一": 1, "两": 2, "二": 2, "三": 3, "四": 4, "五": 5, "六": 6,
    "七": 7, "八": 8, "九": 9, "十": 10,
}
# 名词最多取 6 字，之后按 2..N 的每个前缀分别登记（见 main 里的说明）：中文没有词边界，
# 「八个透镜依次过一遍」与「九个透镜详解」贪心切出来的名词不一样，只有按前缀索引才对得上。
COUNT_RE = re.compile(
    r"(?<![\w.])(?P<num>[0-9]{1,4}|[零一两二三四五六七八九十]{1,3})\s*"
    r"(?P<cls>[个条种类步项份层档块张道句篇本组段处轮套遍回])?\s*"
    r"(?P<noun>[一-鿿A-Za-z][一-鿿A-Za-z_]{1,5})"
)
# 计量单位 / 时间 / 纯序数：这些名词后面跟不同的数是天经地义的
COUNT_STOP = {
    "月", "日", "年", "天", "周", "小时", "分钟", "秒", "毫秒", "次", "人", "行",
    "列", "字", "页", "元", "米", "级", "版", "位", "名", "台", "套", "轮", "遍",
    "点", "度", "万", "千", "百", "库", "表", "文件", "参数", "值", "结果", "数据",
    "用户", "任务", "记录", "选项", "字段", "以上", "以下", "左右", "之间",
    "部分", "情况", "方面", "时候", "地方", "东西",
    "具体", "主要", "重要", "完整", "详细", "相关", "同样", "分别", "各自",
}
# 4) 术语提取：文档里被强调标记包起来的名词，多半就是这个项目的"概念"。
#    强调标记也常被用来强调**整句话**，那些不是术语——靠下面两道过滤挡掉。
TERM_RE = re.compile(r"[「『【]([^」』】\n]{2,12})[」』】]|\*\*([^*\n]{2,12})\*\*")
TERM_STOP = {
    "注意", "提示", "警告", "说明", "重要", "推荐", "可选", "必填", "非必选",
    "是", "否", "有", "无", "见", "如下", "例", "例如", "以及", "或者", "以上",
}
# 出现这些字，说明括起来的是一个句子/短语而不是一个名字
TERM_BAD = set("的是不了吗呢会要把被让就都而及或和与也很才更再没有，。？！、；：（）()+/\\|<>=~")


def looks_like_term(t: str) -> bool:
    return (
        2 <= len(t) <= 8
        and t.count(" ") <= 1
        and not any(ch in TERM_BAD for ch in t)
        and t not in TERM_STOP
        and bool(CJK_RE.search(t))
    )


def iter_files(root: str, include_history: bool):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS and not d.startswith(".")]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in DOC_EXT and ext not in CODE_EXT:
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            if not include_history and HISTORY_RE.search(rel.replace(os.sep, "/")):
                continue
            yield rel, full, ext in DOC_EXT


def prose_lines(path: str, is_doc: bool):
    """产出 (行号, 这一行的散文内容)。

    文档：跳过围栏代码块、表格分隔行、纯链接行——那些不是给人读的句子。
    代码：只取含中文的行（面向用户的文案基本都带中文），其余是逻辑不是声明。
    """
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read().splitlines()
    except OSError:
        return
    in_fence = False
    for i, line in enumerate(raw, 1):
        if is_doc:
            if FENCE_RE.match(line):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            if re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", line):
                continue
            text = re.sub(r"`[^`\n]*`", " ", line)          # 行内代码不是散文
            text = re.sub(r"!?\[[^\]]*\]\([^)]*\)", " ", text)  # 链接与图片
        else:
            if not CJK_RE.search(line):
                continue
            text = line
        if text.strip():
            yield i, text


def first_hit(text: str, words):
    """这一行里命中的第一个词 → (词, 位置)；没有则 None。

    带一道抑制：命中词后面紧跟「性 / 化」时跳过——「设计合理性」「唯一性」「及时性」
    里的那几个字是在构词，不是在对读者做承诺，收进来就是纯噪音。
    """
    low = text.lower()
    for word in words:
        pos = low.find(word.lower()) if word.isascii() else text.find(word)
        if pos < 0:
            continue
        if text[pos + len(word): pos + len(word) + 1] in {"性", "化"}:
            continue
        return word.strip(), pos
    return None


def sentence_around(text: str, pos: int, width: int = 60) -> str:
    """取命中词周围的一句话，用于人工判断。按中英文句读切。"""
    left = max(0, pos - width)
    right = min(len(text), pos + width)
    seg = text[left:right].strip()
    return re.split(r"\s{4,}", seg)[0].strip(" #*->|")


def to_int(num: str):
    if num.isdigit():
        return int(num)
    if num == "十":
        return 10
    if len(num) == 1:
        return CN_NUM.get(num)
    if len(num) == 2 and num[0] == "十":
        return 10 + CN_NUM.get(num[1], 0)
    if len(num) == 2 and num[1] == "十":
        return CN_NUM.get(num[0], 0) * 10
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="定位声明里容易被读错的语言信号（模式 C）")
    ap.add_argument("root", nargs="?", default=".", help="仓库路径")
    ap.add_argument("--top", type=int, default=20, help="每类最多列几条（默认 20）")
    ap.add_argument("--only", choices=["counts", "alias", "absolute", "vague"],
                    help="只看某一类（排他性断言在大仓里动辄几百条，配合 --top 分批过）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--include-history", action="store_true",
                    help="连 CHANGELOG / release notes / ADR 一起扫（默认跳过）")
    args = ap.parse_args()
    root = os.path.abspath(args.root)

    absolute: list[dict] = []
    vague: list[dict] = []
    counts: dict[str, list[dict]] = {}
    terms: dict[str, dict] = {}
    n_doc = n_code = 0

    for rel, full, is_doc in iter_files(root, args.include_history):
        n_doc, n_code = (n_doc + 1, n_code) if is_doc else (n_doc, n_code + 1)
        for lineno, text in prose_lines(full, is_doc):
            hit = first_hit(text, ABSOLUTE)
            if hit:                            # 一行只报一次，避免同句刷屏
                absolute.append({"file": rel, "line": lineno, "word": hit[0],
                                 "context": sentence_around(text, hit[1])})
            hit = first_hit(text, VAGUE)
            if hit:
                vague.append({"file": rel, "line": lineno, "word": hit[0],
                              "context": sentence_around(text, hit[1])})
            # 数量冲突只在文档里找：代码注释里的「查两次」「取 3 行」说的是各自那一段的局部
            # 事实，彼此本来就不该一致；而文档是对同一个东西反复描述，才会出现两个数打架。
            for m in (COUNT_RE.finditer(text) if is_doc else ()):
                # 行首/表格单元格开头的数字是**编号**不是数量：「| 4 失败路径 |」说的是第 4 个透镜，
                # 不是"4 个失败"。不挡掉它，每一份带编号列表的文档都会刷出一堆假冲突。
                before = text[: m.start()].rstrip()
                if not before.strip(" \t|-*#>·、,，.。:："):
                    continue
                # 同理：「1 责任边界 · 2 真相来源 · 3 隐式契约」里 · 后面的也全是编号
                if before.endswith(("·", "、")):
                    continue
                noun, n = m.group("noun"), to_int(m.group("num"))
                # 在第一个虚词处截断而不是整条丢弃：「九个透镜的详细信号」要留下"透镜"，
                # 丢掉它就等于漏报——这正是本检测器最该抓的那种冲突。
                for i, ch in enumerate(noun):
                    if ch in TERM_BAD:
                        noun = noun[:i]
                        break
                if n is None or len(noun) < 2:
                    continue
                hit = {"file": rel, "line": lineno, "n": n,
                       "context": sentence_around(text, m.start())}
                # 中文没有词边界：同一个概念在两句话里被切成不同长度的名词
                # （「透镜依次过」vs「透镜详解」），所以按每个前缀都登记一份，
                # 事后再挑「最长且仍能把两处对上」的那个前缀来报。
                for k in range(2, len(noun) + 1):
                    key = noun[:k]
                    if key in COUNT_STOP:
                        continue
                    counts.setdefault(key, []).append(hit)
            if is_doc:
                for m in TERM_RE.finditer(text):
                    t = (m.group(1) or m.group(2) or "").strip()
                    if not looks_like_term(t):
                        continue
                    e = terms.setdefault(t, {"term": t, "count": 0, "file": rel, "line": lineno})
                    e["count"] += 1

    # 数量冲突：同一名词出现过两个以上不同的数，且分布在不同的行
    raw_conflicts: dict[str, dict] = {}
    for noun, hits in counts.items():
        distinct = sorted({h["n"] for h in hits})
        sites = {(h["file"], h["line"], h["n"]) for h in hits}
        if len(distinct) < 2 or len({(f, l) for f, l, _ in sites}) < 2:
            continue
        raw_conflicts[noun] = {
            "noun": noun, "values": distinct, "sites": sites,
            "hits": sorted({(h["file"], h["line"], h["n"]): h for h in hits}.values(),
                           key=lambda h: (h["file"], h["line"])),
        }
    # 前缀去重：短前缀只有在**比它的任何延长都多覆盖一处**时才留下（它是那个把两处
    # 串起来的公共名）；否则保留更具体的长名。避免「透镜」「透镜详」各报一遍。
    conflicts = []
    for noun, c in raw_conflicts.items():
        longer = [o for k, o in raw_conflicts.items() if k != noun and k.startswith(noun)]
        if longer and any(len(o["sites"]) >= len(c["sites"]) for o in longer):
            continue
        conflicts.append(c)
    for c in conflicts:
        c.pop("sites", None)
    conflicts.sort(key=lambda c: (-len(c["values"]), -len(c["hits"]), c["noun"]))

    # 叫法聚类：互相包含、或相似度够高的术语归成一组
    names = sorted(terms, key=lambda t: (-terms[t]["count"], t))
    parent = {t: t for t in names}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i, a in enumerate(names):
        for b in names[i + 1:]:
            short, long_ = (a, b) if len(a) <= len(b) else (b, a)
            related = (
                # 一个是另一个的一部分，且长的没长出太多——「取数账号」/「团队取数账号」算，
                # 「信号」/「grep 线索 + 历史信号」不算（那是句子不是别名）
                (short in long_ and len(long_) - len(short) <= 4)
                # 或者两个都够长且写法高度接近（错别字、全半角、多一个字）
                or (len(short) >= 3 and difflib.SequenceMatcher(None, a, b).ratio() >= 0.75)
            )
            if related:
                ra, rb = find(a), find(b)
                if ra != rb:
                    parent[rb] = ra
    groups: dict[str, list[str]] = {}
    for t in names:
        groups.setdefault(find(t), []).append(t)
    aliases = [
        {"members": [terms[t] for t in sorted(g, key=lambda x: -terms[x]["count"])]}
        for g in groups.values()
        # 至少有一个成员是反复出现的正式叫法，否则只是两个各说一次的短语碰巧像
        if len(g) > 1 and max(terms[t]["count"] for t in g) >= 2
    ]
    aliases.sort(key=lambda g: -sum(m["count"] for m in g["members"]))

    result = {
        "root": root, "docs_scanned": n_doc, "code_files_scanned": n_code,
        "absolute": absolute, "vague": vague,
        "count_conflicts": conflicts, "alias_groups": aliases,
    }
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    print("## 语义清晰度信号扫描（scan_wording）\n")
    print(f"扫了 {n_doc} 个文档文件、{n_code} 个代码文件（只取其中的散文与中文文案）。\n")
    print("> 四类都是**候选不是结论**。判定靠一条铁律：造得出「另一种同样合理的读法」"
          "并说得出谁会那样读，才算数。见 references/semantic-clarity.md。\n")

    # 文档排在代码前面：面向读者的声明比内部文案更值得先看
    absolute.sort(key=lambda r: (not r["file"].lower().endswith((".md", ".rst", ".txt")), r["file"]))
    vague.sort(key=lambda r: (not r["file"].lower().endswith((".md", ".rst", ".txt")), r["file"]))

    def table(rows, title, headers, render, kind=None):
        if not rows or (args.only and args.only != kind):
            return
        shown = rows[: args.top]
        print(f"### {title}（{len(rows)} 条）\n")
        print("| " + " | ".join(headers) + " |")
        print("|" + "---|" * len(headers))
        for r in shown:
            print(render(r))
        if len(rows) > len(shown):
            print(f"\n（另有 {len(rows) - len(shown)} 条未列出，加 --top 调整）")
        print()

    table(conflicts, "同一名词被冠以不同数量（自相冲突，命中率最高）",
          ["名词", "出现过的数", "位置"],
          lambda c: "| `{}` | {} | {} |".format(
              c["noun"], " / ".join(str(v) for v in c["values"]),
              "、".join(f"`{h['file']}:{h['line']}`(={h['n']})" for h in c["hits"][:4])),
          kind="counts")

    table(aliases, "同一概念的多种叫法（易混淆候选）",
          ["这一组叫法", "各自出现次数", "首次出现"],
          lambda g: "| {} | {} | `{}:{}` |".format(
              " / ".join(f"「{m['term']}」" for m in g["members"][:5]),
              " / ".join(str(m["count"]) for m in g["members"][:5]),
              g["members"][0]["file"], g["members"][0]["line"]),
          kind="alias")

    table(absolute, "排他性断言（逐条回代码核对边界是不是真那么绝对）",
          ["位置", "词", "上下文"],
          lambda r: "| `{}:{}` | {} | {} |".format(
              r["file"], r["line"], r["word"], r["context"].replace("|", "\\|")[:70]),
          kind="absolute")

    table(vague, "不可行动的模糊措辞（该给数的地方给了词）",
          ["位置", "词", "上下文"],
          lambda r: "| `{}:{}` | {} | {} |".format(
              r["file"], r["line"], r["word"], r["context"].replace("|", "\\|")[:70]),
          kind="vague")

    if not (conflicts or aliases or absolute or vague):
        print("四类信号都没命中。这只排除了「用词层面」的可疑处，"
              "**句子结构造成的歧义（一句话两种读法、指代不明、条件从句挂错）扫不出来**，仍需人工读。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
