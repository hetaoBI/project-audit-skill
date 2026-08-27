#!/usr/bin/env bash
# 提交前敏感信息闸门：只扫这次暂存的文件，命中高置信凭据就拦下这次提交。
#
# 安装（每个人各装一次，.git/hooks 不进版本控制）：
#   cp assets/pre-commit-secrets.sh <项目>/.git/hooks/pre-commit
#   chmod +x <项目>/.git/hooks/pre-commit
#
# 要让全团队都装上，两种做法：
#   1) 把本文件提交到项目里（如 scripts/hooks/pre-commit），README 写一行安装命令，
#      并在 scripts/deploy.sh 的 init 子命令里顺手 cp + chmod（新人一次到位）；
#   2) 用 pre-commit 框架，.pre-commit-config.yaml 里加：
#        - repo: local
#          hooks:
#            - id: scan-secrets
#              name: 敏感信息扫描
#              entry: python3 <SKILL_DIR>/scripts/scan_secrets.py . --staged --fail-on high
#              language: system
#              pass_filenames: false
#
# 为什么只拦「高置信」：钩子一旦开始误拦，第一件被学会的事就是 `--no-verify`。
# 中置信与低置信的候选留给审查（模式 D）人工看，不放进这道闸门。
#
# 这道闸门拦得住「这一次别提交」，拦不住「已经在历史里」——那种只能靠换凭据解决。

set -uo pipefail

SCANNER="${SCAN_SECRETS:-$HOME/.claude/skills/project-audit/scripts/scan_secrets.py}"

if [ ! -f "$SCANNER" ]; then
    echo "pre-commit: 找不到扫描脚本 $SCANNER，跳过敏感信息检查" >&2
    echo "            用 SCAN_SECRETS=/path/to/scan_secrets.py 指定，或删掉这个钩子" >&2
    exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "pre-commit: 没有 python3，跳过敏感信息检查" >&2
    exit 0
fi

OUT="$(python3 "$SCANNER" . --staged --fail-on high 2>&1)"
STATUS=$?

if [ $STATUS -eq 0 ]; then
    exit 0
fi

if [ $STATUS -ne 1 ]; then
    # 扫描器自己出错（路径、参数、python 异常）不该挡住提交——
    # 一个会因为工具故障拦人的钩子，一周内就会被摘掉。
    echo "pre-commit: 敏感信息扫描执行失败（退出码 $STATUS），本次不拦。输出：" >&2
    echo "$OUT" >&2
    exit 0
fi

cat >&2 <<'MSG'

────────────────────────────────────────────────────────────
  提交被拦下：暂存区里有高置信的凭据形态
────────────────────────────────────────────────────────────
MSG
echo "$OUT" >&2
cat >&2 <<'MSG'

处理顺序（别只做第三步）：
  1. 确认这几个值是真的还是占位符（上面给的是脱敏指纹，按 file:line 自己看原文）
  2. 是真值 → 从暂存区撤下：git restore --staged <文件>
     真配置不该进库：把它加进 .gitignore，只提交 *.example
  3. 确认是占位符 / 公开 key（pk_ 一类）→ 本次跳过：git commit --no-verify

如果这个值曾经被提交过，撤下暂存区不解决问题——那把钥匙必须换掉。
────────────────────────────────────────────────────────────

MSG
exit 1
