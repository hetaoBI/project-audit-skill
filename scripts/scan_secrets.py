#!/usr/bin/env python3
"""敏感信息暴露扫描（模式 D 的起点）：不该被看到的东西，现在谁看得到。

与另外三个脚本的分工：scan_claims 问「声明指向的东西还在不在」，
scan_wording 问「这句话会不会被读错」，repo_recon 问「历史里有没有设计缺陷的化石」；
本脚本只问一件事——**仓库里有没有本不该被外人看到的东西，以及它已经走出多远**。

「走出多远」是这类问题唯一重要的维度，所以每一条命中都要带三个事实：

1. **它在哪**（file:line）；
2. **它进 git 了吗**（工作树 / 已被跟踪 / 曾在历史里）——进了就必须按已泄露处理，
   删文件不解决问题，`git log -p` 还在，别人的 clone、CI 缓存、fork、镜像也都还在；
3. **它有没有被 .gitignore 挡住**——没挡住的，下一次 `git add -A` 就进去了。

输出默认脱敏（`前3…后2 (len, sha1)`），`--reveal` 才给原文。
**为什么脱敏、指纹怎么用、命中之后怎么判怎么修，见 references/secret-exposure.md 的两条铁律**——
那里是唯一一份完整口径，本文件不复述。一句话版本：报告会被转发，抄一遍原文就是第二个泄露点。

假阳性是这类扫描的主要成本，所以输出分三个置信档，从高到低看：
带厂商前缀的凭据形态（几乎不会错）→ 泛化赋值（已过滤占位符与 `${VAR}` 引用）→ 纯高熵串（需人工）。
结尾给出**排除了多少候选、为什么排除**——不给这个数，用户没法判断覆盖面。
判定阶梯与「看起来像但不是 / 不像但是」两张表同样在 secret-exposure.md。

用法:
    python3 scan_secrets.py [仓库路径] [--top N] [--json]
    python3 scan_secrets.py . --history            # 顺带扫 git 历史（按敏感文件名过滤，一次遍历）
    python3 scan_secrets.py . --staged --fail-on high   # pre-commit 钩子用法，命中即非零退出
    python3 scan_secrets.py . --reveal             # 打印原文（谨慎）

本脚本只给候选，不给结论。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict

EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "dist",
    "build", "out", "target", "__pycache__", ".next", ".nuxt", "vendor",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", "coverage",
    "htmlcov", ".cache", "site-packages", ".idea", ".gradle", "Pods",
    ".terraform", ".eggs", "bower_components", ".serverless",
    "mlruns", "wandb", "lightning_logs", ".ipynb_checkpoints",
    ".conda", ".ruff", ".parcel-cache",
    # 与兄弟脚本的差异是**故意的**：它们还排掉 logs / runs / artifacts / checkpoints，
    # 本脚本不排——凭据最常见的泄露地点之一就是日志与运行产物。别"顺手对齐"回去。
}
# 这些文件里的长随机串是哈希与指纹，不是凭据；扫它们只会刷屏
NOISE_FILE_RE = re.compile(
    r"(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|"
    r"Cargo\.lock|composer\.lock|go\.sum|Gemfile\.lock|requirements\.txt\.lock|"
    r"\.min\.(js|css)$|\.map$|\.svg$|\.lock$|\.snap$)", re.I)
# 密钥扫描工具自身的模式表会命中自己；**讲密钥怎么处理的文档同理**——它必须写出
# `mysql://user:pass@host` 这样的示例形态，否则读者认不出来
SELF_RE = re.compile(
    r"(scan_secrets|secret[-_]?scan|detect[-_]?secrets|gitleaks|trufflehog|"
    r"\.secrets\.baseline|secret[-_]?patterns|secret[-_]?exposure|"
    r"secrets?[-_]?(guide|policy|handling|checklist))", re.I)
BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".pdf", ".zip",
    ".gz", ".tar", ".bz2", ".xz", ".7z", ".rar", ".mp3", ".mp4", ".mov", ".avi",
    ".wav", ".ttf", ".otf", ".woff", ".woff2", ".eot", ".so", ".dylib", ".dll",
    ".exe", ".bin", ".dat", ".db", ".sqlite", ".sqlite3", ".pyc", ".class",
    ".jar", ".wasm", ".pkl", ".npy", ".parquet", ".xlsx", ".docx", ".pptx",
}
MAX_BYTES = 2_000_000

# ---------------------------------------------------------------- 文件名规则
# 「文件名就说明里面装的是真值」——这一类不看内容也是发现，因为它一旦被跟踪，
# 内容是什么已经不重要了：该换的凭据就是它装的那些。
#
# 每条五个字段：(判文件名的正则, 类型, 为什么算, example 文件是否也报, git 历史用的 pathspec)
# **globs 必须与正则同步改**——它是 --history 把过滤下推给 git 的依据，
# 漏一个 glob 就等于那类文件在历史里查不到。两者放在同一行就是为了一起改。
SENSITIVE_NAMES = [
    (re.compile(r"(^|/)\.env(\.[\w.-]+)?$"), "环境变量真值文件",
     "只有 .env.example / .env.sample / .env.template 该进 git", False,
     (".env", "*/.env", ".env.*", "*/.env.*")),
    (re.compile(r"(^|/)(config|settings|secrets?|credentials?)\.(ini|cfg|conf|toml|ya?ml|json|py|js|ts)$"),
     "配置文件（可能含真值）", "确认是 example 还是真配置；真配置应只在部署机上", False,
     ("config.*", "*/config.*", "settings.*", "*/settings.*", "secret*.*", "*/secret*.*",
      "credential*.*", "*/credential*.*")),
    (re.compile(r"\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk|asc|gpg)$"), "私钥 / 证书 / 密钥库",
     "私钥进库等于凭据已泄露，必须换密钥对", False,
     ("*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx", "*.ppk", "*.asc", "*.gpg")),
    (re.compile(r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)(\.pub)?$"), "SSH 私钥",
     ".pub 无所谓，无后缀的那个是私钥", False,
     ("id_rsa*", "*/id_rsa*", "id_dsa*", "*/id_dsa*", "id_ecdsa*", "*/id_ecdsa*",
      "id_ed25519*", "*/id_ed25519*")),
    (re.compile(r"(^|/)\.(npmrc|pypirc|netrc|htpasswd|htdigest|dockercfg|git-credentials|pgpass|my\.cnf)$"),
     "工具凭据文件", "这些文件的存在意义就是装 token / 口令", False,
     (".npmrc", "*/.npmrc", ".pypirc", "*/.pypirc", ".netrc", "*/.netrc",
      ".htpasswd", "*/.htpasswd", ".htdigest", "*/.htdigest", ".dockercfg", "*/.dockercfg",
      ".git-credentials", "*/.git-credentials", ".pgpass", "*/.pgpass", ".my.cnf", "*/.my.cnf")),
    (re.compile(r"(^|/)(\.aws|\.ssh|\.gnupg|\.kube)/"), "整个凭据目录被拷进项目",
     "常见于「为了让容器能连上」而复制进来", False,
     (".aws/*", "*/.aws/*", ".ssh/*", "*/.ssh/*", ".gnupg/*", "*/.gnupg/*", ".kube/*", "*/.kube/*")),
    (re.compile(r"service[-_]?account.*\.json$|.*firebase.*adminsdk.*\.json$|gcp[-_]?key.*\.json$"),
     "云服务账号密钥", "GCP / Firebase 服务账号 json 就是一把长期钥匙", False,
     ("*service?account*.json", "*firebase*adminsdk*.json", "*gcp?key*.json")),
    (re.compile(r"\.(sql|dump|bak|backup|old|orig|copy|save|swp|tmp)$|\.sql\.gz$|~$"),
     "备份 / 数据导出", "库导出常含真实用户数据；.bak 类命名最容易逃过 .gitignore 通配", True,
     ("*.sql", "*.sql.gz", "*.dump", "*.bak", "*.backup", "*.old", "*.orig",
      "*.copy", "*.save", "*.swp", "*.tmp", "*~")),
    (re.compile(r"(^|/)(dump|backup|export|prod|production)[\w.-]*\.(csv|tsv|xlsx?|json|jsonl)$"),
     "可能的生产数据导出", "按里面有没有真实个人数据判定", False,
     ("dump*.*", "*/dump*.*", "backup*.*", "*/backup*.*", "export*.*", "*/export*.*",
      "prod*.*", "*/prod*.*")),
]
HISTORY_PATHSPEC = sorted({g for entry in SENSITIVE_NAMES for g in entry[4]})

EXAMPLE_RE = re.compile(r"\.(example|sample|template|dist|tpl|j2)$|"
                        r"(^|/)[\w.-]*(example|sample|template)[\w.-]*\.", re.I)
TEST_RE = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?|mocks?|testdata|e2e)(/|$)|"
                     r"(^|/)(test_|conftest|.*_test\.|.*\.test\.|.*\.spec\.)", re.I)
FRONTEND_RE = re.compile(r"\.(js|jsx|ts|tsx|vue|svelte|html)$")
CONFIG_SIGNAL_RE = re.compile(
    r"(^|/)(\.env|config[\w.]*\.(ini|cfg|conf|ya?ml|toml)|Dockerfile)")
DOCKERFILE_RE = re.compile(r"(^|/)Dockerfile")

# ---------------------------------------------------------------- 高置信凭据
# 带厂商前缀 / 固定结构，形态本身就说明它是什么。第三个字段 = 跳过 looks_real
# （私钥头与 webhook URL 没有"熵"可言，形态本身就是结论）。
HIGH_CONF = [
    ("AWS Access Key ID", re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"), False),
    ("GitHub token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b"), False),
    ("GitHub fine-grained PAT", re.compile(r"\b(github_pat_[A-Za-z0-9_]{22,255})\b"), False),
    ("GitLab token", re.compile(r"\b(glpat-[A-Za-z0-9\-_]{20,})\b"), False),
    ("Slack token", re.compile(r"\b(xox[baprse]-[A-Za-z0-9-]{10,})\b"), False),
    ("Slack webhook", re.compile(r"(https://hooks\.slack\.com/services/T[A-Za-z0-9/+]{20,})"), True),
    ("飞书 / 钉钉 / 企微 webhook",
     re.compile(r"(https://(?:open\.feishu\.cn|open\.larksuite\.com|oapi\.dingtalk\.com|"
                r"qyapi\.weixin\.qq\.com)/[\w/.-]*(?:hook|webhook|send)[\w/.-]*\??[\w=&-]{16,})", re.I),
     True),
    ("飞书 app secret 形态", re.compile(r"\b(cli_[a-z0-9]{14,})\b"), False),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), False),
    ("Google OAuth client secret", re.compile(r"\b(GOCSPX-[A-Za-z0-9\-_]{20,})\b"), False),
    ("OpenAI key", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9\-_]{20,})\b"), False),
    ("Anthropic key", re.compile(r"\b(sk-ant-[A-Za-z0-9\-_]{20,})\b"), False),
    ("Stripe 私钥（live）", re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{16,})\b"), False),
    ("Twilio auth token", re.compile(r"\b(SK[0-9a-fA-F]{32})\b"), False),
    ("SendGrid key", re.compile(r"\b(SG\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{16,})\b"), False),
    ("npm token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"), False),
    ("PyPI token", re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{20,})\b"), False),
    ("Docker Hub PAT", re.compile(r"\b(dckr_pat_[A-Za-z0-9\-_]{20,})\b"), False),
    ("HuggingFace token", re.compile(r"\b(hf_[A-Za-z0-9]{30,})\b"), False),
    ("私钥文件头",
     re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)"), True),
    ("JWT（可能含身份与内部字段）",
     re.compile(r"\b(eyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,})"), False),
    ("连接串内嵌口令",
     re.compile(r"\b((?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|rediss|amqps?|clickhouse|"
                r"hive2?|impala|presto|trino|mssql|oracle|ftp|sftp|https?)://"
                r"[^\s:/@\"'`|]{1,64}:[^\s:/@\"'`|]{3,128}@[^\s\"'`|<>)\]]{3,})", re.I), False),
    ("JDBC 内嵌口令",
     re.compile(r"(jdbc:[a-z0-9]+://[^\s\"']*[?&](?:password|pwd)=[^\s&\"';]{3,})", re.I), False),
]
# 本来就是公开的，别报——报了会训练用户忽略这类告警
PUBLIC_OK_RE = re.compile(r"\b(pk_live_|pk_test_|sk_test_|pub_|publishable)", re.I)

# ---------------------------------------------------------------- 泛化赋值
SECRET_KEY_RE = re.compile(
    r"(?<![\w.])((?:[a-z0-9_.\-]*)?(?:passwd|password|pwd|secret|token|api[_-]?key|"
    r"access[_-]?key|secret[_-]?key|private[_-]?key|app[_-]?secret|corp[_-]?secret|"
    r"client[_-]?secret|auth[_-]?token|refresh[_-]?token|bearer|credential|"
    r"jwt[_-]?secret|encrypt[_-]?key|salt|passphrase|license[_-]?key|dsn)"
    r"(?:[a-z0-9_.\-]*)?)\s*(?:[:=]|=>|:=)\s*"
    r"(?P<q>[\"'`]?)(?P<val>[^\s\"'`,;)}\]]{4,200})(?P=q)", re.I)
PLACEHOLDER_RE = re.compile(
    r"(your|yours|xxx+|\*\*\*|\.\.\.|change[-_ ]?me|placeholder|example|examp|dummy|"
    r"fake|sample|foo|bar|baz|todo|tbd|fixme|redact|masked|hidden|none|null|nil|"
    r"undefined|empty|blank|不填|待填|示例|占位|替换|填入|此处|xxxx)", re.I)
REFERENCE_RE = re.compile(
    r"(\$\{|\$\(|%\(|\{\{|<%|os\.(getenv|environ)|process\.env|import\.meta\.env|"
    r"System\.getenv|ENV\[|getenv\(|config\.(get|read)|settings\.|secrets?\.|"
    r"vault|keyring|<[A-Za-z_]|\[REDACTED\])", re.I)
WEAK_CREDS = {
    "123456", "12345678", "123456789", "password", "passwd", "admin", "root",
    "test", "test123", "abc123", "111111", "000000", "qwerty", "letmein",
    "654321", "admin123", "root123", "123123", "888888", "666666", "a123456",
}
NUMERIC_RE = re.compile(r"[\d.,:_+-]+")
ENUM_RE = re.compile(r"(true|false|yes|no|on|off|localhost|utf-?8|root|admin|user|"
                     r"default|auto|latin1|sha256|md5|hmac|bearer|basic)", re.I)
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
CLASS_RES = (re.compile(r"[a-z]"), re.compile(r"[A-Z]"), re.compile(r"\d"), re.compile(r"[^\w]"))

# ---------------------------------------------------------------- 非凭据敏感信息
EMAIL_PUBLIC_RE = re.compile(r"@(example\.(com|org|net)|test|localhost|foo|bar|"
                             r"users\.noreply\.github\.com|email\.com|mail\.com)\b", re.I)
# `git@github.com:owner/repo.git` 是 SSH 的 user@host，不是邮箱——而克隆命令几乎
# 出现在每个仓库的 README 里，不排掉它这一段会对所有项目误报一条
SSH_URL_RE = re.compile(r"^(git|hg|svn|_netrc)@", re.I)
# 连接串 user:pass@host 与 .internal 一类假 TLD 会被邮箱正则吃进来，先排掉
NOT_A_TLD = {"internal", "intranet", "corp", "lan", "local", "svc", "cluster",
             "prod", "dev", "test", "uat", "sit", "staging"}
ID18_RE = re.compile(r"\d{18}")


def _keep_email(v: str, line: str, start: int) -> bool:
    if EMAIL_PUBLIC_RE.search(v) or SSH_URL_RE.match(v):
        return False
    if v.rsplit(".", 1)[-1].lower() in NOT_A_TLD:
        return False
    # 前一个字符是 : 或 / → 这是 URL 里的 user:pass@host，不是邮箱
    return not (start > 0 and line[start - 1] in ":/")


def _keep_id(v: str, line: str, start: int) -> bool:
    return not (ID18_RE.fullmatch(v) and v.startswith("0"))


# 每条四个字段：(类型, 正则, 过滤器 or None, 排除计数用的理由 or None)
PII = [
    ("中国大陆手机号", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), None, None),
    ("身份证号形态", re.compile(r"(?<![\dXx])\d{17}[\dXx](?![\dXx])"), _keep_id, None),
    ("邮箱", re.compile(r"\b[\w.%+-]{2,}@[\w.-]{2,}\.[A-Za-z]{2,}\b"), _keep_email, None),
    ("银行卡形态", re.compile(r"(?<!\d)(?:4\d{15}|5[1-5]\d{14}|62\d{14,17})(?!\d)"), None, None),
]
# 「环境域名」那一类只有在同一行出现主机 / 连接语境时才算，不然 threading.local、
# config.dev、env.test 这些代码里的属性访问会把这一段刷满
HOSTISH_RE = re.compile(r"(://|@|\bhost\b|hostname|\bserver\b|endpoint|domain|\burl\b|"
                        r"\bssh\b|\bping\b|nginx|proxy_pass|\bcname\b)", re.I)


def _keep_ip(v: str, line: str, start: int) -> bool:
    return not v.startswith(("10.0.0.0", "192.168.0.0"))


def _keep_env_domain(v: str, line: str, start: int) -> bool:
    return bool(HOSTISH_RE.search(line))


# 第五个字段 = 样例要不要打码（内网 IP 写进报告本身就是拓扑泄露）
INTRANET = [
    ("内网 IP", re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
                          r"192\.168\.\d{1,3}\.\d{1,3}|"
                          r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"),
     _keep_ip, None, True),
    ("内网主机名", re.compile(r"\b[\w-]+\.(?:internal|intranet|corp|lan)\b(?![\w.-])", re.I),
     None, None, False),
    ("环境域名（需主机语境）",
     re.compile(r"\b[\w-]+\.(?:local|test|prod|staging|uat|sit|dev)\b(?![\w.-])", re.I),
     _keep_env_domain, "`.local` / `.dev` 一类后缀但无主机语境（多为代码属性访问）", False),
]
# 报表 / 格式化代码里的 r['token'] 不是凭据泄露；真泄露读的是 config["password"]
LOOP_VAR_KEY_RE = re.compile(
    r"\b(?:r|x|d|e|k|v|kv|row|rec|item|obj|col|field|hdr|h)\s*\[\s*[\"']"
    r"(?:password|passwd|token|secret|api_?key|credential)[\"']\s*\]", re.I)
# 运行时把凭据 / 内部事实送出去的线索——静态 grep 找不到密钥，但找得到这些出口
RUNTIME_LEAK = [
    ("整份配置被打日志",
     re.compile(r"(print|console\.(log|error|warn)|log(?:ger|ging)?\.\w+)\s*\(\s*[^)\n]{0,40}"
                r"\b(config|conf|settings|cfg|env|os\.environ|credentials?|secrets?)\b", re.I)),
    ("凭据变量出现在日志 / 打印语句里",
     re.compile(r"(print|console\.\w+|log(?:ger|ging)?\.\w+)\s*\([^)\n]{0,120}"
                r"\b(password|passwd|token|secret|api_?key|credential)\b", re.I)),
    ("debug 模式硬开",
     re.compile(r"\b(debug\s*=\s*True|DEBUG\s*:\s*true|app\.run\([^)]*debug\s*=\s*True|"
                r"FLASK_DEBUG\s*=\s*1|NODE_ENV\s*=\s*['\"]?development)", re.I)),
    ("异常 / traceback 直接回给调用方",
     re.compile(r"(return|jsonify|JSONResponse|res\.(send|json)|raise\s+HTTPException)"
                r"[^)\n]{0,60}(traceback\.format_exc|str\(e\)|e\.message|repr\(e\)|\$\{err)", re.I)),
    ("凭据写进 URL query（会进 access log 与 Referer）",
     re.compile(r"[?&](?:token|access_token|api_?key|password|pwd|secret|sig|signature)=", re.I)),
    ("前端可见的环境变量名里带 secret / key",
     re.compile(r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|VUE_APP|PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*"
                r"(?:SECRET|PRIVATE|TOKEN|PASSWORD|API_?KEY)[A-Z0-9_]*\b")),
]
ENTROPY_STR_RE = re.compile(r"[\"'`]([A-Za-z0-9+/=_\-]{24,120})[\"'`]")
HEX_ONLY_RE = re.compile(r"[0-9a-f]{32,64}", re.I)

# ---------------------------------------------------------------- 廉价前置门
# 每组一个"字面量超集"门：门不过就整组跳过。**门必须是该组的严格超集**——
# 每条正则要么以某个字面量前缀开头，要么必含某个固定片段，门收齐这些片段即可。
# 实测：一行普通代码原本要跑 37 条正则（约 18 µs），加门后 95% 的行只跑 5 条门（约 6 µs）。
# 改 / 加 pattern 时**必须同步把它的字面量加进对应的门**，否则那条 pattern 静默失效。
HIGH_CONF_GATE = re.compile(                                    # 大小写敏感（"SK" 若忽略大小写会被 task/risk 命中）
    r"AKIA|ASIA|ABIA|ACCA|gh[pousr]_|github_pat_|glpat-|xox|GOCSPX-|AIza|"
    r"sk-|sk_live|rk_live|SG\.|npm_|pypi-|dckr_pat_|hf_|cli_|eyJ|"
    r"BEGIN|://|jdbc:|SK[0-9a-fA-F]{8}")
HIGH_CONF_GATE_I = re.compile(r"hooks\.slack|feishu|larksuite|dingtalk|weixin", re.I)
# 注意 `key` 不能单独进门：SECRET_KEY_RE 里所有含 key 的分支都带前缀
# （api / access / secret / private / encrypt / license），裸 `key` 会被 JSON 数据文件
# 的每一行命中，门就白设了。同理 RUNTIME_GATE 不收裸 `log`（login / dialog / catalog）。
SECRET_KEY_GATE = re.compile(
    r"passw|pwd|secret|token|bearer|credential|salt|passphrase|dsn|"
    r"(?:api|access|private|encrypt|licen[cs]e)[_-]?key", re.I)
RUNTIME_GATE = re.compile(
    r"print\s*\(|console\.|log(?:ger|ging)?\.|\bdebug\b|node_env|"
    r"traceback\.format_exc|str\(e\)|e\.message|repr\(e\)|\$\{err|"
    r"jsonify|jsonresponse|res\.(?:send|json)|httpexception|"
    r"(?:next_public|vite|react_app|vue_app|public|nuxt_public)_|"
    r"[?&](?:token|access_token|api_?key|password|pwd|secret|sig|signature)=", re.I)
# 手机号 1[3-9]+9 位、身份证 18 位、银行卡 15~19 位——门取各自的最短必要前缀
PII_GATE = re.compile(r"1[3-9]\d{7}|\d{15}|@")
INTRANET_GATE = re.compile(
    r"10\.\d|172\.\d|192\.168|\.internal|\.intranet|\.corp|\.lan|"
    r"\.local|\.test|\.prod|\.staging|\.uat|\.sit|\.dev", re.I)

# 高熵段的门：ENTROPY_STR_RE 要求引号 + 24~120 个该字符集的字符，
# 所以「存在 24 个连续的该类字符」是它的超集，且远比「这行有引号吗」选择性强。
ENTROPY_GATE = re.compile(r"[A-Za-z0-9+/=_\-]{24}")

# **不要再往上加一道「总门」**（把这几个门union成一条正则先过一遍）。试过，更慢：
# ENTROPY_GATE 这一条几乎每行代码都命中（任何 24 字符的标识符 / 路径 / base64 都算），
# 于是总门滤不掉任何东西，只是白跑一次 search。实测大仓库 1.8s → 2.6s。
# 门要保持**每组一条、各自够窄**，收益全在"窄"上，不在"少"上。

# （该有的规则, 判 .gitignore 里有没有的正则, 这条规则对应的文件形态）
GITIGNORE_WANT = [
    (".env", re.compile(r"^\s*\*?\.env"), re.compile(r"(^|/)\.env(\.|$)")),
    ("config.ini（真配置，example 除外）",
     re.compile(r"^\s*/?\*?config[\w.]*\.(ini|cfg|conf|toml|ya?ml)"),
     re.compile(r"(^|/)(config|settings|secrets?)\.(ini|cfg|conf|toml|ya?ml)$")),
    ("*.pem / *.key", re.compile(r"^\s*\*?\.(pem|key)"),
     re.compile(r"\.(pem|key|p12|pfx|jks)$")),
    ("*.bak / *.old / *~（备份最容易漏）",
     re.compile(r"^\s*\*?[.\-]?(bak|backup|old|orig|save)|~$"),
     re.compile(r"\.(bak|backup|old|orig|save)$|~$")),
    ("*.sqlite / *.db（本地库常含真实数据）", re.compile(r"^\s*\*?\.(sqlite3?|db)"),
     re.compile(r"\.(sqlite3?|db)$")),
]


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def fingerprint(val: str) -> str:
    """指纹只有这一个定义——显示用的 sha1 与跨位置比对用的 fp 必须是同一个值，
    否则「同一个值出现在多处」那张表会和它自己显示的 sha1 打架。"""
    return hashlib.sha1(val.encode("utf-8", "replace")).hexdigest()[:8]


def mask(val: str, fp: str, reveal: bool = False) -> str:
    if reveal:
        return val
    shown = val.replace("`", "").replace("|", "")   # 只影响显示，不影响指纹
    if len(shown) <= 6:
        return f"(len={len(val)}, sha1:{fp})"
    return f"{shown[:3]}…{shown[-2:]} (len={len(val)}, sha1:{fp})"


def mask_ip(ip: str) -> str:
    parts = ip.split(".")
    return ".".join(parts[:2] + ["x", "x"]) if len(parts) == 4 else ip


def redact_line(line: str, val: str, reveal: bool) -> str:
    line = line.strip()[:200]
    if not reveal and val and len(val) > 4:
        line = line.replace(val, "«已脱敏»")
    return line.replace("|", "\\|").replace("`", "'")


def looks_real(val: str) -> tuple[bool, str]:
    """返回（像不像真值, 备注）。备注用于在报告里解释为什么收它 / 为什么排它。"""
    v = val.strip().strip("\"'`")
    if len(v) < 4:
        return False, "太短"
    if REFERENCE_RE.search(v):
        return False, "是引用 / 占位插值，不是字面值"
    if v.lower() in WEAK_CREDS:
        return True, "弱口令硬编码"
    if PLACEHOLDER_RE.search(v):
        return False, "占位符字样"
    if len(v) < 8:
        return False, "太短且非常见弱口令"
    if v.count(" ") >= 2:
        return False, "像句子不像凭据"
    if NUMERIC_RE.fullmatch(v):
        return False, "纯数字 / 版本号"
    if ENUM_RE.fullmatch(v):
        return False, "枚举值 / 算法名"
    if UUID_RE.fullmatch(v):
        return False, "UUID"
    classes = sum(bool(r.search(v)) for r in CLASS_RES)
    # len / classes 是 O(1)，entropy 要建 Counter——先试便宜的
    if len(v) >= 32 or (classes >= 3 and len(v) >= 10) or entropy(v) >= 3.0:
        return True, ""
    return False, "熵与字符构成都不像随机凭据"


def git(root: str, *args: str, timeout: int = 60) -> str | None:
    try:
        p = subprocess.run(["git", "-C", root, *args], capture_output=True,
                           text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout if p.returncode == 0 else None


def read_lines(path: str) -> list[str] | None:
    """一次读取同时兼顾三件事：二进制识别、大小上限、文本解码。
    分两次 open（先探二进制再读文本）会让每个文件多一次 open+read，冷缓存下尤其贵。"""
    if os.path.splitext(path)[1].lower() in BINARY_EXT:
        return None
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_BYTES + 1)
    except OSError:
        return None
    if len(data) > MAX_BYTES or b"\0" in data[:4096]:
        return None
    return data.decode("utf-8", "replace").splitlines()


def walk(root: str) -> list[str]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            try:
                if os.path.getsize(full) > MAX_BYTES:
                    continue
            except OSError:
                continue
            out.append(rel)
    return sorted(out)


def aggregate(store: dict, rel: str, label: str, sample: str, st: str, field: str) -> None:
    """按 (文件, 类型) 聚合，最多留 3 个样例——一个 fixture 刷几百行不该刷几百条。"""
    e = store.get((rel, label))
    if e is None:
        e = {"file": rel, "kind": label, "count": 0, field: [], "status": st}
        store[(rel, label)] = e
    e["count"] += 1
    if len(e[field]) < 3 and sample not in e[field]:
        e[field].append(sample)


def select_files(root: str, staged: bool, in_git: bool) -> list[str] | None:
    """扫哪些文件。None = 参数不成立（调用方负责报错）。"""
    if not staged:
        return walk(root)
    if not in_git:
        return None
    diff = git(root, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR") or ""
    return [p for p in diff.split("\0") if p and os.path.exists(os.path.join(root, p))]


def main() -> int:
    ap = argparse.ArgumentParser(description="敏感信息暴露扫描（默认脱敏输出）")
    ap.add_argument("root", nargs="?", default=".", help="仓库路径（默认当前目录）")
    ap.add_argument("--top", type=int, default=15, help="每段最多列几条")
    ap.add_argument("--json", action="store_true", help="输出 JSON 而不是 markdown")
    ap.add_argument("--reveal", action="store_true",
                    help="打印命中原文（默认脱敏；只在确认输出不会被转发时用）")
    ap.add_argument("--staged", action="store_true",
                    help="只扫 git 暂存区里的文件（pre-commit 钩子用）")
    ap.add_argument("--history", action="store_true",
                    help="顺带扫 git 历史（按敏感文件名 pathspec 过滤，一次遍历）")
    ap.add_argument("--fail-on", choices=["never", "high", "any"], default="never",
                    help="命中时的退出码：high = 有高置信命中就非零（钩子用）")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print(f"路径不存在：{root}", file=sys.stderr)
        return 2

    in_git = git(root, "rev-parse", "--git-dir") is not None
    tracked = set()
    if in_git:
        ls = git(root, "ls-files", "-z") or ""
        tracked = {p for p in ls.split("\0") if p}

    files = select_files(root, args.staged, in_git)
    if files is None:
        print("--staged 需要在 git 仓库里用", file=sys.stderr)
        return 2

    # .gitignore 覆盖判定：一次批量调用，比逐文件 check-ignore 快一个量级
    ignored: set[str] = set()
    if in_git and files:
        try:
            p = subprocess.run(["git", "-C", root, "check-ignore", "--stdin"],
                               input="\n".join(files), capture_output=True,
                               text=True, timeout=60)
            ignored = {ln.strip() for ln in p.stdout.splitlines() if ln.strip()}
        except (OSError, subprocess.TimeoutExpired):
            pass

    def status(rel: str) -> str:
        if not in_git:
            return "不在 git 管理下（判不了）"
        if rel in tracked:
            return "**已被 git 跟踪**"
        if rel in ignored:
            return "已 gitignore"
        return "**未跟踪也未忽略**"

    name_hits: list[dict] = []
    high_hits: list[dict] = []
    generic_hits: list[dict] = []
    entropy_hits: list[dict] = []
    runtime_hits: list[dict] = []
    pii_agg: dict[tuple[str, str], dict] = {}
    intranet_agg: dict[tuple[str, str], dict] = {}
    excluded: Counter = Counter()
    fingerprints: dict[str, set[str]] = defaultdict(set)
    scanned = 0
    # 每个文件只算一次的谓词，供文件名规则、内容扫描、.gitignore 体检共用
    finfo: list[tuple[str, bool, str]] = []

    for rel in files:
        if SELF_RE.search(rel):
            excluded["扫描器自身 / 密钥扫描配置"] += 1
            continue
        is_example = bool(EXAMPLE_RE.search(rel))
        st = status(rel)
        finfo.append((rel, is_example, st))

        # ---- 1. 文件名规则（不看内容）
        for pat, kind, note, example_ok, _globs in SENSITIVE_NAMES:
            if not pat.search("/" + rel):
                continue
            if is_example and not example_ok:
                excluded["example / 模板文件名"] += 1
            else:
                name_hits.append({"file": rel, "kind": kind, "note": note,
                                  "status": st, "example": is_example})
            break

        # ---- 2~6. 内容扫描
        if NOISE_FILE_RE.search(rel):
            excluded["噪音文件（lock / min / map / snap）"] += 1
            continue
        lines = read_lines(os.path.join(root, rel))
        if lines is None:
            continue
        scanned += 1
        is_test = bool(TEST_RE.search(rel))
        is_frontend = bool(FRONTEND_RE.search(rel))
        base_flag = ("example 文件里写了真值形态" if is_example
                     else "测试目录" if is_test else "")

        for i, line in enumerate(lines, 1):
            if len(line) > 2000:
                continue
            claimed = False       # 这一行已经被更高置信的段收走了吗

            # 高置信凭据
            if HIGH_CONF_GATE.search(line) or HIGH_CONF_GATE_I.search(line):
                for label, pat, always in HIGH_CONF:
                    for m in pat.finditer(line):
                        val = m.group(1)
                        if PUBLIC_OK_RE.search(line) and "私钥" not in label:
                            excluded["本来就公开的 key（pk_ / publishable）"] += 1
                            continue
                        ok, why = looks_real(val)
                        if not ok and not always:
                            excluded[f"高置信模式但值是{why or '占位'}"] += 1
                            continue
                        fp = fingerprint(val)
                        fingerprints[fp].add(f"{rel}:{i}")
                        claimed = True
                        high_hits.append({
                            "file": rel, "line": i, "kind": label, "status": st,
                            "value": mask(val, fp, args.reveal), "fp": fp,
                            "context": redact_line(line, val, args.reveal),
                            "flag": base_flag,
                        })

            # 泛化赋值
            if not claimed and SECRET_KEY_GATE.search(line):
                for m in SECRET_KEY_RE.finditer(line):
                    key, val = m.group(1), m.group("val")
                    ok, why = looks_real(val)
                    if not ok:
                        excluded[f"泛化赋值但{why}"] += 1
                        continue
                    stripped = val.strip("\"'`")
                    fp = fingerprint(stripped)
                    fingerprints[fp].add(f"{rel}:{i}")
                    claimed = True
                    generic_hits.append({
                        "file": rel, "line": i, "key": key, "status": st,
                        "value": mask(stripped, fp, args.reveal), "fp": fp,
                        "why": why or "形态像随机凭据",
                        "context": redact_line(line, val, args.reveal),
                        "flag": base_flag or ("前端代码（发出去的 bundle 里人人可见）"
                                              if is_frontend else ""),
                    })

            # 运行时外泄线索
            if RUNTIME_GATE.search(line):
                for label, pat in RUNTIME_LEAK:
                    if not pat.search(line):
                        continue
                    if "凭据变量出现在日志" in label and LOOP_VAR_KEY_RE.search(line):
                        excluded["日志里的 r['token'] 式取值（报表代码，非凭据）"] += 1
                        break
                    runtime_hits.append({"file": rel, "line": i, "kind": label,
                                         "context": redact_line(line, "", args.reveal)})
                    break

            # 非凭据敏感信息（按文件聚合）
            if PII_GATE.search(line):
                for label, pat, keep, reason in PII:
                    for m in pat.finditer(line):
                        if keep and not keep(m.group(0), line, m.start()):
                            if reason:
                                excluded[reason] += 1
                            continue
                        aggregate(pii_agg, rel, label, str(i), st, "lines")
            if INTRANET_GATE.search(line):
                for label, pat, keep, reason, do_mask in INTRANET:
                    for m in pat.finditer(line):
                        v = m.group(0)
                        if keep and not keep(v, line, m.start()):
                            if reason:
                                excluded[reason] += 1
                            continue
                        sample = mask_ip(v) if do_mask and not args.reveal else v
                        aggregate(intranet_agg, rel, label, sample, st, "samples")

            # 高熵裸串（低置信，只在没被上面任何一段收走时才看）
            if not claimed and not is_example and len(line) < 400 \
                    and ENTROPY_GATE.search(line):
                for m in ENTROPY_STR_RE.finditer(line):
                    val = m.group(1)
                    ent = entropy(val)
                    if ent < 4.2:
                        continue
                    if HEX_ONLY_RE.fullmatch(val):
                        excluded["纯十六进制（多为哈希 / commit sha）"] += 1
                        continue
                    if PLACEHOLDER_RE.search(val) or REFERENCE_RE.search(val):
                        continue
                    if PUBLIC_OK_RE.search(val):
                        continue
                    entropy_hits.append({
                        "file": rel, "line": i, "status": st,
                        "value": mask(val, fingerprint(val), args.reveal),
                        "entropy": round(ent, 2),
                        "context": redact_line(line, val, args.reveal),
                    })

    # ---- 7. .gitignore 与打包面（钩子模式下跳过：它一条都影响不了 --fail-on high 的结果，
    #         却要多跑一次全仓 ls-files -i -c，每次 commit 都白付这个钱）
    hygiene: list[dict] = []
    if not args.staged:
        gi_path = os.path.join(root, ".gitignore")
        gi_lines = []
        if os.path.exists(gi_path):
            with open(gi_path, encoding="utf-8", errors="replace") as f:
                gi_lines = f.read().splitlines()
        elif in_git and files:
            hygiene.append({"item": ".gitignore 不存在",
                            "detail": "任何真值文件都是一次 `git add -A` 的距离"})
        if gi_lines:
            gi_active = [ln for ln in gi_lines if not ln.strip().startswith("#")]
            has_config_signal = any(CONFIG_SIGNAL_RE.search(rel) and not is_example
                                    for rel, is_example, _ in finfo)
            for want, pat, risk in GITIGNORE_WANT:
                if any(pat.search(ln) for ln in gi_active):
                    continue
                present = [rel for rel, is_example, _ in finfo
                           if not is_example and risk.search("/" + rel)]
                if not present and not has_config_signal:
                    continue  # 仓库里既没有这类文件、也不像会上服务，提它是噪音
                if present:
                    detail = (f"工作树里现在就有 `{present[0]}`"
                              + (f" 等 {len(present)} 个" if len(present) > 1 else "")
                              + "——一次 `git add -A` 就进去了")
                else:
                    detail = "预防性：当前没有对应文件，但这个项目有配置 / 容器化的形态"
                hygiene.append({"item": f".gitignore 缺 {want}", "detail": detail})

        # 「.gitignore 里写了它，但它早就在库里」——规则给了虚假的安全感，实际仍在版本控制中
        if in_git:
            ti = git(root, "ls-files", "-i", "-c", "--exclude-standard", "-z") or ""
            for rel in [x for x in ti.split("\0") if x][:20]:
                hygiene.append({
                    "item": f"`{rel}` 被 .gitignore 匹配，但它已经在版本控制里",
                    "detail": "加规则不会把已跟踪的文件移出去；需要 `git rm --cached`，"
                              "而且历史里的旧版本仍在",
                })

        dockerfiles = [rel for rel, _, _ in finfo if DOCKERFILE_RE.search(rel)]
        if dockerfiles and not os.path.exists(os.path.join(root, ".dockerignore")):
            for df in dockerfiles[:3]:
                try:
                    with open(os.path.join(root, df), encoding="utf-8", errors="replace") as f:
                        body = f.read()
                except OSError:
                    continue
                if re.search(r"^\s*(COPY|ADD)\s+\.?\s+", body, re.M):
                    hygiene.append({
                        "item": f"`{df}` 有 `COPY . .` 但仓库没有 .dockerignore",
                        "detail": "工作树里的真配置 / .env / 私钥会被烤进镜像层，删了也还在下层",
                    })

    # ---- 8. git 历史（可选）
    history: list[dict] = []
    history_note = ""
    if args.history and in_git:
        ncommits = (git(root, "rev-list", "--all", "--count") or "0").strip()
        # 过滤下推给 git：不加 pathspec 就要把每个提交的全部新增路径拉回来再用正则筛，
        # 实测在千余提交的仓库上是 6 倍差距，且内存随历史线性增长。
        names = git(root, "log", "--all", "--pretty=format:", "--name-only",
                    "--diff-filter=A", "--", *HISTORY_PATHSPEC, timeout=120)
        if names is None:
            history_note = ("git 历史遍历超时或失败；改用 `git log --all --name-only "
                            "--diff-filter=A -- <可疑路径>` 手动缩小范围")
        else:
            for rel in sorted({n.strip() for n in names.splitlines() if n.strip()} - tracked):
                if EXAMPLE_RE.search(rel):
                    continue
                for pat, kind, _note, _example_ok, _globs in SENSITIVE_NAMES:
                    if pat.search("/" + rel):
                        history.append({"file": rel, "kind": kind,
                                        "detail": "曾进过 git，现已不在 HEAD —— 历史里仍可取出"})
                        break
            history_note = f"扫了 {ncommits} 个提交里新增过的敏感文件名"

    n_high = len(name_hits) + len(high_hits)
    n_all = (n_high + len(generic_hits) + len(entropy_hits) + len(runtime_hits)
             + len(pii_agg) + len(intranet_agg) + len(hygiene) + len(history))
    result = {
        "root": root, "in_git": in_git, "files_scanned": scanned,
        "n_high": n_high, "n_all": n_all, "history_note": history_note,
        "sensitive_files": name_hits, "high_confidence": high_hits,
        "generic": generic_hits, "entropy": entropy_hits,
        "runtime_leaks": runtime_hits,
        "pii": list(pii_agg.values()), "intranet": list(intranet_agg.values()),
        "hygiene": hygiene, "history": history,
        "excluded": dict(excluded),
        "shared_fingerprints": {k: sorted(v) for k, v in fingerprints.items() if len(v) > 1},
    }

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        emit(args, result)

    if args.fail_on == "any" and n_all:
        return 1
    if args.fail_on == "high" and (n_high or len(history)):
        return 1
    return 0


def emit(args, r: dict) -> None:
    top = args.top
    print("## 敏感信息暴露扫描（scan_secrets）\n")
    print(f"扫了 {r['files_scanned']} 个文本文件"
          f"{'（git 仓库）' if r['in_git'] else '（非 git 目录，无法判断是否已入库）'}；"
          f"高置信 **{r['n_high']}** 条，全部候选 {r['n_all']} 条。\n")
    if not args.reveal:
        print("> 输出已脱敏（`前3…后2 (len, sha1)`）。要看原文按 `file:line` 自己去看，"
              "或加 `--reveal`——**别把带原文的输出转发出去**。\n")

    def table(title, rows, headers, cells, note=None):
        if not rows:
            return
        print(f"### {title}（{len(rows)} 条）\n")
        if note:
            print(f"> {note}\n")
        print("| " + " | ".join(headers) + " |")
        print("|" + "---|" * len(headers))
        for x in rows[:top]:
            print("| " + " | ".join(cells(x)) + " |")
        if len(rows) > top:
            print(f"\n（另有 {len(rows) - top} 条同类未列出，加 --top 调整）")
        print()

    table("文件名就说明里面装着真值", r["sensitive_files"],
          ["文件", "类型", "入库状态", "为什么算"],
          lambda x: [f"`{x['file']}`", x["kind"], x["status"], x["note"]],
          "已被跟踪的，内容是什么已经不重要——按「它装的凭据必须换」处理")

    table("高置信凭据形态命中", r["high_confidence"],
          ["位置", "类型", "值（脱敏）", "入库状态", "备注"],
          lambda x: [f"`{x['file']}:{x['line']}`", x["kind"], f"`{x['value']}`",
                     x["status"], x["flag"] or ""],
          "带厂商前缀 / 固定结构，假阳性极低。先看这一段")

    table("泛化赋值命中（中置信）", r["generic"],
          ["位置", "键", "值（脱敏）", "入库状态", "收它的理由 / 备注"],
          lambda x: [f"`{x['file']}:{x['line']}`", f"`{x['key']}`", f"`{x['value']}`",
                     x["status"], x["flag"] or x["why"]],
          "已过滤 ${VAR} / os.getenv / your-key-here 一类；仍需逐条看上下文")

    table("运行时外泄线索（要人读代码，脚本判不了）", r["runtime_leaks"],
          ["位置", "线索", "原句"],
          lambda x: [f"`{x['file']}:{x['line']}`", x["kind"], f"`{x['context'][:90]}`"],
          "这一类不是「库里有密钥」，是「程序跑起来会把它送出去」——日志、报错、前端 bundle、URL")

    table("真实个人数据形态（按文件聚合）", sorted(r["pii"], key=lambda x: -x["count"]),
          ["文件", "类型", "出现次数", "行", "入库状态"],
          lambda x: [f"`{x['file']}`", x["kind"], str(x["count"]),
                     ", ".join(x["lines"][:3]), x["status"]],
          "是不是问题取决于这些值是真的还是造的——造数据请用明显假的号段")

    table("内网地址 / 内部主机名（按文件聚合）", sorted(r["intranet"], key=lambda x: -x["count"]),
          ["文件", "类型", "次数", "样例（已打码）", "入库状态"],
          lambda x: [f"`{x['file']}`", x["kind"], str(x["count"]),
                     ", ".join(x["samples"][:3]), x["status"]],
          "private 仓库里通常无害；仓库要开源 / 给外部合作方 / 上传公开平台时就是拓扑泄露")

    table("高熵裸串（低置信，需人工）", r["entropy"],
          ["位置", "值（脱敏）", "熵", "入库状态"],
          lambda x: [f"`{x['file']}:{x['line']}`", f"`{x['value']}`", str(x["entropy"]), x["status"]],
          "大概率是哈希 / 编码数据 / 指纹；只在上面几段没结论时才值得看")

    table("挡不住下一次的地方（.gitignore 与打包面）", r["hygiene"],
          ["项", "为什么要管"],
          lambda x: [x["item"], x["detail"]])

    if r["history"]:
        table("git 历史里出现过、现在已不在 HEAD 的敏感文件", r["history"],
              ["文件", "类型", "说明"],
              lambda x: [f"`{x['file']}`", x["kind"], x["detail"]],
              "「删掉了」不等于「没了」：`git log -p` 取得出来，别人的 clone 与 CI 缓存里也还在")
    elif args.history:
        print(f"### git 历史\n\n没发现曾入库又被删掉的敏感文件名。{r['history_note']}\n")

    table("同一个值出现在多处（指纹相同 = 换一把钥匙能一次解决多条）",
          list(r["shared_fingerprints"].items()),
          ["指纹", "出现位置"],
          lambda kv: [f"`{kv[0]}`", ", ".join(f"`{l}`" for l in kv[1][:6])])

    table("已排除的候选（透明度：不给这个数，没法判断覆盖面）",
          sorted(r["excluded"].items(), key=lambda kv: -kv[1])[:12],
          ["排除理由", "条数"],
          lambda kv: [kv[0], str(kv[1])])

    if r["n_all"] == 0:
        print("没有命中。这只排除了「静态可见的凭据形态」——"
              "运行期从外部注入后被打进日志、或凭据在别的系统里被共享，本脚本都看不见。")
    else:
        print("以上是候选不是结论。每一条先定两件事：**这个值是真的吗**、**它进 git 了吗**；"
              "进了就按已泄露处理——**先换凭据，再谈删文件**。判定阶梯与修法见 "
              "`references/secret-exposure.md`。")


if __name__ == "__main__":
    sys.exit(main())
