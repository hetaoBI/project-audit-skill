# 侦察手册：怎么快速找到最可能已经漂移的地方

全仓穷举核对既慢又低产。真正有效的做法是**先用信号定位嫌疑区，再对嫌疑区做逐条取证**。
下面每一节都是可直接整段复制执行的命令，`<repo>` 换成仓库路径。

**第八节（敏感信息）先跑**，不管这次走的是哪条流水线——它就是 `SKILL.md` 的第 0 步。

---

## 一、时间差：哪份声明最可能过期

最强的单一信号——文档很久没动、它描述的代码上周还在改。

```bash
cd <repo>
# 每个文档的最后改动日期（升序，最上面的最可疑）
git ls-files '*.md' '*.mdx' '*.rst' | while read -r f; do
  printf '%s\t%s\n' "$(git log -1 --format=%ad --date=short -- "$f")" "$f"
done | sort | head -30

# 对照：主要代码目录的最后改动日期
for d in src lib app scripts; do
  [ -d "$d" ] && printf '%s\t%s\n' "$(git log -1 --format=%ad --date=short -- "$d")" "$d/"
done
```

判读：文档半年没动、对应代码近一个月还在改 → 优先审。反之（文档刚更新）可以后放。

---

## 二、改动面：漂移的现行犯

漂移绝大多数产生于「改了代码、没同步声明」的那一刻。直接把这些提交揪出来：

```bash
cd <repo>
# 只改了代码、完全没碰文档的提交（近三个月）
git log --since="3 months ago" --no-merges --pretty=format:'%h %s' | while read -r h s; do
  files=$(git show --name-only --pretty=format: "$h")
  echo "$files" | grep -qE '\.(py|js|jsx|ts|tsx|go|rs|java|rb|php|sh|sql)$' || continue
  echo "$files" | grep -qE '\.(md|mdx|rst|txt)$' && continue
  echo "$h  $s"
done
```

有明确审查范围时更省事：

```bash
git diff --name-only main...HEAD      # 当前分支相对主干改了什么
git diff --stat HEAD~10..HEAD         # 最近十个提交的改动面
```

---

## 三、把四类声明捞出来

```bash
cd <repo>

# 1) 项目文档清单
git ls-files '*.md' '*.mdx' '*.rst' 'docs/*' | head -40

# 2) 注释与 docstring 里的「承诺句」——这些是最容易失效的断言
grep -rniE "默认|default|必须|must|注意|note:|保证|保证不|always|never|单位|时区|timezone|幂等|线程安全|只能|不会" \
  --include=*.py --include=*.ts --include=*.js --include=*.go --include=*.java . | head -40

# 3) 用户可见文案（报错、提示、help 文本）
grep -rnE "(raise [A-Za-z]*Error\(|logger\.(warning|error)\(|print\(|toast|alert\(|message *=|help *=)" \
  --include=*.py --include=*.ts --include=*.js . | head -40
grep -rn "[一-龥]" --include=*.py --include=*.ts --include=*.js --include=*.vue . | head -40  # 中文串多为面向用户

# 4) 契约与样例配置
ls -1 .env.example .env.sample config.example.* *.template 2>/dev/null
```

样例配置与代码真实读取的键做集合差（把 `SCRATCH` 换成你的临时目录）：

```bash
cd <repo>
SCRATCH=${TMPDIR:-/tmp}
grep -oE '^[A-Z][A-Z0-9_]+' .env.example 2>/dev/null | sort -u > "$SCRATCH/keys_doc.txt"
grep -rhoE 'getenv\(\s*"[A-Z0-9_]+"|environ\[\s*"[A-Z0-9_]+"|environ\.get\(\s*"[A-Z0-9_]+"|process\.env\.[A-Z0-9_]+' . \
  | grep -oE '[A-Z][A-Z0-9_]{2,}' | sort -u > "$SCRATCH/keys_code.txt"
echo "--- 样例里有、代码不读（可能已废弃）:"; comm -23 "$SCRATCH/keys_doc.txt" "$SCRATCH/keys_code.txt"
echo "--- 代码在读、样例里没有（静默新增，最容易踩）:"; comm -13 "$SCRATCH/keys_doc.txt" "$SCRATCH/keys_code.txt"
```

---

## 四、确定性扫描：声明指向的东西还在不在

```bash
python3 <SKILL_DIR>/scripts/scan_claims.py <repo>              # markdown 表格
python3 <SKILL_DIR>/scripts/scan_claims.py <repo> --json       # 机器可读
python3 <SKILL_DIR>/scripts/scan_claims.py <repo> --top 50     # 每类多列几条
python3 <SKILL_DIR>/scripts/scan_claims.py <repo> --include-history  # 连 CHANGELOG 一起扫（默认跳过）
```

它能做什么：把文档里写在反引号 / 代码块里的**路径、CLI 长选项、环境变量、代码标识符**抽出来回代码库里找，
列出找不到的，以及文档里的可执行命令清单。

它做不到什么（别指望）：**判断行为描述是否与实现一致**。"默认超时 30 秒"这种句子它只看到一串字，
对不对得靠人去读代码。所以它只负责"残留型漂移"这一类，其余靠上面的信号 + 人工取证。

已知会出现的假阳性：外部工具的参数（如 `curl --noproxy`）、第三方服务字段、运行期动态拼出的路径。
输出里逐条看一眼上下文即可排除，别原样搬进清单。

---

## 五、实跑验证：最有说服力的证据

文档里的快速开始命令**必须真的跑一遍**，这类漂移一跑就现形，而且没有争议：

```bash
cd <repo>
python3 <SKILL_DIR>/scripts/scan_claims.py . --json \
  | python3 -c "import json,sys; [print(c['doc']+':'+str(c['line']), '|', c['cmd']) for c in json.load(sys.stdin)['commands']]"
```

逐条跑（能干跑的干跑，会改数据 / 会发请求的先看代码不要真跑），失败的直接进 P0。

参数与默认值不要靠读文档确认，直接问代码：

```bash
grep -n "add_argument\|@click.option\|@app.command" src/**/*.py | head -30   # CLI 参数真相
<你的命令> --help                                                            # 与文档参数表逐项对照
python3 -c "import inspect, mypkg.mod as m; print(inspect.signature(m.func))" # 函数签名与默认值
```

---

## 六、判定「改文档还是改代码」的取证命令

```bash
cd <repo>
git log -S "<声明里的关键词>" --oneline -- .        # 这个词是什么时候从代码里消失的
git log -L 120,150:src/foo.py                       # 这段代码的演化史
git blame -L 20,40 src/foo.py                       # 谁、什么时候改的
git log --oneline -- src/foo.py | head -20          # 这个文件近期在被怎么改
grep -rn "<行为关键词>" tests/                       # 有测试覆盖新行为 → 新行为是有意的
```

判读要点：

- 代码侧有**测试覆盖当前行为** → 大概率"文档过期"，改文档。
- 声明写得很具体（带数字、带条件、像是刻意写的），代码里却找不到对应实现 → 怀疑**代码改错了**，是 bug。
- 提交信息里写着"临时""先这样""回滚" → 当前行为可能本身就不是终态，列成待决策问题，不要擅自定音。

---

## 七、语义清晰度的侦察（模式 C）

先跑确定性扫描，它比任何 grep 都准：

```bash
python3 <SKILL_DIR>/scripts/scan_wording.py <repo>                  # 四类信号全出
python3 <SKILL_DIR>/scripts/scan_wording.py <repo> --only counts    # 同一事实两个数，先看这个
python3 <SKILL_DIR>/scripts/scan_wording.py <repo> --only alias      # 同一概念多种叫法
python3 <SKILL_DIR>/scripts/scan_wording.py <repo> --only absolute --top 40   # 排他词，分批过
```

它扫不到的两类，只能靠下面的命令 + 人读：

```bash
# 1) 入口名字 vs 它背后的能力：按钮 / 菜单项的文案与它触发的动作是否等宽
#    （叫「授予」的入口其实也能撤销 —— 不构成任何不符，但用户永远找不到）
grep -rnE "(Button|MenuItem|<button|title=|label=)" --include=*.tsx --include=*.vue . | head -30
grep -rnE "def (delete|revoke|remove|reset)_" --include=*.py . | head -20   # 有哪些"撤销类"能力

# 2) 文档里的名字 vs 界面上的字：主名以界面为准，对不上的以文档为错
grep -rhoE "「[^」]{2,10}」" --include=*.md . | sort | uniq -c | sort -rn | head -30   # 文档在用哪些叫法
grep -rhoE "\"[一-鿿]{2,10}\"|'[一-鿿]{2,10}'" --include=*.tsx --include=*.ts . | sort -u | head -40  # 界面上的字
```

判读要点：

- **数量冲突几乎没有假阳性**，看到就基本可以直接写进清单（先确认两处说的确实是同一件事）。
- **排他词绝大多数是对的**：只有当它划的那条边界能被代码证伪时才算数——所以每条都要回代码看一眼。
- **多种叫法要先判断是不是同一概念**：`上线 / 已上线 / 重新上线` 是三个状态不是三个名字，工具分不出来，你要分得出。

---

## 八、敏感信息暴露的侦察（模式 D）

**这一节和前七节的顺序关系是死的：它先跑。** 另外七节找的是"待修的缺陷"，
这一节找的是"已经发生的事"——晚发现一小时，那把钥匙就多活一小时。

```bash
python3 <SKILL_DIR>/scripts/scan_secrets.py <repo>              # 默认脱敏，先只看前两段
python3 <SKILL_DIR>/scripts/scan_secrets.py <repo> --history    # 曾入库又被删的敏感文件
```

**这三件事不用自己敲命令，脚本已经做了**，去它的输出里读，别重复劳动：
敏感文件的**入库状态**（「已被 git 跟踪 / 已 gitignore / 未跟踪也未忽略」那一列）、
「`.gitignore` 里写了它但它早就在库里」、以及 `COPY . .` 却没有 `.dockerignore`
（后两条在「挡不住下一次的地方」一节）。自己再 grep 一遍只会得到同一批事实的两套命名。

脚本之外真正需要手敲的只有两条：

```bash
# 1) 某个具体的值曾经在历史里出现过吗（参数带原文，只在本地终端跑，别写进报告）
git log --all --oneline -S'<值的前若干位>'

# 2) 除 docker 之外的打包面（脚本只查 Dockerfile / .dockerignore）
grep -rn "include\|recursive-include" MANIFEST.in 2>/dev/null
python3 -c "import json;print(json.load(open('package.json')).get('files','无 files 字段=全打进去'))" 2>/dev/null
```

判读要点：

- **入库状态比命中本身重要**。同一个口令，在 `.gitignore` 挡住的工作树文件里是"堵渠道"，
  被 git 跟踪就是"换钥匙"——两个完全不同的动作。每条命中都要先答这个问题。
- **"现在不在 HEAD"不等于没进过**。`--history` 按敏感文件名扫过历史，但它只看文件名；
  值级别的确认要用上面第 1 条，或 `git log --all -- <路径>`。
- **别把报告变成第二个泄露点**：命令输出里的原文不要复制进报告，只写位置、类型、掩码指纹。
- **判定前先问仓库的可见范围**（公开 / 组织内 / private，以及将来会不会变宽）——
  内网地址与真实个人数据的定级完全由它决定。做法见 `secret-exposure.md` 第 0 步。
