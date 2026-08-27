# 部署与测试隔离约定

## 拿什么标准衡量（先定这个，否则整个透镜都是噪音）

配置格式、部署脚本长什么样、测试怎么隔离——这些**没有唯一正确答案**，行业里各家都不同。
所以审查它们不能拿"我认为对的那一套"去量，只有两级标准可用，**优先级是死的**：

| 级 | 标准 | 为什么它硬 |
|---|---|---|
| **一（首选）** | **项目 / 组织自己已有的约定** | 不需要用户认同任何外部规范。同一个仓库里两处做法不一样，本身就是缺陷——排障的人要记两套 |
| **二（兜底）** | 本文给的默认约定 | 项目还没有任何约定时才用，且**报告里必须说明这是建议不是规范** |

**第一步永远是探测，不是判定**：

```bash
# 这个项目已经在用哪种配置格式、哪种命名、哪种部署入口
ls -1 config.ini* config*.yaml config*.yml *.toml .env* settings.py 2>/dev/null
ls -1 deploy.sh scripts/deploy.sh Makefile justfile docker-compose*.yml 2>/dev/null
ls -1 *.service systemd/ deploy/ .github/workflows/ 2>/dev/null
grep -rn "configparser\|yaml.safe_load\|tomllib\|dotenv\|pydantic_settings" --include=*.py . | head

# 同一个组织的兄弟项目怎么做（有的话，它就是标准一）
ls -1 ../ 2>/dev/null | head -20
```

探测结果决定报告怎么写：

- **项目已有一套且自洽** → 只报"偏离自己的约定"那几处（这类最有说服力，用户无法反驳）。
  它选的路线和本文不同（用 yaml / 用 docker compose / 用 CI 部署）**完全不是缺陷**，一个字都别提。
- **项目有约定但两处打架**（一半 ini 一半 yaml、两个部署入口）→ 这是**真相来源分裂**（透镜 2），
  按缺陷报，且不要替他选边——列出代价，让他定。
- **项目什么都没有，而它要上服务** → 才用本文的默认约定，并在报告里写明
  「以下是一套可直接落地的默认建议，不是行业规范；你已有偏好就按你的来」。

下文的具体写法（ini、五子命令、SQLite）都属于**标准二**，即"没有约定时的一套有理由的默认"。
每条约定后面写了**它要解决的问题**——那个问题才是承重的，形式可以换。

---

## 先判断这条约定适不适用

**适用**：项目会（或已经）作为常驻服务跑在服务器上——有 web / API 入口、worker、定时任务、
需要开机自启或崩溃自愈的东西。

**不适用**：一次性脚本、纯库、分析笔记本、无常驻的 CLI 工具。

不适用时**一个字都不要提**。给一个跑一次就结束的分析脚本提 systemd 和健康检查，是噪音不是洞见。
介于两者之间（现在是脚本、明显在长成服务）时，只在附录留一行提示，不占正文名额。

---

## 约定一：配置只有一个真相源，且 example 入 git、真值不入

**它解决的问题**：配置分散在 `.env` + yaml + 代码默认值三处，且都在生效 → 改了一处没改另一处，
部署行为与本地行为不一致，排障时不知道该信哪个。**这个问题是承重的，"用 ini"只是解法之一。**
项目已经在用 yaml / toml / pydantic-settings 且只有一套，这条就算达标。

**结构**（以 ini 为例，模板见 `assets/config.ini.example`）

- 单一配置文件；前后端项目放 `backend/config.ini`，单体项目放仓库根。
- 按 `[section]` 分组，常见段：`[app]` / `[server]`（监听地址、端口、storage_dir、log_dir）、
  `[database]`、`[security]`（jwt_secret、加密密钥）、外部服务段、业务段。
- 段内用注释写清"这个值影响什么、留空会怎样"——它是给未来部署的人看的，也是给接手的人看的。

**纪律**

- **必须有 example**：`config.ini.example` 或 `config.example.ini` 都行，
  **跟随项目已有的那个，不要新造第三种**——同一个仓库里出现两种命名，就是标准一意义上的缺陷。
- 真配置进 `.gitignore`，example 进 git。
  **这一条没做到就不只是约定偏离，是一条已发生的泄露**——真配置一旦被 commit，
  里面的口令必须换掉，删文件与改历史都不算修复。走 `secret-exposure.md` 处理，
  并用 `scan_secrets.py` 确认它有没有进过历史。
- **example 里不许出现真值。** 「照着真配置改一份 example」时漏替换是最常见的一种泄露，
  而它躲在一个名字看起来最无害的文件里。写完 example 自己扫一遍。
- 配置文件路径由环境变量指定（`<PROJ>_CONFIG` 式，`<PROJ>` 是项目简称）——
  这个环境变量是测试能指向 example 的前提，别硬编码路径。
- 允许单项被环境变量覆盖（`<PROJ>_` 前缀 + 大写字段名），容器化部署时这条是必需的。
- **端口与监听地址是单一真相源**：部署脚本从配置里读出来渲染 service unit 和健康检查 URL，
  不在脚本里再写一份。同一个端口出现在三个地方 = 早晚对不上。

**审查要点**

```bash
# example 与代码实际读取的键是否一致（把 SCRATCH 换成临时目录；路径按项目实际结构改）
SCRATCH=${TMPDIR:-/tmp}
grep -oE '^[a-z_]+ *=' backend/config.ini.example | tr -d ' =' | sort -u > "$SCRATCH/ini_keys.txt"
grep -rhoE '(get|getint|getboolean|getfloat)\(\s*"[a-z_]+"\s*,\s*"[a-z_]+"' backend/app \
  | grep -oE '"[a-z_]+"' | tr -d '"' | sort -u > "$SCRATCH/code_keys.txt"
comm -13 "$SCRATCH/ini_keys.txt" "$SCRATCH/code_keys.txt"   # 代码在读、example 里没有 → 部署即踩坑
comm -23 "$SCRATCH/ini_keys.txt" "$SCRATCH/code_keys.txt"   # example 里有、代码不读 → 残留

# 真配置有没有被 git 跟踪（跟踪了 = 里面的凭据按已泄露处理）
git ls-files | grep -E "(^|/)(config[\w.]*\.(ini|cfg|conf|ya?ml|toml)|\.env)$" | grep -v example
python3 <SKILL_DIR>/scripts/scan_secrets.py . --history   # 含 example 里写了真值、历史残留

# 有没有第二套配置并存（真相来源分裂）
ls -1 .env* *.yaml *.yml *.toml settings.py 2>/dev/null
grep -rnE "os\.getenv|os\.environ" --include=*.py . | grep -viE "config\.py|conftest" | head -20
```

判定：主配置之外还有一套 yaml / .env / 代码里硬编码的默认值，且两边都在生效 → 归**真相来源**类缺陷
（透镜 2），不是单纯的约定偏离，危害更高。

---

## 约定二：一键部署脚本，子命令是一份契约

**它解决的问题**：部署步骤只存在于某个人的记忆或 README 的十二行手抄命令里 → 换人就断，
半夜出事没人敢动。**解法不必是 shell 脚本**：Makefile、justfile、docker compose、CI pipeline
都算达标，判据是「一条命令能完成，且失败时会停下来告诉你为什么」。

**契约**（项目已有自己的子命令命名就跟随它；从零开始时用这五个）

| 子命令 | 做什么 |
|---|---|
| `init` | 首次部署到新机器：环境检查 → config 闸门 → 装依赖 → 迁移 → 构建前端 → 安装并启动服务。**幂等，可重复跑** |
| `update` | 滚动升级：预检 → 拉代码 → 装依赖 → 迁移 → 构建前端 → 重启 → 健康检查 |
| `status` | 打印 git sha、迁移版本、服务状态、健康检查结果 |
| `logs` | 跟随日志（透传额外参数） |
| `restart` | 重启并健康检查（改完配置后用） |

命名一致的价值全在于**跨项目手感通用**，所以同一组织内别自创第二套叫法。
入口位置跟随项目已有的（以下都指**被审项目里**的路径，不是本技能的）：
`scripts/deploy.sh` 或仓库根 `deploy.sh`。

**从真实事故里长出来的要点，别省**

- `set -Eeuo pipefail` + ERR trap 打印失败的文件行号与命令。
- **config 闸门**：配置文件不存在时，从 example 复制一份、提示用户去填、然后**退出**——
  不要拿 example 的占位值继续往下跑（它会把一个连不上库的服务拉起来）。
- **预检 gate**：必需命令存在（缺了要打印安装命令）、版本下限、工作区必须干净、目标服务是否已安装。
- **迁移失败绝不重启服务**，并把代码回退到旧 sha。部署前把 `sha + 迁移 revision` 存进
  `.last_deploy`，回滚有据可依。
- **重启后必须健康检查**，失败时自动打印日志尾部——不然用户还得自己再敲一条命令。
- **sha 没变也要检查漂移再决定早退**：上次部署可能死在迁移 / 前端构建 / 启动阶段，
  于是 DB 停在旧 revision、构建产物缺失或早于 HEAD、服务没起来。任一项不对就继续跑完。
- **进程管理双模式**：装了 service unit 就走服务管理器；没有则 `nohup` + pid 文件（本地机）。
  脚本自己识别，不要让用户记两套命令。
- 日志去处统一：走服务管理器时进 journal，nohup 模式写 `logs/*.log`。

**规模选择**：单文件（约 200 行）够小项目用；前后端 + 数据库迁移 + 反向代理的项目再拆成
`scripts/deploy.sh` + `scripts/deploy/{_common,cmd_init,cmd_update,cmd_status,cmd_logs}.sh`。
**别一上来就拆**——三个子命令拆成六个文件，读的人要跳六次。

**模板**：`assets/deploy.sh.template`（单文件版，含上面全部要点）、`assets/service.tpl`（systemd unit）。
用法：拷到项目里，改顶部变量块，把 `<...>` 占位符填掉，删掉用不上的步骤（比如没有前端就删构建那段）。

service unit 的两个坑，模板里已经处理，改的时候别改回去：

- 包管理器装在用户目录时（如 `~/.local/bin` 下的 `uv`），服务管理器的默认 PATH 不含它
  → 必须显式写 `Environment=PATH=...`。
- `%h` 在系统级服务里恒等于 `/root`，不能用来指用户家目录 → 部署时解析出真实 home 再渲染。

---

## 约定三：测试不碰生产库

**这一条不是风格偏好，是硬约束**，也是本文唯一一条可以脱离"项目自身约定"直接判的：
生产库是别人的数据。测试连生产库的后果不是测试失败，是**测试把真实数据改了**，
而且这种事故往往在半夜跑 CI 时发生。任何测试里出现真实生产连接串（host / 内网 IP / jdbc）
都按 **P0** 报，不管项目的既有做法是什么。

**做法**（模板见 `assets/conftest_sqlite.py`；用 testcontainers / 本地 docker 起同款数据库同样达标）

- 测试引擎用本地临时库：`create_engine("sqlite://")`（纯内存，最快）或
  `create_engine(f"sqlite:///{tmpfile}")`（需要跨连接可见时用临时文件，用完删）。
- `conftest.py` 在**收集期**就把配置环境变量指向 example：
  `os.environ["<PROJ>_CONFIG"] = str(BACKEND_DIR / "config.ini.example")`。
  这消除了"本地配置开着某个开关 → 单跑某个测试文件被 401 拦"这类按字母序发作的隐性耦合。
- 提供 `session_factory` fixture：建临时库 → `Base.metadata.create_all` → yield → 删文件。
- **跑的必须是生产代码路径**。方言差异（命名锁、引擎专用 SQL）的正确处理方式是
  「把引擎换成本地库，让那段逻辑自己按方言放行」，而不是 mock 掉整个函数——
  mock 掉之后测试就不再覆盖它了，等于把这块代码从测试里删除。

**审查命令**

```bash
grep -rnE "mysql\+|pymysql|psycopg|hive|jdbc:|10\.[0-9]+\.[0-9]+\.[0-9]+" tests/ backend/tests/ 2>/dev/null | head -20
grep -rn "create_engine" tests/ backend/tests/ 2>/dev/null | grep -viE "sqlite|memory" | head -20
grep -rn "conftest" -l tests/ backend/tests/ 2>/dev/null                                  # 有没有共享脚手架
```

---

## 约定四：共享命名空间里的表要带项目前缀

**先判断适用性，这条完全是条件性的**：只有当**项目自建的表与别的系统共用一个 schema /
命名空间**时它才成立。独占一个库（或自己目录下的 sqlite 文件）时，这条降为"知道就好"。

怎么判断是不是共享：

```bash
grep -rn "database\|schema\|dbname" config*.ini* config*.ya*ml 2>/dev/null | head   # 连的是哪个库
grep -rniE "SHOW TABLES|information_schema" --include=*.py --include=*.sql . | head  # 有没有人在意同库其他表
```

判不出来时**问一句**："这个库是这个项目独占的，还是和别的系统共用一个 schema？"
——这个答案决定这条是高危还是可忽略，猜错整条都是噪音。

**为什么共享时它是承重的而不是美观问题**：没有前缀就会撞名；更现实的危害是
**运维时分不清哪张表属于谁**，而 `DROP TABLE` 是不可逆的。

**规则**

- 表名一律 `<项目简称>_<业务名>`，全小写下划线。
- 简称与项目的其他标识**用同一个词**：配置的环境变量前缀、service unit 名、表前缀
  指的都得是同一个缩写，否则排障时对不上。
- **前缀必须是单一真相源**：

  ```python
  # app/core/database.py
  # 业务库为多方共享，加前缀避免与其它系统表名冲突。
  TABLE_PREFIX = "<proj>_"

  def tbl(name: str) -> str:
      return f"{TABLE_PREFIX}{name}"

  # 模型里：__tablename__ = tbl("query_jobs")，ForeignKey 目标同样走 tbl()
  ```

  **常见反例**：前缀被硬编码在每一个 `__tablename__` 字符串里（几十处）——
  一致但重复，改前缀或迁库时要改 N 处，且 `ForeignKey("xxx.id")` 里的裸字符串最容易漏。
- 表多了可以加**二级前缀**分子域（`<proj>_alloc_*`、`<proj>_dim_*` / `<proj>_fact_*`），
  好处是 `SHOW TABLES` 的输出自带分组。
- 同理适用于任何**共享的**存储命名空间：被多方写的 DuckDB / SQLite 文件、Redis key、
  消息队列 topic、对象存储前缀。

**唯一的例外：别给不属于本项目的表加前缀。** 上游数仓 / 其他系统的表跟随它们自己的命名规范，
本项目只是读它们。这条例外要在审查时先分清：**本项目建的表**才受这条约定管。
把项目前缀套到上游表上是错的，而且会让人以为那些表是本项目建的。

**审查怎么查**

```bash
grep -rhoE '__tablename__ *= *(tbl\()?"[a-z0-9_]+"' --include="*.py" . | sort -u | head -40
grep -rniE "CREATE TABLE (IF NOT EXISTS )?[\`\"]?[a-z0-9_]+" --include="*.py" --include="*.sql" . | head -20
grep -rn "TABLE_PREFIX\|def tbl(" --include="*.py" . | head          # 前缀是否单一真相源
grep -rn 'ForeignKey("' --include="*.py" . | grep -v "tbl(" | head    # 裸字符串外键，最容易漏前缀
```

**严重度怎么定（别一刀切）**

| 情形 | 判定 |
|---|---|
| 共享库 + 无前缀 | 高。撞名 + 运维误删风险，且不可逆 |
| 共享库 + 一半有前缀一半没有 | 高。比全都没有更糟——看到有前缀的人会以为约定生效了 |
| 独占库 + 无前缀 | 低。主要是辨识成本；但库经常从独占变共享，新表仍应带前缀 |
| 已上线的表要改名 | 改名要迁数据 + 改全部引用 + 停机窗口，成本高。多数情况归「知道就好」，只在确实撞名时才提为必须修 |

**分寸**：对已上线且没撞名的老项目，不要建议大范围改表名——那是高成本低收益。
正确的落点是「**新增表从现在起带前缀**，并把前缀抽成 `TABLE_PREFIX` 常量」，
存量表在下次本就要动它的迁移里顺带处理。

---

## 报告里怎么写这类发现

- 放进**模式 B** 的清单，类型写「约定一致性」。
- **必须写明衡量标准是哪一级**：「与你项目里 X 处的做法不一致」（标准一，硬）还是
  「以下是一套默认建议」（标准二，用户可以不接受）。省掉这句话，用户会以为你在拿行业规范压他，
  而他多半有意选了另一条路。
- 收益评估照常四分量，但**危害那一栏要写实**：偏离配置约定的危害是"部署与排障要多走一套流程、
  换人接手要重新学"，不要夸张成"存在严重风险"。测试连生产库是唯一例外，那个确实是高危。
- 项目还没有部署需求时**不报**，最多在附录留一行：「未来要上服务时需要配置单一真相源 +
  一键部署脚本 + 测试库隔离，模板在 project-audit 技能的 assets/」。
- 缺失的东西可以直接补：修正方案里给出"从 `assets/` 拷模板 + 需要改的几处"，
  别只说"建议增加部署脚本"——那句话没有交付任何东西。
