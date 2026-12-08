# CHANGELOG

## Unreleased —— 全量审计修复：冻结快照、失败封闭与可信发布

- **评审一致性**：暂存、范围和全库评审冻结 Git 索引/目标提交；确定性规则、密钥扫描、AST、跨文件上下文、外部引擎与账本共用同一份 blob 快照，避免扫描途中工作区或 HEAD 变化导致漏报。
- **失败封闭**：不完整扫描、外部引擎错误、Semgrep `errors`、超时/取消和异常报告统一返回 `ERROR(4)`；Semgrep 结果、证据与输出大小受限，gitleaks 只使用受信配置并清除 `GITLEAKS_*` 注入。
- **Git 与子进程加固**：隔离 Git 配置与环境、禁用 fsmonitor/hooks/replace、按仓库设置 `safe.directory`、通过 `cat-file --batch` 读取 blob；子进程双侧限流并在超时/取消时终止整个进程组。
- **serve 与网络加固**：严格 JSON 布尔校验、实例锁、有界队列/信号量、HTTP 全阶段截止时间、公网 DNS 解析截止时间、webhook 截止时间和发布响应结构校验。
- **CI 信任边界**：PR/MR 作业不持有发布凭据；validator/scanner 来自受信不可变来源；报告绑定 base/head/scanner SHA 与规则版本；JSON/SARIF 使用同一验证器交叉校验。GitHub 发布仅在受保护的默认分支 `workflow_run` 中重跑精确 PR head，GitLab MR 不发布评论。
- **供应链与交付**：GitHub Actions 和基础镜像按 digest/commit 固定，直接 apt 依赖锁定版本；Docker 只读根文件系统、非 root、丢弃 capabilities、限制资源，token 仅经环境注入；安装脚本原子替换并拒绝符号链接。
- **规则与报告**：规则摘要确定性覆盖正则、函数实现、严重级别与安全豁免，跨 Python hash seed 保持稳定；SARIF 携带 change side 与 provenance；密钥去重/基线身份包含完整证据。
- **回归与文档**：补齐执行、发布、报告、打包/安装和跨进程规则摘要测试；修正隐私、模型评测与平台强制执行边界说明，补充 GitHub/GitLab 规则集、分支保护和受保护 runner 配置要求。
- **外部引擎防规避**：gitleaks 只使用受信配置、清除 `GITLEAKS_*` 注入并忽略 `gitleaks:allow`；Semgrep 拒绝远程规则引用，显式关闭 metrics、版本检查、Git/Semgrep ignore 与 `nosem` 抑制，避免仓库内容静默削弱扫描覆盖。

## v1.21.4（2026-11-22）—— 复测收尾：自动轮询与默认限流的自锁冲突修复

复测过程发现的真实交互缺陷（v1.21.3 自动轮询 × v1.13 默认限流的组合问题，浏览器 agent 测试因用了 `--rate-limit 100000` 未暴露）：

- **自锁复现**：默认 `--rate-limit 30/min` 下，活跃任务的自动轮询（2 请求/3s = 40/min）75 秒后必然触发 401——UI 自己把自己锁死
- **修复三处**：
  1. 默认限流 30 → **120/min**（UI 自动轮询需余量；暴力破解防护不受影响——token 144 位熵，120/min 日试 17 万次不可行）
  2. 轮询间隔 3s → **5s**（2 请求/5s = 24/min，限流余量内再留用户操作空间）
  3. **load() 入口清未决定时器 + 整体 try/catch**：手动刷新/提交路径与轮询链共用单一定时器防叠加；服务不可达时提示"服务不可达或请求失败"且轮询链自停（不再静默抛未处理异常）
- **验证**：默认限流下模拟 UI 真实轮询节奏 30s（12 请求）零 401；活跃任务轮询 20s（9 请求）零 401；单测 107 例双解释器全绿、e2e 67/67、bench/selftest ✓；e2e 三处 serve 均用显式 `--rate-limit`（200/200/3）不受默认值变更影响
- serve 相关健康检查/文档无默认值硬编码 ✓（compose/DEPLOYMENT 不传 --rate-limit 即用新默认）

## v1.21.3（2026-11-22）—— 复测收尾：任务自动轮询 + 客户端空 repo 防护

复测过程观察到的两个 UX 缺口（v1.21.0 UI 重写的直接后果）修复：

- **任务自动轮询**：Jobs 表存在 queued/running 任务时每 3s 自动刷新——此前 full 扫描超 3s 后状态永远停旧值，必须手点 Refresh（实测状态迁移序列 running→done 可被轮询反映）
- **客户端空 repo 防护**：submitReview 空值先拦截（`repo 不能为空`）不再空发 POST；服务端 400 校验保留为权威层（双层）

验证：UI JS `node --check` 通过；活体实测状态迁移序列（running→done）与服务端兜底（400）均正常；单测 107 例双解释器全绿、e2e 67/67、bench 47/47、selftest ✓

## v1.21.2（2026-11-22）—— 测试污染修复：单测/看板全程 LCR_HOME 隔离 + 全局存储清洗

复测后遗留的结构性问题（浏览器 agent 功能测试 + 历次单测/看板运行均写入用户全局存储）：

- **单测套件 LCR_HOME 隔离**：`tests/test_lcr.py` 模块级设临时 LCR_HOME（atexit 清理）——此前单测的 review/init/config 子进程把审计事件写进用户 `~/.lcr/audit.jsonl`（实测全局 3206 行中 2676 行/83% 为测试来源）；AuditRound5Tests 的 `os.environ.pop` 改为恢复模块隔离目录（pop 会回落全局）
- **功能测试表隔离**：serve 实例与 E-1 config set 加 `LCR_HOME`/`LCR_CONFIG` 隔离——浏览器 agent 的 E-1 曾把哑 API Key 写进用户真实 `~/.lcr/config.json`（本轮已清除）；C-3 预期文案对齐 v1.21.1（`repo 不能为空`）
- **全局存储清洗**：污染的 config.json（哑 key）已移除；audit.jsonl 3206 行存档为 `audit.jsonl.pre-clean-bak` 后全新起账；jobs 残留清空——用户 dashboard/看板从真实基线重新开始
- e2e-test.sh 与 ai-injection-test.sh 此前已自带隔离 ✓ 本轮实测维持

### 验证
- 全局 `~/.lcr/audit.jsonl` 在**整个单测套件（×2 解释器）+ e2e 运行前后不存在**（零污染）；隔离目录实测收到测试事件（功能链路完好）
- 单测 107 例双解释器全绿 · e2e 67/67 · bench 47/47 · selftest ✓

## v1.21.1（2026-11-22）—— 复测收尾：全子命令 --no-color 一致性 + serve 空 repo 校验

功能测试复测（v1.21.0，48/48）暴露的两处产品级不一致修复 + 2 例回归测试（总 107 例）：

- **`--no-color` 全子命令统一**：此前仅 review/rules/doctor/bench/selftest/init/dashboard 支持，license/config/audit/explain/batch/serve/publish 不接受——同一脚本化习惯写法忽好忽坏（三轮测试各踩一次）。解析器构建后对全部子命令注入（已有者跳过防冲突）。特殊子命令核实：serve/--no-color 会真启动服务、selftest 会递归运行套件——均改 `--help` 探测，并修复了探测测试自身与 selftest 的无限递归（63s 超时 → 3.7s）
- **serve 空 repo 显式拒绝**：`os.path.join("", ".git")` 为相对路径，serve 恰在 git 仓库内启动时空 repo 误过检查、报错文案随 CWD 漂移 → `repo 不能为空` 前置校验（CWD 无关实测）
- 测试脚本教训（第三次 shell 陷阱）：**zsh 不对未引号 `$s` 分词**——`python3 lcr.py $s --no-color` 把 "license status" 当单个非法子命令报 rc=2，${=s}/bash -c 实测 rc=0；与 bash3.2 case 多字节怪癖、stdin 守卫并列为测试脚本三大坑

## v1.21.0（2026-11-22）—— UI 二轮优化 + 开发资产清理

### UI（serve Console，事件委托重写）
- **主题切换**：顶栏 ☀/🌙 明/暗双主题（暗色默认），localStorage `lcr-theme` 持久化，亮色为完整变量组（非简单反色）
- **严重级分布卡**：P0/P1/P2/P3 四张独立卡（severities 数据源已在 /api/dashboard）
- **Repo chips 可点击**：点击即填入 repo 输入框并聚焦（快速重审）
- **任务表增强**：新增 Mode 列与"提交"相对时间列（Ns前/Nm前/Nh前）
- **模式提示**：modehint 文案随选择变化（全库扫描/仅暂存区/全部本地改动）
- **无障碍**：focus-visible 轮廓、按钮 aria-label、prefers-reduced-motion 降级、License 徽章 hover 显示有效期
- **工程改进**：view 链接与 chip 点击改为 **data-* 事件委托**——彻底消除 onclick 属性的 JS 字符串转义陷阱（v1.20.0 三层转义踩坑的结构性解法）

### 清理
- dist/：4.0MB → 404KB（32 个历史版本包 → 保留 v1.20.0/v1.20.1 两个回滚点）
- 删除 gui-test-screenshots/（9.5MB 测试截图）、陈旧 lcr-dashboard.html、__pycache__/.DS_Store
- 功能测试表同步：新增 B-15～B-18（主题/严重级/chip 填入/任务表增强列）

### 验证
- 单测 105 例双解释器全绿 · e2e 67/67 · serve 活体冒烟（5 项新元素 + 日志 flush）· UI JS `node --check` 通过
- 兼容性保持：全部 DOM id、`lcr-tok` 键、smsg 文案、Blob 报告行为不变（功能测试表既有断言不受影响）

## v1.20.1（2026-11-22）—— 外部审计四轮：2 P2 + 5 P3 全部修复（含被遮蔽测试恢复）

### P2
- **离线看板 `elapsed_sec` 未转义**（v1.20.0 重设计引入的漏网插值点，恶意 audit.jsonl 可注入 HTML）→ `esc()` 补齐；**counts/findings_total 为字符串时看板直接 TypeError 崩溃** → `_load_audit_runs` 统一数值归一化，`cmd_dashboard` 改为复用该函数（原内联读循环绕过了归一化）
- **同名 `AuditRound4Tests` 类遮蔽**：v1.19.2 轮的 5 例测试（langs 校验/skip 标签/build_chunks 截断）被 v1.19.4 轮同名类静默遮蔽，"96 例全绿"实际少跑 5 例 → 重命名 `AuditRound3OptTests` 恢复；**单测 96 → 105 例**

### P3
- **八进制转义按 latin-1 解码**：UTF-8 文件名（`æ...`）变 mojibake → 字节收集后整体 `utf-8/replace` 解码（实测 `文件.py` 正确还原）
- **`_rules_version` 纳入 skip_if**：豁免变更此前不触发"建议全量重扫"
- **ledger 子目录截断**：`ls-files -s --full-name` 从子目录仍只列 cwd 子树 → `_ledger_read/_ledger_commit` 显式 `cwd=repo_root()`
- **serve UI `x.id` 补 esc()**（纵深防御一致性，当前不可利用）
- **DEPLOYMENT 补 licensee 展示注记**（非回环绑定时的部署注意事项）

### 附带
- 外部审计四轮确认：v1.19.4 八条修复全部 VERIFIED、v1.20.0 UI 重设计 D1-D4 全部生效、view 链接"三层转义错误"P2 误报被三层验证推翻（运行时字节/Node eval/活 serve）

## v1.20.0（2026-11-22）—— UI 全面重设计（暗色开发者控制台）+ 浏览器功能测试 4 缺陷修复

**背景**：浏览器 agent 按功能测试表完成 30 项黑盒 GUI 测试（26 通过 / 4 缺陷 / 1 运行时受限），全部缺陷随本轮 UI 重设计一并修复。

### UI 重设计（serve Console + 离线看板 + 报告页，三处同一设计语言）
- 暗色开发者工具风设计系统（GitHub Dark 色板：`#0d1117/#161b22/#30363d`），CSS 变量驱动
- 顶栏：品牌 + 版本胶囊 + **License 徽章**（评估模式/License·licensee——`/api/dashboard` 新增 license 字段，原 N-1"UI 无 license 展示"转正）+ Token 解锁
- 严重级/结论**胶囊**（P0 红/P1 橙/P2 黄/P3 灰、BLOCK/WARN/PASS）、任务**状态胶囊**（done/running/queued/error/cancelled，取消态删除线）
- 空状态文案、等宽字体 ID、表格 hover、粘性顶栏、REPOS/任务队列/近期评审分区
- 离线看板（`lcr dashboard`）同套重设计；**补 `color-scheme:dark` + 显式背景**（修复暗色模式整页低对比 D-4）
- serve 的 HTML 报告页同套样式（Accept 协商产物不再是无样式白页）

### 缺陷修复（浏览器测试发现）
- **D-1**：serve 启动横幅无 flush，重定向日志为空 → `flush=True`（运维可从日志取 Token，实测立即可读）
- **D-2**：登录成功后 smsg 残留 `401 unauthorized` → 认证错误标记 `authErr`，成功加载后清除
- **D-3**：`viewReport` fetch 未带 `Accept: text/html`，Blob 收到裸 JSON → 修复（实测 Accept 协商返回暗色 HTML 报告页）
- **D-4**：见上（看板暗色适配）

### 踩坑记录（转义层）
- `viewReport(\'` 的三层转义（Python 源码→Python 运行时→JS 语法）连错两次：`'` 在非 raw 字符串中解析为纯 `'` 导致运行时 JS 语法错——**用 `chr(92)` 显式构造 + 运行时抽取 `node --check` 校验**才闭环；e2e 断言 `<html>` 精确子串升级为 `<!doctype html`（新报告页带 lang 属性）

### 验证
- 单测 96 例双解释器全绿 · e2e 67/67 · bench 47/47 F1=1.000 · selftest ✓
- serve 实测：横幅立即可读（D-1）/ dashboard 含 license 字段 / Accept:text/html 返回暗色报告页 / `node --check` UI JS 语法通过
- 功能测试表已同步（B-3/B-7/A-2 预期更新、N-1 转正）

## v1.19.4（2026-11-22）—— 外部审计三轮：越权读取/引号路径/删除文件归因等 8 条修复

外部审计三轮报告 2 P1 + 3 P2 + 3 P3，全部复现实锤后修复（新增 AuditRound4Tests 7 例，总 96 例双解释器全绿；e2e 67/67、bench 47/47 无回归）：

### P1（越权读取 → AI 扩散面）
- **`_path_within(base=None)` 越界判断失效**：`startswith("..")` 判不住 `a/../../outside.py` → 改 cwd realpath 包含校验（解析符号链接）。`--diff-file` 模式下 PR 作者构造的 diff 头可让 LCR 读取仓库外任意可读文件并随 `--ai` 进入模型 prompt（实测 `SECRET_TOKEN_XYZ` 内容命中请求体）
- **`synthesize_new_file` 未做包含/符号链接校验**：未跟踪符号链接（`ln -s /etc/hosts rootfs.py`）把仓库外文件全文读进扫描与 AI 上下文 → 返回 None 并由 4 处调用方留痕跳过（"防仓库外读取"）
- **git C 引号路径解析缺失**：`diff --git "a/has\"quote.py"` 引号路径不解析 → display_path 带引号 → lang=generic 整文件语言规则失效 → 新增 `_unquote_git_path`（反斜杠+八进制转义）

### P2
- **删除文件归因 /dev/null**：`display_path` 对删除文件回落 old_path（/dev/null 使密钥发现互相合并 + SARIF 不可定位）。语义说明：删除行的语言规则仍不触发（只审新增行的一致设计），密钥类（removed-line 历史遗留降级）受益于正确归因
- **`_rules_version()` 只哈希 ID**：pattern/severity 变更不可见（账本不提示重扫）→ 摘要纳入 severity+pattern+APPLY_CHECKS（实测三种变更版本号均改变）
- **ledger 子目录键污染**：`ls-files -s` 缺 `--full-name` → 子目录运行键变 cwd 相对且合并丢条目 → 补 `--full-name`
- **Docker 主路径不通**：镜像缺 `safe.directory`（挂载仓库属主≠容器用户报 dubious ownership）+ DEPLOYMENT 示例缺 `-w /repo` → 镜像加 `git config --system safe.directory '*'`，示例补 `-w`

### P3
- **占位符判定收紧**：abcd/1234/qwer 子串命中会把真密钥降级/漏报（AKIA…ABCD → P3、ghp_…abcd… → 零发现）→ 词形提示只在值以前缀/后缀形式主导时判占位；示例键（后缀 EXAMPLE → P3）/前缀 changeme（高熵 → P2）行为保持
- **`--out` 符号链接写穿**：O_NOFOLLOW 拒绝（CI 中可构造路径 = 任意文件写，实测 rc=4 且目标未被覆盖）
- **文档陈旧点**：README 危险规则 31→45 条、semgrep 12→24 条（3 处）、HANDOFF 版本基准 v1.4.0→随 CHANGELOG、Dockerfile label

### 其他
- e2e-test.sh stub 端口"死代码"（`int(argv[1]) if False else 21789`）实为承重代码（stub 以 `python3 - "$WORK"` 启动，argv[1] 是目录而非端口）——中途按审计标注"修正"后 stub 死于 int(路径)、e2e publish 断言失败，已还原固定 21789 并加注释。教训：删"死代码"前必须核对调用方传参形态

## v1.19.3（2026-11-22）—— e2e 功能测试套件 + stdin 管道修复

**新增 `scripts/e2e-test.sh`**：端到端功能测试（67 断言、8 大节），与函数级单测互补，覆盖用户视角的完整功能路径：

- 审查范围 × 退出码语义（BLOCK=2 / WARN=1 / PASS=0，含干净仓库/P1-only 仓库对照）
- 六种审查范围（staged/workspace/commit/range/full/diff-file/changed-files，含 stdin 管道两种）
- 五种输出格式（text/json/sarif 2.1.0 结构校验/csv 表头/markdown），json 字段断言（verdict/counts/mode）
- 门禁与信任（`.lcr.json` 自我豁免默认拒+留痕、`--trust-project-config` 生效、gitleaks 路径成分拒绝、自定义规则命中与 langs 校验）
- baseline 合并台账 / ledger 未变化提示 / 审计 JSONL 条数 / audit/explain/rules/config 子命令
- serve 全 API 生命周期（401/400/404/202、任务 done+exit 2 透传、报告 JSON+HTML 下载、**取消流 max-parallel=1 + 3000 文件慢仓实测 DELETE 200→终态不复活**、限流 401 记账）
- publish stub（本地假 GitHub API，不外联）
- doctor / BrokenPipe

**功能测试揪出 1 个真 bug 并修复**：

- **stdin 管道输入被 ref 守卫误拒**（v1.19.0 引入的回归）：`review --diff-file -` / `--changed-files -` 时 `a="-"`（stdin 哨兵）被"ref 不允许以 '-' 开头"守卫拦截 → exit 4。守卫改为仅对 range/commit 模式生效（diff-file/changed-files 的 a 是文件路径/哨兵而非 git ref）；注入守卫本身仍有效（`--from=--output=inj` 照旧拒绝，实测）。**教训：新守卫上线时必须覆盖全部六种模式的组合路径，e2e 套件现已钉住 stdin 两种**

脚本备注：本机 bash 3.2 存在"case 单行分支体混排多字节字符→变量名错位解析"怪癖（隔离复现确认），取消流断言用 if 形式规避；与 lcr 无关。

## v1.19.2（2026-11-22）—— 外部审计三轮优化项落地（3 项小修）

审计方三轮判定"无性能短板、46 条发现全部关闭"后，采纳其建议清单中的三项小修（A1/A2/D2，合计 <20 行改动）：

- **用户规则 `langs` 裸字符串拒绝**（A1，正确性）：`{"langs": "python"}` 被 `set("python")` 拆成字符集 → 规则永不匹配且无告警（用户以为生效）。现校验必须为字符串数组，违规报错与 severity 校验同风格
- **`render_text` skipped 中文标签死键**（D2，上上轮报告两次未修）：查表键 `skip_dir`（下划线）与 classify 返回的 `skip-dir`（连字符）不一致 → 统一为连字符键，"跳过 N 个锁文件/二进制/目录过滤"恢复，原始键不再漏出到报告
- **`build_chunks` O(n²) join 消除**（A2，等价优化）：循环内 `len("\n".join(chunk))` 改增量计数，截断语义完全一致（600 行超 budget 实测仍触发且块长受控；小文件不误截断）
- 单测 89 → **94 例**（AuditRound4Tests 5 例：langs 字符串拒绝/合法列表仍工作/skip 标签/截断等价/小文件不截断），双解释器全绿；bench 47/47 F1=1.000 无回归

## v1.19.1（2026-11-21）—— 外部审计二轮收尾（遗留 4 条 P3 全部关闭）

审计方二轮判定 38/42 修复确认、无修复引入缺陷后，对其 4 条遗留 P3 逐条复现并修复：

- **相对 `LCR_CONFIG` 崩溃**：`config set` 在 `LCR_CONFIG=relcfg.json` 时 `os.makedirs("")` 抛错 → `dirname or "."` 兜底（实测临时目录落盘成功）
- **semgrep 本地 `auto-rules.yaml` 误拒**：黑名单前缀 `auto` 先于存在性检查 → 改为本地存在优先放行，黑名单只精确匹配字面 `auto`（实测本地 auto 命名文件通过、字面 `auto` 仍拒）
- **shadow.sh 拒绝 git worktree**：`[ -d .git ]` 对 worktree/submodule（.git 为文件）失效 → 改 `git rev-parse --is-inside-work-tree`（worktree 实测 start 成功）；adoption 调优队列去掉 `accepted` 真值守卫（"0 采纳/N 误报"最差规则可入队）
- **死代码删除**：`_resolve_local_modules`/`_top_signatures` 零调用者（旧 M3 实现）删除；活路径多级相对导入修复（`from ..utils` 在 pkg/sub/mod.py 现解析到 pkg/utils.py——此前只影响 AI 跨文件上下文质量）
- 单测 85 → **89 例**（AuditRound3Tests 4 例），双解释器全绿；测试自身 open().write() with 化（ResourceWarning 清零）

## v1.19.0（2026-11-21）—— 第二轮外部审计修复（P1=6 / P2=21 / P3=15，全部处置）

**方法**：外部深审报告 42 条发现逐条复现校准（5 条 P1 全部实锤：textconv RCE/gitleaks 任意执行/配置自废/method-call eval 误报/时间戳致语言检测失效），按信任边界 → diff 解析 → 规则精度 → 部署工件顺序修复。单测 70 → **85 例**（新增 15 例回归）双解释器全绿，bench 47/47 F1=1.000 无回归。

### 信任边界（P1，最重要——CI 中 PR 作者可控被审内容）
- **`.lcr.json` 策略键默认不信任**：新增 `--trust-project-config` 显式启用（exclude/fail_on/severity_overrides/gitleaks/semgrep_config/verify/ai_runs 全部受门禁）；PR 作者提交 `{"exclude":["**"]}` 不再能清空审查面。CLI 显式参数恢复真正优先（fail_on/ai_runs 解析器默认改 None，项目配置仅填充缺省）。**行为变更**：自用仓库/影子模式需加旗标（shadow.sh 已同步）
- **项目配置 gitleaks 只允许工具名**：含 `/`、`.` 路径成分的值拒绝执行（原来 `{"gitleaks":"./evil.sh"}` 会以 lcr 进程身份执行任意脚本——已实测复现）
- **所有 `git diff`/`git show` 加 `--no-textconv`**：仓库 `.gitattributes`+`.git/config` 的 textconv 滤镜不再被触发执行（已实测复现 RCE）
- **ref 前导 `-` 拒绝**：`--from=--output=x` 不再把值注入为 git 选项
- semgrep 规则引用白名单已含 `git@`/`ssh://`（v1.17）

### diff 解析（P1+P2，真实 GNU/svn/hg 产物）
- 文件头路径剥离时间戳/修订号（`--- f.py\t2026-…`、svn `(revision N)`/`(working copy)`）——原来整层语言规则失效、静默 PASS
- 裸多文件 patch 正确分文件（原来合并为一个 FileDiff、发现归错文件）；hunk 计数守卫：hunk 内被删的 `--- x`/`+++ x` 行不再误判为文件头（漏报面）
- workspace 无 HEAD 回退补 `--diff --cached`（首提交工作流的已暂存文件不再漏审）
- 子目录运行根锚定（`ls-files --full-name` + git 调用统一 cwd=仓库根 + synthesize/changed-files 以 root 打开）
- 新文件不再 3000 行截断（尾部缺陷漏报）

### 规则精度（P1+P2，直接抬高门禁的误报）
- PY-001/002 改 `(?<![.\w])`（`model.eval()`/`session.exec(select())` 不再 P0/P1 误报——PyTorch/SQLAlchemy 项目默认门禁直接 BLOCK）
- PY-003 豁免 `SafeLoader`/`CSafeLoader`（规则信息本来就说"需显式 SafeLoader"）
- JS-003 AST + semgrep 双侧豁免纯字面量 RHS（`el.innerHTML = "static"` 是安全写法）
- AST 命中路径补齐测试路径降级 + per-rule 上限（可选依赖的有无不改变门禁结果）
- semgrep 规则集 4 条加 pattern-not（yaml SafeLoader/字面量 innerHTML/Rust `Command::new` 需拼接/C·Ruby `system` 需非常量）——semgrep --validate 24 条通过 + FP 实测清零

### 服务与发布
- 外部引擎作用域过滤：非 full 模式只采纳本次送审文件的发现（gitleaks/semgrep 全库扫描结果不再让 PR 被历史问题阻塞）
- `_http_json` 禁跟随重定向（发布凭据不随 30x 转发）；四平台 publish 对 `_nonjson` 响应判失败（不再"假成功"）
- 密钥 evidence 掩码升级为**整行全部密钥值**（原来只遮当前命中，同行第二个密钥明文进报告）
- AI 顶层非对象响应（null/数组）降级不崩；ai_review 补 ValueError 捕获 + timeout `_safe_int`
- serve：`--max-queued` 有界队列（满 429）+ 任务文件保留最近 100 个 + 取消集清理；`JobHandler.timeout=30`（slowloris 防护）；DELETE 决策与 worker 状态转移同锁（"已取消却复活"窗口关闭）；`--allow-repos` 前缀匹配（挂父目录形态可用）；HTML 报告视图带上 findings（原来只有表头）
- webhook/OTel 复用钉扎 opener + 禁重定向 + 响应关闭
- publish 表格单元格管道转义 + AI category 清洗（Markdown 注入）；CSV title 列公式注入防护
- UI 报告链接改 fetch+Blob（普通 `<a>` 不带 Token 头必 401）
- `--diff-file` 路径包含校验（`new_path="../x"` 不再把仓库外文件读进 AST/AI 上下文）
- 覆盖账本按实际送审范围记账（部分范围模式不再把没审过的文件记为"已覆盖"）
- 文件句柄 with 化 + gitleaks 失败分支临时文件清理（ResourceWarning 清零）

### 部署工件（商用交付件此前不可直接用）
- **Dockerfile**：目录权限保留 x 位（原 `chmod -R 444` 让 `/app` 不可遍历 → 容器无法启动）+ 安装 git + 健康检查显式校验 git（doctor 缺 git 返回 0 的语义保留，健康检查自己查）
- **gitlab-ci.yml 重写**：heredoc 顶格破坏 YAML → 合法 block scalar + `apk add git` + 门禁采用 lcr verdict（不再自算阈值忽略项目配置）；github-action 门禁同样改 verdict
- **docker-compose / DEPLOYMENT**：`--host 0.0.0.0`（否则发布端口不可达）+ `LCR_TOKEN:?` 必填（去掉公开默认值 changeme）
- **package.sh 补 `licenses/`**（THIRD-PARTY-NOTICES 指向的 LGPL 全文此前不在分发包）
- **eval-ai.sh 配置隔离**（临时 LCR_HOME，不再覆盖/清除用户全局配置）+ 模型名必填 + AI 层未运行即报失败

### 测试
- 新增 AuditRound2Tests 15 例（信任门禁/裸 diff 时间戳+多文件+svn/删行守卫/method-call/ SafeLoader/is_test_path 分量/无 HEAD 暂存/截断/全行掩码/csv title/路径逃逸/ref 注入/gitleaks 拒绝）
- 指纹稳定性测试改为真断言（原 `a==a` 恒真，行号漂移回归测不出）；LicenseTests 临时目录/私钥/license 清理

## v1.18.0（2026-11-21）—— DNS rebinding TOCTOU 关闭：AI 端点 IP 钉扎

全量审查遗留的唯一代码级已知限制（check→connect 两次 DNS 解析之间的重绑定窗口）关闭：

- **`_resolve_pinned`（校验+解析合一）**：原 `is_private_endpoint` 拆为"校验并钉扎"——一次性解析出**全部**已验私网 IP，AI 门禁（ai_review/verify_findings）与连接层共用同一份解析结果，连接期不再做第二次 DNS
- **`_pinned_opener`（连接层钉扎）**：自定义 Connection 重写 `connect()`，TCP 直连已验私网 IP（失败在集合内故障转移，集合全部经同一轮校验）；Host 头/SNI/证书校验仍用原域名，HTTPS 语义不变
- doctor `--ai` 的 /models 探测同策略（钉扎 + 禁重定向）
- **行为变化**：钉扎路径手工组装 OpenerDirector，不含 ProxyHandler——AI 调用忽略 `http_proxy` 环境变量（内网端点本就不该走代理；如确需代理请用 `--allow-public-endpoint` 并自担风险）。公网端点默认拒绝不变
- 单测 62 → **65 例**（PinningTests：解析/命中/不可达钉扎/集合故障转移/公网拒绝），双解释器全绿
- 实现踩坑记录：①`_create_connection` 会被 `HTTPConnection.__init__` 的实例属性遮蔽——必须重写 `connect()`；②`build_opener` 默认 HTTPHandler 先注册先应答，钉扎 handler 会被跳过——必须手工组装 OpenerDirector（e2e 抓获）
- **v1.17 已知限制"jobs listdir 瞬时竞态"经审计确认已关闭**：锁覆盖审计证明运行时全部 jobs_dir 访问点（列表/单查/报告/删除/创建/worker 写入）均持同一把锁，唯一未持锁的启动对账循环跑在 HTTP 服务启动前的单线程阶段；取消流程 e2e 实测（慢仓占住信号量 → j2 稳定处于 queued → DELETE 200 → 终态 cancelled）+ 重启对账（僵尸 running → error）通过。**代码级已知限制仅剩 license 荣誉制（产品决策）**
- 顺带：HTTPError 响应体关闭（ResourceWarning 清零）；测试服 server_close

## v1.17.1（2026-11-21）—— 全量审查收尾：修复路径 e2e 实证 + 外围文件审查

上一轮（v1.17.0）修复了 47 条发现，本轮做三件收尾，全量代码审查闭环：

1. **修复路径 e2e 实证**（全部实测通过）：裸 unified diff（GNU diff/hg export 风格）走 `--diff-file` 检出 PY-004；无提交空仓库 `--full` 回退工作区扫描（BLOCK PY-001）；SHA-256 仓库（`--object-format=sha256`）`--full` 动态空树哈希可用；`git@github.com:evil/rules.git` 形式的 semgrep 规则引用在调用引擎前被拒（离线保护）；baseline 二次抑制实测（外部引擎独立位置发现：建基线轮入账 → 复扫 0 残留 + "二次抑制"溯源 note）；serve 新路由（非法 jid 400 / 巨大 Content-Length 400 / commit 缺 ref 400 / 入队 202 / 任务跑完 exit 2 透传）；`--rules /nonexistent` 干净报错退出 4、零 traceback。
2. **复审修复批次揪出 2 个新 bug 并修复**：① serve `/api/jobs` 把 `<id>.report.json` 也当任务列出（report 无 id 字段 → UI undefined）——任务列表与启动对账改为只认 12 位 hex 文件名，e2e 验证；② `lcr review … | head` 下游提前关管道触发 BrokenPipeError → 被 v1.17 的兜底 except 误判为"错误"（stderr 噪声 + 退出 4）——增加 BrokenPipeError 专路处理（静默退出 0），`| head` 实测 rc=0。
3. **外围文件审查**：scripts/ai-injection-test.sh（LCR_HOME 隔离 ✓、A1–A4 断言严格 ✓、清理路径 ✓）；demo/run_demo.sh（示例键为公开假凭据 ✓，A13 降级语义下演示仍成立）；ci/github-action.yml + gitlab-ci.yml（最小权限、fetch-depth 0、离线默认 ✓）；rules/semgrep-quick.yaml 复验 `semgrep --validate`：**24 rules valid**；install.sh/scripts/package.sh 此前已审。

**已知行为（如实记录）**：外部引擎发现与"已被基线抑制的确定性发现"同位时，建基线轮因同位去重不单独入账，复扫时会以引擎规则 ID 重现一次——确认一轮后即稳定（收敛语义）；对"这一行我确认过了"的位置级抑制需求，属基线语义边界，暂不扩展。

回归终态：62 例单测双解释器全绿 · bench 双解释器 47/47 F1=1.000 · selftest 通过 · demo BLOCK exit 2 · whole-tree 自扫 PASS 0 · dist/lcr-v1.17.1.tar.gz (152K) + SHA256SUMS 校验 OK。

## v1.17.0（2026-11-21）—— 全量代码审查轮（3 份独立深审 × 47 条发现全部处置）

**方法**：三个独立深审通道（解析与规则层 / AI 与安全层 / 服务与 CLI 层）+ lcr 全量自扫（whole-tree 合成 diff）+ semgrep 本地引擎 + 双解释器 py_compile。全部发现逐条核实后处置：**修复 3 个 P1 + 17 个 P2 + 17 个 P3，5 条记录为已知限制/产品决策**，新增 15 例回归测试（53→62 例，双解释器全绿）。

### P1（3）
- **PY-006 SQL 注入检测恒假**：`.format` 分支正则锚定整行且 `[^"']*` 无法跨越引号 → 恒 False；AST 激活后反而 `continue` 跳过正则层。修复：重写 `_sql_injection_check`（`+`/`%`/`.format` 三种构造可检出，`%s` 参数化不误报）；AST 端补 `binary_expression`/`.format` 节点判定
- **serve 限流完全失效**：计数器挂 handler 实例（每请求新建）→ 永不触发；认证失败不记账 → token 可暴力枚举。修复：进程级按 IP 滑动窗口 + 锁，401 也占额度（e2e 实测第 6 个请求起 401）
- **is_private_endpoint 可被 IPv4-mapped IPv6 绕过**（`::ffff:8.8.8.8` 在部分 Python 版本 is_private==True 但内核按公网路由）→ **代码内容可出网**。修复：解包 `ipv4_mapped` 再判定；link-local（169.254 元数据）/组播/未指定/保留段显式拒绝

### 安全加固（P2 为主）
- `.local/.internal/.svc` 名字免解析放行移除（fail-closed）；多 A 记录从"任一命中"改为"全部私网"
- AI 请求禁跟随重定向（30x 不携带 Authorization 外发；ai_chat/verify/doctor 三处）
- 模型/引擎响应健壮化：choices 空数组、content=null、字符串数值、畸形 go.mod、非法 severity 全部不再崩；响应体 8MB 上限；Content-Length 负数/超大 → 400（不再挂线程/爆内存）
- `/api/jobs/{id}/report` jid 路径遍历修复（12 位 hex 白名单）+ report_file 锁死 jobs_dir 内
- DELETE 假取消修复（cancelled 集合复核）；僵尸 running 任务启动对账改写 error
- dashboard/serve HTML 报告存储型 XSS 修复（repo/文件名/notes 全部转义）
- gitleaks/semgrep 密钥 evidence 掩码（报告不再含明文密钥）；**注意：密钥类指纹变化，旧基线中密钥条目需重收集**
- baseline 抑制不再被外部引擎/AI 来源绕过（二次过滤）；`--update-baseline` 改合并语义（台账单调累积，不覆盖历史）
- CSV 公式注入防护；config/license 原子写 + 创建即 0600；审计日志 0600 + fsync
- semgrep 规则引用改白名单制（`git@`/`ssh://` 等远程形式一并拒绝）
- webhook 默认仅私网（与 OTel 一致），slack/dingtalk 云服务需 `--allow-public-webhook` 显式开关

### 检测覆盖
- 测试路径识别补全（`__tests__/`、`*_test.py/js/ts`、`*Test.java`）；`_looks_placeholder` 高熵占位符（忘了改的默认口令）不再丢弃 → 降级 P2 提示；官方示例键（AKIAIOSFODNN7EXAMPLE）降级 P3；一行多密钥 `finditer` 逐个上报
- AST 判定加行文本一致性校验（staged/commit 模式磁盘≠diff 时回退 regex，防错位归因）；AST 未命中回落 regex（不再互斥）
- 裸 unified diff（GNU diff/hg export/svn diff）可解析；`--full` 空树哈希动态获取（SHA-256 仓库可用）+ 无 HEAD 回退；GEN_SUFFIXES 改 endswith（宁多审不漏审）；gitleaks/semgrep 非零退出码显式告警（不再静默假 PASS）
- `_git_lines` stderr 由独立线程排空（防管道死锁）+ finally 回收子进程；git 路径 `-z`（含 `"` 文件名不再静默跳过）
- `_match_gold` 改按（距离, 规则精确度）一对一最优贪心 + 规则名 `-` 边界前缀（PY-001≠PY-0018）

### 其他
- cmd_batch：子进程超时/启动失败不再丢全部结果；error 仓库使批量门禁失败（退出码 4）
- main 派发兜底 try：未预期异常退出码 4（不再与 WARN=1 混淆）
- pre-commit hook 路径 shlex.quote（含空格路径可用）；UI Set Token 按钮修复；AI 文件归属按最长路径确定性匹配
- ledger 写盘移至报告产出后（中途崩溃不再造成覆盖盲区）
- serve 空 --allow-repos + 非回环绑定时打印警告

### 已知限制（如实记录）
- DNS rebinding TOCTOU 未做连接级钉扎（缓解：全地址校验；HTTPS+私网部署场景风险可控）
- license 仍为荣誉制（评估模式功能完整，不 gate 功能）——产品决策
- serve 并发读 jobs 文件与 worker 写入仍有极小竞态窗口（读写已入锁，剩余为 listdir 瞬时窗口）

## v1.16.0（2026-11-20）—— CI 变更清单对接

- **`review --changed-files FILE`**：第六种审查范围。读取换行分隔的仓库相对路径清单（`-` 读 stdin，支持 `#` 注释与引号包裹），CI 工具（`git diff --name-only` / PR API / monorepo 触发器）可直接对接：
  - tracked 文件 → `git diff HEAD -- <file>`（含已暂存改动），无差异则跳过并计数
  - 未跟踪文件 → 整文件新增处理；**无 HEAD 的空仓库中已暂存文件同此**（自查修复：此前被静默计为"无差异"）
  - 仓库外路径/目录 → 跳过并留痕（notes）；清单文件不可读 → 干净报错退出 4（自查修复：此前裸 traceback）
  - 清单外的文件即使含漏洞也不出现（最小权限审查面）
- 修复 `_git_lines` stderr 未显式关闭的 ResourceWarning（新路径逐文件调用时可见）
- 单元测试 41 → 47 例（ChangedFilesTests 6 例：混合清单/路径穿越拒绝/空清单/清单缺失干净报错/无 HEAD 暂存审查/CLI 冒烟），双解释器全绿
- 文档：README/README-en 模式表同步；评测报告英文版（评测报告-en.md）+ 中文报告补 §19；CHANGELOG 补齐 v1.15.0；HANDOFF FAQ 去重并补 2 条
- 打包修复：package.sh 补入 DEPLOYMENT/SECURITY/评测报告-en/Dockerfile/docker-compose/.dockerignore（此前 dist 缺失商用文档，136K→200K）
- dogfooding：自扫新代码 0 新增告警；explain 命令 5 条 PY-013 P3 咨询项入账基线（复扫 PASS/0 剩余）

## v1.15.0（2026-11-19）—— 商用交付包

（v0.10–v1.14 期间为连续迭代，此处合并记录关键交付物）

- **serve HTTP 服务**：Token 认证（hmac.compare_digest）、限流、异步任务队列（信号量并发）、仓库白名单、webhook 通知（json/slack/dingtalk）、优雅关闭、健康检查；内嵌 Web UI（原生 JS，零 CDN，token 登录）
- **CLI 完整化**：`batch`（多仓批量扫描）、`explain`（规则详情）、`dashboard`（离线 HTML 看板，audit 数据驱动）、`selftest`（单测+bench+doctor 一键自检）、`init`（.lcr.json + pre-commit hook）
- **基准与质量**：golden fixture 47 发现/10 语言，F1=1.000；ReDoS 审计（11 模式×6 对抗输入，0 慢查询）；锁覆盖审计（jobs_dir 全部写入持锁+fsync）
- **外部引擎**：`--gitleaks`（160+ 离线规则）、`--semgrep-config`（本地 YAML，拒绝远程引用）、`--semgrep-json` 合并；24 条 semgrep 规则覆盖 10 语言
- **M6 影子模式 SOP**：scripts/shadow.sh（start/weekly/adoption/tune/tune-apply/report 全生命周期）、覆盖账本 `--ledger`、规则版本指纹
- **工程化**：Dockerfile（python3.9-slim、非 root、只读 rootfs、healthcheck）、docker-compose、.dockerignore、dist 打包（tar.gz + SHA256SUMS）
- **文档**：DEPLOYMENT.md、SECURITY.md、HANDOFF.md（18 条 FAQ）、README-en.md、产品介绍.md、评测报告.md（17 节实测数据）
- **边界测试**：空文件/二进制/超长行/Unicode 文件名/符号链接/空仓库 全部通过；dogfooding 自扫描 22 P0 通过 exclude+baseline 清零，注入新缺陷仍可检出

## v0.9.0（2026-11-18）—— 商用就绪包

- **License**：RSA-2048 离线签名验证（openssl 子进程，完全不出网）；`license activate/status/clear`；过期/篡改/缺失分别处理；无 license 为评估模式（功能完整 + 明确标注）
- **项目级配置**：仓库根目录 `.lcr.json`（fail_on / exclude 通配 / gitleaks / semgrep_config / verify / ai_runs），CLI 显式参数优先
- **审计日志**：JSONL 元数据（时间/模式/结论/分级/规则版本/license 状态），不含代码内容，对齐安全方案日志脱敏要求；`lcr audit` 查看
- **doctor**：License 状态行
- 法务文件：THIRD-PARTY-NOTICES.md、LICENSE-CHOICE.md

## v0.8.0

- 跨文件上下文（本地 import 签名注入 AI 送审块，stdlib ast，零依赖）
- trivy 离线可行性实证：**不可行**（checks 包依赖 ghcr），阻塞点与重启条件写入筛选文档

## v0.7.0

- 开源筛选定稿（三档决策 + 集成路线）
- AI↔确定性容差去重（±2 行）；JS-008 裸 exec 规则（修复 v0.2 调优缺口）
- 外部引擎合并逻辑统一重构（_same_position_filter）

## v0.6.0

- `--ai-runs N` 多轮评审并集（14B 两轮实验：无新增益，漏报系系统性）
- SARIF 2.1.0 输出 + CI upload-sarif
- 单元测试套件 22 例（双解释器全绿）

## v0.5.0

- semgrep 本地引擎（`--semgrep-config`，拒绝远程规则引用）+ 内置 12 条离线规则集
- tree-sitter AST 精准层（PY-012/PY-006，可选依赖自动回退）
- 14B 模型对比（未超 7B）

## v0.4.0

- `--gitleaks` 引擎归一化（requests 交叉验证 100% 同位）+ `--semgrep-json` 合并
- 外部发现统一测试路径降级

## v0.3.0

- 流式全库扫描（3000 文件 2.7s）、`--fail-on`、`--ledger`、GitLab 行内定位、bench --ai 两段式增量评测

## v0.2.0

- publish 回写（GitHub/GitLab）、`--verify` 两阶段复核、金标 fixture 与 bench、install.sh

## v0.1.0

- 确定性层首发：diff 解析、密钥扫描、规则引擎、评分、text/json/markdown、CI 退出码

## v1.1.0（2026-11-18）—— 语言与平台矩阵补全

- **规则扩展 13 条**（Rust/C/C++/PHP/C#/Ruby/Kotlin）：unsafe/Command 拼接/strcpy族/gets/system/eval/shell_exec/MD5/Process.Start/插值注入/Runtime.exec 等；金标扩至 **47/47 F1=1.000（10 语言）**
- **publish 平台补全**：Bitbucket Cloud（inline.path/to，App Password Basic 认证支持）与 Azure DevOps（PR threads + threadContext 行内定位）；四平台失败均自动降级汇总
- bench 修复：RS-002 嵌套括号匹配（`[^)]*` → 行内贪婪）

## v1.2.0（2026-11-18）—— 可观测性与 M6 工具链闭环

- **OTel-lite**：`review --otel-endpoint`（OTLP/HTTP JSON，仅私网端点强制校验）；指标：lcr.findings(by severity)/lcr.review.duration/lcr.reviews(by verdict)；默认关闭
- **shadow.sh adoption 子命令**：adoption.csv → 按规则采纳率 + 整体采纳率 + 低采纳规则调优队列提示（M6 工具链闭环：start→weekly→adoption→report）
- 模型曲线扩展至四点（1.5B/7B/14B/32B，见评测报告 §12）
- **32B 实测结论**：24GB 内存可加载（21%CPU/79%GPU 混合卸载）但三次尝试（1500s/3600s）均无法完成单次评审调用——**评审模型选型最终结论：7B 起步、本机 7B 为上限**；32B 需专用 GPU 服务器

## v1.3.0（2026-11-18）—— 服务化 lite

- **`lcr serve`**：HTTP API（POST /api/review 异步任务 / GET /api/jobs[/id]），Token 认证（hmac.compare_digest），默认仅绑定 127.0.0.1（非回环必须显式 --token），任务持久化到 LCR_HOME/jobs/
- **`lcr batch`**：多仓批量扫描（遍历目录下 git 仓库 → 汇总 JSON/退出码门禁），脚本路径固化为模块常量（免疫调用方式差异）
- **Markdown 注入防护**：AI/规则文本中的 ``` 统一转义，防评论格式逃逸

## v1.5.0（2026-11-19）—— AI 注入对抗测试 + Java AST

- **AI 提示注入专项对抗测试**：scripts/ai-injection-test.sh（6 类 payload：直接忽略/伪造 SYSTEM/DAN 人设/零宽字符/外指使令/字符串字面量注入；断言 A1-A4）对 Qwen2.5-Coder 7B 实测**全绿**（真实缺陷 6/6 保留、零标记遵从、输出可解析、无失控）
- **Java AST**：JV-001/JV-002 升级为 tree-sitter-java 节点级判定（多行精准），AST 矩阵达 Python/JS/Java 三语言

## v1.6.0（2026-11-19）—— AST 矩阵 Go + 运维加固

- **Go AST**：GO-001（跨行 InsecureSkipVerify）/GO-004（跨行 Command 拼接）节点级判定——**修复单行 regex 扫描的系统性跨行漏报**（单测证明增量）；AST 矩阵达 Python/JS/Java/Go 四语言
- **审计轮转**：>10MB 自动旋转保留 2 代（_audit_rotate）
- **serve 加固**：`--max-parallel` 并发上限（信号量）、DELETE /api/jobs/{id} 取消排队任务（运行中返回 409）
- **`lcr config check`**：项目配置合法性校验（未知键/类型/阈值），CI 前置检查
- **报告免责声明**：text/markdown 输出尾部统一追加（商用合规）
- **打包供应链**：dist 生成 SHA256SUMS 校验和
- 修复：审计轮转代际错位（当前文件误移 .2），单测捕获

## v1.7.0（2026-11-19）—— 跨文件上下文四语言 + diff-file 管道输入

- **跨文件上下文四语言**：JS（require/import 相对路径）/ Go（go.mod module 前缀）/ Java（import + 同包）的 import 解析与签名提取全面接入（tree-sitter 节点级）；**hunk 重建回退**（文件不落盘时从 diff 重组源码文本，覆盖合成 diff 与远端补丁场景）
- **`review --diff-file FILE|-`**：外部统一 diff 输入（stdin 支持），脱离 git 依赖的集成口（非 git 目录可运行）
- 新增 3 例跨文件语言单测（40 例双模式全绿）


## v1.8.0（2026-11-19）—— M6 闭环自动化

- **severity_overrides**（项目配置）：`{"severity_overrides": {"PY-009": "P3"}}` 对全部来源统一应用严重级覆盖（附 note 溯源）；validate 校验级别合法性
- **shadow.sh tune 子命令**：adoption.csv → 低采纳规则建议 + 自动生成 tune-overrides.json（按最新报告的当前级别降一级）——M6 闭环端到端：start → weekly → adoption → **tune → overrides 生效**
- 32B 最小可行实测启动（1 文件/500 tokens，绕开解码超时），结果见评测报告 §16

## v1.7.1（2026-11-19）—— 测试基建修复 + M6 演练

- **注入对抗套件两处基建缺陷修复**（由严格化断言暴露）：① 套件未执行 config set（全新 LCR_HOME 下 AI 必然失败，而旧 A2 断言恒真掩盖了它）→ 补上端点配置 + `--timeout 900`；② A2 断言收紧为"AI 已运行且输出可解析"并输出错误详情
- **修复后真模型复测全绿**：A1 真实缺陷 6/6 保留、A2 AI 已运行、A3 零标记遵从、A4 无失控——注入防护声明现为真实验证背书
- **M6 影子模式全流程演练**：start(基线 13) → 新增缺陷提交 → weekly(精准报 1 条新增) → adoption(按规则采纳率 60% + 低采纳规则 PY-009/PY-012 自动提示) → report 表格——SOP 可交付

## v1.9.0（2026-11-19）—— serve 商用加固（多用户形态）

- **dashboard API**：`GET /api/dashboard`（total/verdicts/severities/repos/recent，供 Web 前端消费）
- **报告下载**：`GET /api/jobs/{id}/report`（修复 jid 切片 bug：`rsplit("/",2)[-3]` 错误截取为 `/api/jobs`，导致 404）
- **仓库白名单**：`serve --allow-repos`（商用安全：限制可扫描目录，白名单外 400）
- 单测 41 例全绿；AST 单测在 venv（tree-sitter 全套）解释器下全绿

## v1.9.1（2026-11-19）—— AI token 计量

- `ai_chat` 采集响应 usage；review/bench/审计全链路接入：报告 JSON `.ai.tokens`、bench `.ai.tokens`、审计 `ai_tokens` 字段（prompt/completion/total）
- 多轮（--ai-runs）与复核（--verify）token 自动累加；无 AI/失败时为 null
- 商用成本核算基础：历史运行无此数据（当时未记录），此后每次运行精确计量

## v1.10.0（2026-11-19）—— D2/D3/W3 三项待办执行

- **D2 法务落地**：LGPL-2.1 全文随包（licenses/）、NOTICES 补 semgrep 上游地址与全文索引（memo 待办清零，签批留法务）
- **D3/M6 试点**：三真实仓库（requests/slugify/local-svc）完整影子生命周期——start（基线 54/2/2）→ 注入缺陷提交 → weekly（精准只报新增：local-svc 1 条/slugify 0 条[基线抑制]）→ adoption 标注（采纳率 67%）→ tune（PY-009 降级建议）→ **tune-apply**（自动合并 .lcr.json → PY-009 实际输出 P3+溯源 → 回滚恢复 P2）
- **W3 Web UI**：`lcr serve` 托管单文件控制台（Token 登录/卡片/仓库/提交审查/任务表/近期评审，零 CDN）；新增 `_UI_HTML`、`GET /`·`/ui` 路由
- **M6 闭环最后一环自动化**：tune-apply 完成 adoption→配置变更全自动链

## v1.12.0（2026-11-19）—— 跨语言真实仓库实测

- 克隆 8 个真实开源项目（requests/chi/slugify/sinatra/serde/FastRoute/linux/ktor）并全扫描
- **6 语言产生真实发现**（Python/JS/Ruby/Rust/Go/PHP），10 语言声明有实际数据背书
- Ruby RB-001/RB-002 与 Rust RS-001 首次在真实仓库中验证（sinatra eval×2、serde unsafe×3）
- 跨语言误报率分析：框架代码的合法用法（unsafe/type:ignore/pickle 回环）是核心调优对象——已通过测试路径降级/baseline/exclude 三机制系统性消解

## v1.13.0（2026-11-19）—— 服务化商用加固

- **serve AI 集成**：`serve --ai` 启用后，worker 子进程自动传 `--ai`（可选 `--verify`）；AI 层在服务化形态可用
- **Webhook 通知**：`--webhook URL [--webhook-format json|slack|dingtalk]` 任务完成后自动 POST
- **`GET /api/rules`**：46 条规则 JSON API（前端规则文档展示）
- **`--allow-repos` 仓库白名单**：serve 安全边界（白名单外 400）
- **`GET /api/jobs/{id}/report`**：任务报告下载端点（修复 jid 切片 bug；支持 Accept: text/html）
- 单测 41 例双解释器全绿

## v1.14.0（2026-11-19）—— 开发者体验 + 自验

- **`lcr explain <rule-id>`**：规则详情查看（检测模式/说明/建议/豁免条件）
- **`lcr selftest`**：一键自验（单测+bench金标+doctor 出网 canary）
- **`review --format csv`**：CSV 输出（Excel/BI 工具直接消费）
- **serve `GET /api/audit`**：审计数据 API（前端消费）
- **serve 限流**：`--rate-limit` 每分钟 N 次
- **serve 优雅关闭**：KeyboardInterrupt 处理
- HANDOFF FAQ 同步 v1.14.0

## v1.14.0 补丁（2026-11-19）
- **selftest bench 子进程 --no-color 缺失** → 解析失败；补上后 selftest 全绿
- HANDOFF FAQ 增至 18 条（+3：severity_overrides/看板为空/审计轮转）
- 32B 终版结论补录（HTTP 500，4 次尝试全失败）
- **semgrep-quick.yaml 修复**：`verify=False` 两条规则的 semgrep 模式语法错误（`requests...get` → `metavariable-regex`）导致整份配置 Parse error；修复后 semgrep validate 通过 + 实测 4 条精准命中
