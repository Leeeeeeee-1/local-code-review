# CHANGELOG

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
