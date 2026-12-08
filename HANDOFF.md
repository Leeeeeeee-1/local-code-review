# HANDOFF —— 运维交接手册

> 面向接手 LCR 的工程师/SRE。涵盖：安装升级、日常运维、影子模式 SOP、License 运维、故障排查 FAQ、升级回滚。
> 产品版本基准：随 CHANGELOG 最新条目（当前 v1.19.4）。所有命令假定 `lcr` 已安装（`bash lcr/install.sh`）或使用 `python3 lcr/lcr.py` 等价调用。

---

## 1. 交付物清单

| 路径 | 内容 |
|---|---|
| `lcr/lcr.py` | 单文件产品本体（零依赖核心；可选依赖 tree-sitter/semgrep 外置） |
| `lcr/rules/semgrep-quick.yaml` | 内置 semgrep 离线规则集（24 条） |
| `lcr/ci/` | GitHub Action / GitLab CI 模板（含 SARIF 上传） |
| `lcr/scripts/` | eval-ai.sh（模型评测）、shadow.sh（影子模式）、package.sh（打包）、**e2e-test.sh（端到端功能测试，67 断言）** |
| `lcr/bench/fixture/` | 金标 47 条（10 语言，含提示注入对抗项）+ gold.json |
| `lcr/tests/test_lcr.py` | 94 例单元测试（零依赖/AST 双解释器全绿） |
| `lcr/评测报告.md` | 全部实测数据（模型曲线/引擎交叉验证/性能） |
| `lcr/开源筛选与集成决策.md` | 引擎选型决策与重启条件 |
| `lcr/legal/LGPL-compliance-memo.md` | semgrep LGPL 合规备忘（法务签批件） |
| `THIRD-PARTY-NOTICES.md` / `LICENSE-CHOICE.md` / `CHANGELOG.md` / `LICENSE`(Apache-2.0) | 法务四件套 |
| `代码安全与出网隔离方案.md` | 企业部署安全架构（L0–L4/网络策略/验收清单） |
| `dist/lcr-vX.Y.Z.tar.gz` | 可分发成品包（scripts/package.sh 生成） |

## 2. 安装与升级

```bash
bash lcr/install.sh                 # 安装到 ~/.local/bin/lcr
lcr --version && lcr doctor         # 自检（含出网 canary，应显示"出站被阻断"）
```

**升级**：替换 lcr.py 文件即可（无状态迁移：配置/审计/license 均在 `~/.lcr/` 或 `$LCR_HOME`）。
**升级后必做**：`lcr doctor` 确认规则版本号变化提示；影子模式仓库需重跑 `shadow.sh start` 重建账本（规则版本变更时账本会主动提示）。

## 3. 日常运维

| 场景 | 命令 |
|---|---|
| 外部 diff 管道 | `lcr review --diff-file /path/to.diff`（stdin 用 `-`） |
| 采纳率→调优 | `shadow.sh adoption <repo>` → `shadow.sh tune <repo>` → `shadow.sh tune-apply <repo>` |
| 项目配置校验 | `lcr config check --root <dir>` |
| 离线看板 | `lcr dashboard --out board.html` |
|---|---|
| PR 门禁（CI） | `lcr review --from origin/main --to HEAD --fail-on P0` |
| 全库审计 | `lcr review --full --format json --out report.json` |
| 多仓批量 | `lcr batch --repos-dir /repos --mode full --out batch.json`（退出码=最差仓库） |
| 服务化 | `lcr serve --port 8899 --token $TOKEN`（默认仅 127.0.0.1） |
| 看板 | `lcr dashboard --out board.html` |
| 引擎增强 | `--gitleaks auto`（密钥）/ `--semgrep-config rules/semgrep-quick.yaml` |
| 指标导出 | `review --otel-endpoint http://otel:4318`（仅私网） |

**审计与合规**：`~/.lcr/audit.jsonl` 每次评审追加元数据（不含代码）；合规导出直接交付该文件。

## 4. 影子模式 SOP（M6，两周）

```bash
bash lcr/scripts/shadow.sh start /repos/app      # D1：基线+账本
bash lcr/scripts/shadow.sh weekly /repos/app     # 每周五：只报新增
bash lcr/scripts/shadow.sh adoption /repos/app   # 人工标注 adoption.csv 后运行
bash lcr/scripts/shadow.sh report /repos/app     # D14：汇总 → 决策
```

产出 `<repo>/.lcr-shadow/`：summary.jsonl（周度趋势）+ adoption.csv（采纳/误报标注）。
**D14 决策规则**：整体采纳率 ≥70% → 收紧 `--fail-on P1`；某规则误报占优 → 进调优队列（重写或降级）。

## 5. License 运维（供应商侧）

```bash
# 私钥保管：~/.config/lcr-private/prod-priv.pem（600；务必另有离线备份）
openssl pkey -in prod-priv.pem -pubout -out pub.pem   # 公钥内嵌 lcr.py（升级密钥=轮换）
# 签发（canonical JSON，见 README 商用化章节）→ 交付 license.json
# 客户侧：lcr license activate --file license.json
```

- **续期**：签发新 expiry 的 license → 客户 activate 覆盖。
- **吊销**：过期时间无法远程吊销（离线设计取舍）；紧急场景换发新公钥版本（发新版 lcr.py）。
- **评估模式**：无 license 功能完整，报告/doctor 明确标注——试用转正仅差 activate。

## 6. 故障排查 FAQ（全部为本项目真实踩坑）

| 症状 | 原因 | 处置 |
|---|---|---|
| `review --full` 结果为 0 | --full 扫描**已提交树**；暂存/未跟踪文件不在其中 | 先 commit，或改用 `--workspace` |
| AI 调用 HTTP 400 | 超出模型上下文窗口 | 减小 `--max-total-chars`/`--max-files`，或调大模型 num_ctx |
| AI 调用超时 | 大模型混合卸载推理慢（32B 在 24GB 内存三超时+最小实测 >50min 未完成） | 评审模型用 7B；超时给足（`config set --timeout 900`） |
| severity_overrides 未生效 | 规则 ID 拼写/大小写不符，或级别非法被校验拒绝 | `lcr config check --root .` 预检；tune-overrides.json 直接粘入 |
| 看板/审计为空 | 数据在 LCR_HOME（默认 ~/.lcr/audit.jsonl） | 确认 LCR_HOME 环境变量一致；`lcr audit --tail 5` |
| 审计日志过大 | >10MB 自动轮转保留 audit.jsonl.1/.2 | 无需处理；合规导出取当前文件 |
| serve Token 遗忘 | serve 启动时打印到 stdout | nohup 输出重定向到日志文件保存 |
| serve 报告 404 | 任务未完成或 --out 未指定 | 等任务 done 后再拉取；确认 --out 参数 |
| 32B 加载后推理极慢/超时 | ≤24GB 内存混合卸载解码瓶颈（21%CPU/79%GPU 实测） | 评审模型用 7B；32B 需专用 GPU 服务器 |
| 升级 v1.17 后旧基线的密钥条目失效 | v1.17 起 secret 类 evidence 掩码 → 指纹变化 | 对历史仓库重跑一次 `--full --update-baseline`（合并语义不会丢其他条目） |
| `--update-baseline` 想清掉已修复的旧指纹 | v1.17 起基线为合并台账（只增不减） | 手工编辑 .lcr-baseline.json 删除指纹（JSON 数组，一行一条哈希） |
| serve 限流把正常用户拒了 | 限流含认证失败请求（防 token 暴力枚举），按来源 IP 计 | 调高 `--rate-limit`；确认无共享 IP 场景 |
| webhook（slack/dingtalk）被拦 | v1.17 起 webhook 默认仅私网（与 OTel 一致） | 加 `--allow-public-webhook` 显式开关 |
| AI 调用不走 http_proxy 了 | v1.18 起 AI 端点 IP 钉扎（防 DNS rebinding），钉扎路径不含代理 handler | 内网端点本就不该走代理；确需代理改用 `--allow-public-endpoint` 并自担出网风险 |
| 升级 v1.19 后 .lcr.json 不生效 | v1.19 起被审仓库的项目配置默认不信任（CI 中 PR 作者可控，防 exclude **/severity 降级自我豁免） | 自用仓库加 `--trust-project-config`（shadow.sh 已内置）；CLI 显式参数始终优先 |
| Docker 容器起不来（Permission denied /app） | 旧版 `chmod -R 444 /app` 把目录遍历位清掉 + 镜像缺 git | v1.19 已修（目录 755/文件 444 + 装 git + 健康检查校验 git）；重新构建镜像 |
| AI 端点用域名且多解析地址 | v1.18 起校验与连接共用一次解析，连接失败在全部已验私网 IP 内故障转移 | 无需处理；日志 note 显示钉扎 IP 列表 |
| `--changed-files` 有文件未审 | 该文件 tracked 且相对 HEAD 无差异（清单是"变更后"名单，diff 为空正常） | 看 notes 计数行；确需全文件审改用 `--full` |
| `--changed-files` 报"清单文件不存在" | 清单里的文件已被删除且未跟踪（CI 列了 rename 前路径） | 属跳过留痕，不阻断；核对 CI 侧清单生成命令 |
| 自扫想覆盖当前工作区而非已提交树 | `--full` 只扫已提交树（git diff 空树 vs HEAD） | 合成 diff：`git diff <空树哈希>` + 未跟踪文件逐个 `git diff --no-index /dev/null <f>` → `--diff-file` |
| 自扫发现规则定义字符串 | 规则 pattern 字符串触发自身规则 | `.lcr.json` 排除规则定义文件；或 `--update-baseline` 抑制 |
| license activate 签名失败 | 签发未用 canonical JSON | 按 README 商用化章节的签发脚本（兼容 4 种形式，推荐 canonical） |
| semgrep 配置被整份拒绝 | YAML 值含冒号未加引号（如 `pattern: "InsecureSkipVerify: true"`） | 给含冒号的 pattern 加引号 |
| gitleaks 结果 0 | 默认允许清单豁免（如 AWS 文档示例 Key） | 属引擎行为；换真实凭据验证 |
| /tmp 资产消失 | 系统周期清理 /tmp | **持久资产一律放 $HOME**（模型/venv/密钥） |
| 医生显示"评估模式" | 无 license | `lcr license activate --file ...`（功能不受影响） |
| 401（serve） | X-LCR-Token 缺失/不匹配 | Token 在 serve 启动时打印 |
| Python 3.9 下无 AST 层 | tree-sitter 未装 | `pip install tree-sitter tree-sitter-python`（可选，不影响核心） |

## 7. 升级路径与回滚

- **数据兼容**：audit.jsonl/基线/账本/报告均为版本无关的 JSON/JSONL；升级不清数据。
- **回滚**：保留上一版 lcr.py 文件，直接替换回去即可（无 schema 迁移）。
- **规则变更影响**：rules_version 变化会使账本提示重扫、审计可追溯（规则版本入审计字段）。

## 8. 支持边界（如实声明）

1. 输出为**辅助评审意见**，不构成安全审计/合规证明；
2. 规则为正则+AST 启发式，存在漏报/误报，需影子模式数据持续调优；
3. prompt injection 防护为分层缓解（提示词隔离+工具白名单+网络兜底），未承诺对抗全部注入；
4. 不替代渗透测试报告；密钥轮换、事件响应仍走企业既有流程；
5. 32B 模型在 ≤24GB 内存设备不可用（需专用 GPU 服务器）。
