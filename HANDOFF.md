# HANDOFF —— 运维交接手册

> 面向接手 LCR 的工程师/SRE。涵盖：安装升级、日常运维、影子模式 SOP、License 运维、故障排查 FAQ、升级回滚。
> 产品版本基准：v1.4.0。所有命令假定 `lcr` 已安装（`bash lcr/install.sh`）或使用 `python3 lcr/lcr.py` 等价调用。

---

## 1. 交付物清单

| 路径 | 内容 |
|---|---|
| `lcr/lcr.py` | 单文件产品本体（零依赖核心；可选依赖 tree-sitter/semgrep 外置） |
| `lcr/rules/semgrep-quick.yaml` | 内置 semgrep 离线规则集（12 条） |
| `lcr/ci/` | GitHub Action / GitLab CI 模板（含 SARIF 上传） |
| `lcr/scripts/` | eval-ai.sh（模型评测）、shadow.sh（影子模式）、package.sh（打包） |
| `lcr/bench/fixture/` | 金标 47 条（10 语言，含提示注入对抗项）+ gold.json |
| `lcr/tests/test_lcr.py` | 33 例单元测试（零依赖/AST 双解释器全绿） |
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
