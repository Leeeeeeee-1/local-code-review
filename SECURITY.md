# 安全政策

## 支持版本

| 版本 | 支持状态 |
|---|---|
| 最新 1.x | 提供安全补丁 |
| 更早版本 | 不再保证支持；请升级后复现 |

## 报告漏洞

请勿通过公开 Issue 报告安全漏洞。请通过项目维护者确认的私密渠道提交漏洞描述、复现步骤、影响范围和修复建议。收到报告后会先确认收件，再评估严重程度与修复计划；具体响应时间以维护者公告为准。

## 安全边界

LCR 把被审仓库视为不可信输入，但它的目标是辅助代码评审，不是隔离任意恶意代码的沙箱。

- 确定性规则、密钥扫描、AST 分析和跨文件上下文默认不访问网络，也不会执行被审代码。
- 可选 AI、OTel、webhook 和 GitHub/GitLab 发布会访问网络；`doctor` 的外网 canary 也会主动发起连通性检查。
- AI 端点默认仅允许私网；显式放开公网 AI 端点或公网 webhook 会扩大数据外发面。Prompt injection 缓解措施不能保证模型输出始终正确，AI 发现必须人工复核。
- Python 正则没有硬执行超时。项目对部分读取路径、外部引擎报告和 HTTP 响应设置了大小/时间上限，但仍应在资源受限环境中运行，避免把巨型对抗性输入交给不受控的本地引擎。

## 已实现的防护

### Git 与目标快照

- Git 子进程禁用 fsmonitor、hooks、replace objects，并隔离全局/系统配置及继承的 `GIT_*` 变量。
- `safe.directory` 仅动态信任当前被审仓库根，不使用通配符放行全部仓库。
- staged/range/commit/full 模式先冻结目标快照，再让规则、AST、跨文件上下文、外部引擎和覆盖账本复用同一份物化内容。
- 快照构造、外部引擎执行失败、报告损坏或不完整扫描均返回 ERROR，不得降级为 PASS。
- 工作树读取使用文件描述符锚定、`O_NOFOLLOW`、普通文件检查和大小上限，降低符号链接/特殊文件与 TOCTOU 风险。

### 密钥与报告

- gitleaks 使用 LCR 固定配置，并清除子进程中的 `GITLEAKS_*` 环境覆盖；目标仓库的 `.gitleaks.toml` 不能自行关闭规则，`gitleaks:allow` 注释也不能抑制发现。
- Semgrep 只接受本地规则，显式关闭 metrics/版本检查、Git/Semgrep ignore 和 `nosem` 抑制；升级外部引擎版本时必须回归验证这些命令行接口与失败封闭行为。
- 检测到的密钥证据会掩码；秘密去重和 baseline 指纹包含文件、行号、规则、变更侧和证据摘要，避免掩码后的相同前缀/后缀互相覆盖。
- JSON/SARIF/评审报告默认以 0600 写入。报告仍可能包含代码片段、路径和业务信息，应按敏感产物保管。
- API Key 可以保存在 LCR 配置/license/token 文件中，相关写入使用 0600；也支持通过环境变量注入。不能把“支持环境变量”理解为“密钥永不落盘”。

### CI 与发布

- GitHub PR review/gate 工作流不持有写 Token；评论和 SARIF 发布放在默认分支的独立 `workflow_run` 工作流中。
- 发布工作流不信任 PR 上传的报告，而是针对精确 PR head SHA 用可信 scanner 重新执行，并校验 base/head/scanner 溯源。
- GitLab MR pipeline（包括 merged-results）不注入写 Token、不执行评论发布；发布必须由受保护默认分支上的独立可信工作流或外部发布器完成。
- CI 报告校验器和 SARIF 对应关系校验只来自可信 scanner checkout/镜像。
- GitHub Actions 使用完整提交 SHA；基础镜像使用 digest；生产镜像应通过 `LCR_SCANNER_SHA` build arg 标记来源 commit。

### 服务化运行

- 非回环绑定要求显式 Token，默认拒绝明文 HTTP；仓库白名单、请求限流、连接/队列上限和任务并发上限均可用。
- 请求只能收紧服务端已授权的 AI/verifier 能力，`ai`/`verify` 必须是 JSON 布尔值。
- 实例锁防止同一 jobs 目录被多个进程同时恢复；关闭时取消排队任务并终止活跃审查子进程组。
- webhook 的 DNS、连接、响应头和响应体共享整体 deadline，响应体有大小上限；通知元数据不包含代码内容。

### 容器

提供的 Compose/Kubernetes 示例默认非 root、只读 rootfs、删除全部 Linux capabilities、禁止提权，并限制 PID/CPU/内存和 `/tmp`。数据卷与 `/tmp` 仍然是可写目录；Dockerfile 本身不会自动启用 Compose 的全部限制，也不会强制拒绝出站网络。

## 需要部署者配置的控制

- 用 NetworkPolicy、防火墙或代理默认拒绝出站；仅放行必要的 AI、OTel、webhook 和发布端点。
- 为生产镜像生成并验证 SBOM、签名和 provenance；仓库模板不自动提供 cosign、SLSA 或 KMS/HSM 集成。
- 使用最小权限 Token，启用 TLS 反代、审计日志留存和密钥轮换；不要使用弱默认 Token。
- Kubernetes 示例通过 `fsGroup` 和固定 UID/GID 处理 emptyDir 属主；使用 CSI 卷时仍需验证实际 UID/GID、SELinux 和文件系统策略。
- 外部引擎（gitleaks/semgrep）必须来自受信来源；显式启用后应限制其运行资源和网络。

## 不构成保证

LCR 的规则、外部引擎和 AI 都可能漏报或误报。PASS 只表示当前配置和扫描面内未发现达到门禁级别的发现，不构成安全审计、合规证明或“无漏洞”保证。
