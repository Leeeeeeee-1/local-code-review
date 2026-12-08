# 企业部署指南

> 面向 SRE/DevOps/安全团队。涵盖 Docker/裸机/K8s 部署、CI/CD 集成、安全加固、运维。

## 1. 前置条件

| 项 | 最低要求 |
|---|---|
| Python | 3.8+（推荐 3.9+） |
| Git | 2.20+ |
| 磁盘 | 100MB（LCR 本体）+ 代码仓库体积 |
| 内存 | 128MB（确定性层）/ 2GB+（AI 层 + 7B 模型） |
| 网络 | 确定性层零网络；生产网络建议默认拒绝出站，仅显式放行 AI/OTel/webhook/发布端点 |

## 2. Docker 部署（推荐）

```bash
# 本地构建
docker build -t lcr:latest .

# 生产构建：记录完整源码 commit，并保存生成的镜像 digest
docker build --build-arg LCR_SCANNER_SHA="$(git rev-parse HEAD)" -t lcr:latest .
docker image inspect lcr:latest --format '{{.Id}}'

# 运行（默认仅发布到宿主回环；跨主机访问必须由 TLS 反向代理终止）
docker run -d --name lcr \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --pids-limit 128 --memory 512m --cpus 1 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777 \
  -v lcr-data:/home/lcr/.lcr \
  -v /path/to/repos:/repos:ro \
  -e LCR_SERVE_TOKEN=your-secret-token \
  -p 127.0.0.1:8899:8899 \
  lcr:latest serve --port 8899 --host 0.0.0.0 --allow-insecure-http --allow-repos /repos

# 运行（单次审查）
docker run --rm -v /path/to/repo:/repo:ro -w /repo lcr:latest review --full --no-color

# docker-compose
docker-compose up -d
```

### 安全要点

- 容器以非 root 用户（lcr）运行
- 代码仓库以只读挂载（`:ro`）
- 确定性层不主动访问网络；镜像本身不强制出站隔离，需由 NetworkPolicy/防火墙实施
- Token 通过环境变量或 0600 文件传入；`--token` 兼容但会暴露在 argv
- 非回环绑定注意：`/api/dashboard` 的 License 徽章含 licensee（客户名），仅持 Token 用户可读；介意展示可部署后关闭该徽章

## 3. Kubernetes 部署

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: lcr
spec:
  replicas: 1
  selector:
    matchLabels: { app: lcr }
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        seccompProfile: { type: RuntimeDefault }
      containers:
      - name: lcr
        image: registry.example.com/lcr@sha256:<64-hex-digest>
        args: ["serve", "--port", "8899", "--host", "0.0.0.0", "--allow-insecure-http", "--allow-repos", "/repos"]
        ports: [{ containerPort: 8899 }]
        env:
        - name: LCR_SERVE_TOKEN
          valueFrom: { secretKeyRef: { name: lcr-secrets, key: token } }
        - name: LCR_HOME
          value: /home/lcr/.lcr
        volumeMounts:
        - { name: repos, mountPath: /repos, readOnly: true }
        - { name: data, mountPath: /home/lcr/.lcr }
        - { name: tmp, mountPath: /tmp }
        resources:
          requests: { cpu: 100m, memory: 128Mi }
          limits: { cpu: 500m, memory: 256Mi }
        securityContext:
          runAsNonRoot: true
          runAsUser: 10001
          runAsGroup: 10001
          readOnlyRootFilesystem: true
          allowPrivilegeEscalation: false
          capabilities: { drop: ["ALL"] }
      volumes:
      - { name: repos, hostPath: { path: /path/to/repos, type: Directory } }
      - { name: data, emptyDir: {} }
      - { name: tmp, emptyDir: { medium: Memory, sizeLimit: 64Mi } }
```

`emptyDir` 仅用于演示，Pod 重建后任务与审计数据会丢失。多副本或持久化看板应使用 RWX PVC，并确认 CSI 的 UID/GID、SELinux 与 fsGroup 行为；不要把同一数据卷同时交给多个 serve 实例。

## 4. CI/CD 集成

### GitHub Actions

分别复制 `ci/github-action.yml` 到 `.github/workflows/lcr-review.yml`、`ci/github-publish.yml` 到 `.github/workflows/lcr-publish.yml`。后者必须位于受保护默认分支。

配置 `vars.LCR_TRUSTED_REPOSITORY` 和完整 40 位 commit SHA `vars.LCR_TRUSTED_REF`。PR review/gate 不持有写 Token；默认分支的 `workflow_run` 发布器针对精确 head SHA 重新执行可信 scanner，不消费 PR 上传的报告。若可信 scanner 是私有仓库，可为受信任的发布工作流配置只读 `LCR_TRUSTED_CHECKOUT_TOKEN` secret。

GitHub 侧还必须在规则集/分支保护中要求受保护默认分支的可信 review/gate 工作流，并限制 PR 修改或仿冒该工作流。`pull_request` 工作流文件本身可能来自 PR；只有平台侧强制必需检查，才能阻止源分支删除门禁或提交同名假 job。私有可信 scanner 的 checkout 凭据也必须只对受保护工作流可用。

不要在模板中执行 `review ... || true`；该写法会发布旧报告或伪造报告。

### GitLab CI

复制 `ci/gitlab-ci.yml`，并配置固定完整 digest 的 `LCR_TRUSTED_IMAGE`。生产镜像构建时必须传入 `--build-arg LCR_SCANNER_SHA=<完整 commit SHA>`。

MR review/gate 不注入写 Token，也不在 merged-results pipeline 发布评论。评论发布必须由受保护默认分支上的独立可信工作流或外部发布器执行，不能把写 Token 放进 MR 源分支控制的 CI 配置。

GitLab 侧必须用受保护 runner 和 CI 执行策略强制可信 pipeline，并将 `LCR_TRUSTED_IMAGE` 配置为受保护 CI/CD 变量。MR 源分支通常可以修改 `.gitlab-ci.yml`；没有平台侧强制执行策略时，模板无法阻止其删除或仿冒门禁 job。

### Jenkins

```groovy
sh 'python3 tools/lcr.py review --staged --fail-on P0 --no-color'
```

## 5. AI 层启用（可选）

```bash
# 1. 安装 Ollama（https://ollama.ai）
curl -fsSL https://ollama.ai/install.sh | sh
ollama pull qwen2.5-coder:7b

# 2. 配置 LCR
lcr config set --endpoint http://127.0.0.1:11434/v1 --model qwen2.5-coder:7b

# 3. 验证
lcr doctor --ai

# 4. 使用（CI 中加 --ai --verify）
lcr review --staged --ai --verify --format json --out report.json
```

**安全**：AI 层默认仅连接私网地址；显式 `--allow-public-endpoint` 才放开公网，且会扩大代码外发面。
**模型下限**：7B（Q4_K_M）。1.5B 不可用；32B 需专用 GPU 服务器。

## 6. 监控

### 指标

| 指标 | 来源 | 告警阈值建议 |
|---|---|---|
| 评审耗时 | audit.jsonl `elapsed_sec` | P95 > 5min |
| BLOCK 率 | audit.jsonl `verdict` | BLOCK 率 > 30%（规则过于严格） |
| 误报率 | adoption.csv | 某规则误报 > 50% |
| 审计文件大小 | audit.jsonl 文件大小 | > 10MB（自动轮转） |

### 看板

```bash
lcr dashboard --out /var/www/html/lcr-board.html
```

或通过 serve API：`GET /api/dashboard`。

### OTel

```bash
lcr review --staged --otel-endpoint http://otel-collector:4318
```

## 7. 安全加固

1. **网络**：确定性层零网络；AI 层仅内网；serve 默认仅绑定 127.0.0.1，非回环访问必须经 TLS 反代
2. **文件系统**：只读 rootfs + `/tmp` 与数据卷；容器镜像用户运行
3. **密钥**：使用 Secret/密钥管理服务；`--token` 兼容但会暴露在 argv，优先 `LCR_SERVE_TOKEN` 或 0600 token 文件
4. **审计**：JSONL 仅含元数据；WORM/长期留存需由部署侧日志系统实现
5. **供应链**：基础镜像与 Actions 已固定摘要/SHA；生产仍应自行生成 SBOM、签名和 provenance
6. **沙箱**：LCR 不执行被审代码；PoC 执行应使用 Firecracker/gVisor 等独立无网络沙箱

详见 [SECURITY.md](SECURITY.md)。

## 8. 故障排查

| 症状 | 原因 | 处置 |
|---|---|---|
| review 结果 0 条 | 全部提交已入账本 | 正常（影子模式） |
| AI 层超时 | 模型加载慢/推理慢 | 增大 timeout；用 7B |
| serve 401 | Token 错误 | 检查 X-LCR-Token 头 |
| serve 白名单 400 | 仓库路径不在 --allow-repos | 添加到白名单或确认路径 |
| bench F1 下降 | 规则变更 | 对比 gold.json 差异；回退规则 |

## 9. 升级

```bash
# 1. 备份
cp ~/.lcr/audit.jsonl ~/.lcr/audit.jsonl.bak
# 2. 用安装器原子替换（拒绝覆盖符号链接）
LCR_INSTALL_DIR="$HOME/.local/bin" bash new/install.sh
# 3. 验证
lcr selftest --no-color
# 4. 确认规则版本
lcr rules --format json | jq '.total'
```

## 10. SLA 模板

| 事件 | 响应时间 | 解决时间 |
|---|---|---|
| 安全漏洞 | 4 小时 | 72 小时 |
| 功能缺陷 | 8 小时 | 5 个工作日 |
| 性能退化 | 24 小时 | 下个版本 |
| 一般咨询 | 48 小时 | — |
