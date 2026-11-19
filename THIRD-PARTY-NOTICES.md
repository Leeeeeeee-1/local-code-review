# 第三方组件与许可声明（THIRD-PARTY NOTICES）

> 本文件披露 LCR 使用的第三方组件及其许可证。LCR **不修改任何第三方组件源码**，
> 一律以**独立子进程**或**标准库/可选依赖**方式调用。
> 版本基准：2026-11-18（v0.9.0）。

## 一、核心运行时（LCR 自有代码）

| 组件 | 许可证 | 说明 |
|---|---|---|
| lcr.py | 由产品许可证决定（见 LICENSE-CHOICE.md） | 单文件零依赖（仅 Python 3.8+ 标准库） |

## 二、可选外部引擎（独立子进程调用，未安装时功能自动降级）

| 组件 | 版本基准 | 许可证 | 调用方式 | 商用备注 |
|---|---|---|---|---|
| gitleaks | 8.30.1 | MIT | 独立子进程（`--gitleaks`） | 无限制 |
| semgrep | 1.99.0 | **LGPL-2.1**（core 二进制随 wheel 分发） | 独立子进程（`--semgrep-config`） | 未修改、可替换、独立进程——LGPL 边界内；法务备忘见 legal/LGPL-compliance-memo.md（许可全文随包：licenses/LGPL-2.1.txt；上游：https://github.com/semgrep/semgrep） |
| trivy | 0.76.2（评估） | Apache-2.0 | 计划中（P2） | checks 包离线分发方案确定后启用 |

## 三、可选 Python 依赖（AST 精准层，未安装时自动回退 regex）

| 组件 | 版本基准 | 许可证 |
|---|---|---|
| tree-sitter | 0.23.2 | MIT |
| tree-sitter-python | 0.23.6 | MIT |
| tree-sitter-javascript / go / java | 0.23.x | MIT |

## 四、本地 AI 运行时（用户自选，LCR 仅通过 OpenAI 兼容 HTTP 接口调用）

| 组件 | 许可证 | 备注 |
|---|---|---|
| Ollama | MIT | 运行时；权重文件许可证随模型 |
| Qwen2.5-Coder（GolDenGate 权重） | 部分尺寸 Apache-2.0、部分为 Qwen 自有许可 | **逐尺寸核对**，商用部署前确认 |
| 任意 OpenAI 兼容服务（vLLM 等） | 随部署方 | 仅限内网/本地端点（LCR 强制） |

## 五、随附工具链（开发/测试环境，不分发）

| 组件 | 许可证 |
|---|---|
| Python（解释器） | PSF-2.0 |
| OpenSSL / LibreSSL（license 验签） | Apache-2.0 / BSD 风格 |

## 六、许可全文随包

| 许可证 | 随包路径 |
|---|---|
| LGPL-2.1（semgrep） | licenses/LGPL-2.1.txt |
| Apache-2.0（LCR 本体） | LICENSE |

## 七、声明

- 上述组件均**未被 LCR 修改**；引擎类组件以独立进程运行，其崩溃/升级不影响 LCR 主进程稳定性。
- 各组件归其原作者所有；本文件仅作合规披露。
- 如发现遗漏或错误披露，请联系供应商修正。
