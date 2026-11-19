# 许可证选择说明（LICENSE CHOICE）

> 本包**当前未附带开源许可证文本**＝默认保留所有权利（All Rights Reserved）。
> 商业化前需在以下两个方案中择一并落入 LICENSE 文件。本文件给出对比与建议。

## 方案 A：Open-Core（推荐）

- **核心引擎开源**：lcr.py 确定性层 + CLI 以 **Apache-2.0** 发布（获取文本：https://www.apache.org/licenses/LICENSE-2.0.txt）；
- **商业增强闭源**：License 校验、企业配置/审计/支持、AI 增强规则集等以商业许可发布；
- 兼容性核查：Apache-2.0 与已集成引擎（MIT 的 gitleaks/tree-sitter、LGPL-2.1 子进程调用的 semgrep）**均兼容**；
- 优点：获客（开源引流）、社区规则贡献、生态位清晰；风险：竞品可 fork 核心（靠商业层与服务壁垒抵御）。

## 方案 B：纯商业专有

- 全部保留所有权利，客户仅获授权使用；
- 与引擎兼容性不变（分发时附 THIRD-PARTY-NOTICES.md 即可）；
- 优点：无开源暴露；缺点：获客成本高，需更强的销售/支持体系。

## 决策输入

| 维度 | 方案 A Open-Core | 方案 B 纯商业 |
|---|---|---|
| 获客 | 快（GitHub 引流 + bench 公开数据背书） | 慢 |
| 竞争壁垒 | 商业层（license/审计/服务/企业规则库） | 全产品 |
| "代码不出网"故事 | 更可信（核心可审计） | 依赖承诺与 attestation |
| 法务成本 | 低（Apache-2.0 标准文本） | 需起草 EULA |

## 无论哪种方案都必须做的事

1. 落定 LICENSE 文本并替换本文件；
2. 保留 THIRD-PARTY-NOTICES.md 随包分发；
3. semgrep LGPL 合规确认留痕（独立子进程、未修改）；
4. 模型权重许可逐尺寸核对（Qwen 系列混合许可）；
5. 输出免责声明：LCR 输出为**辅助评审意见**，不构成安全审计/合规证明。
