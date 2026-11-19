# LGPL-2.1 合规备忘（semgrep 集成）

> 结论先行：LCR 对 semgrep 的集成方式（**独立子进程调用、未修改二进制、以命令行接口交互**）在 LGPL-2.1 的动态使用边界内，商业分发风险低；正式商用前由法务按本备忘签批一次即可。

## 一、事实清单

| 项 | 内容 |
|---|---|
| 组件 | semgrep 1.99.0（含 semgrep-core OCaml 二进制，随 PyPI wheel 分发） |
| 许可证 | LGPL-2.1（core）；外围 CLI 为 LGPL-2.1 |
| LCR 调用方式 | `subprocess` 独立进程执行 `semgrep scan --config <本地规则> --json <目标>` |
| 修改情况 | **零修改**（未 fork、未打补丁、未静态链接） |
| 数据交换 | 仅命令行参数与 stdout JSON（规则文件由用户提供） |
| 替换自由 | 用户可随时更换/移除 semgrep，LCR 功能自动降级（符合 LGPL"可替换"精神） |
| 许可文本分发 | THIRD-PARTY-NOTICES.md 已披露；**需随分发包附 LGPL-2.1 文本全文**（https://www.gnu.org/licenses/old-licenses/lgpl-2.1.txt） |

## 二、LGPL 义务对照

| LGPL-2.1 要求 | LCR 做法 | 状态 |
|---|---|---|
| 允许用户替换该库 | 子进程调用，用户可换任意 semgrep 版本或移除 | ✅ |
| 不将库代码并入自有产品 | 无链接、无嵌入，仅进程隔离 | ✅ |
| 提供库的许可信息与来源 | NOTICES 披露 + 附许可文本（待补全文） | ⚠️ 待办 1 |
| 修改需开源（仅对库本身的修改） | 未修改 | ✅ |

## 三、待办（分发前）

1. 随分发包附带 `licenses/LGPL-2.1.txt` 全文；
2. NOTICES 中补充 semgrep 上游地址（https://github.com/semgrep/semgrep）；
3. 法务签批本备忘（签字/邮件确认留痕）。

## 四、风险评级

**低**。唯一需要留意的边界是"组合作品"认定——进程隔离 + 参数化调用 + 数据经 JSON 接口交换，业界（包括大量商业产品调用 GPL/LGPL CLI 工具的实践）普遍认定为不构成衍生作品。
