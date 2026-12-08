#!/usr/bin/env bash
# LCR AI 增量评测（一键脚本）
# 在本机已有本地模型（Ollama / vLLM / LM Studio）时，跑金标 fixture 的 AI 增量评测：
#   确定性层结果 → AI 增量发现（新覆盖金标 / 重复 / 误报）→ 两阶段复核效果 → 联合 Recall
#
# 用法：
#   bash scripts/eval-ai.sh -m qwen2.5-coder-7b      # 默认 Ollama http://127.0.0.1:11434/v1
#   bash scripts/eval-ai.sh -e http://127.0.0.1:8080/v1 -m qwen2.5-coder-7b -k ollama
#
# 前置：模型服务已启动；脚本只允许内网/本地端点（与 lcr 一致，公网会被拒绝）。
# 注意：给模型足够的上下文窗口（Ollama 建议 Modelfile 设 PARAMETER num_ctx 16384）。
# 隔离：全部写入临时 LCR_HOME，绝不触碰用户全局配置（~/.lcr/config.json）。
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
ENDPOINT="http://127.0.0.1:11434/v1"
MODEL=""
APIKEY=""
FIXTURE="$HERE/bench/fixture"
MAXFILES=10
MAXCHARS=20000

while getopts "e:m:k:f:h" opt; do
  case $opt in
    e) ENDPOINT="$OPTARG" ;;
    m) MODEL="$OPTARG" ;;
    k) APIKEY="$OPTARG" ;;
    f) FIXTURE="$OPTARG" ;;
    h) grep '^#' "$0" | head -14; exit 0 ;;
    *) exit 1 ;;
  esac
done
# 模型名必填：默认拼接名会让 doctor/bench 静默跑错对象，评测结果失真
[ -n "$MODEL" ] || { echo "错误：必须用 -m 指定模型名（如 -m qwen2.5-coder:7b）"; exit 1; }

# 配置隔离：临时 LCR_HOME，退出时清理（用户全局配置不受影响、不被清除）
WORK="$(mktemp -d /tmp/lcr-eval-ai.XXXXXX)"
LCR_HOME="$WORK/home"
mkdir -p "$LCR_HOME"
export LCR_HOME
trap 'rm -rf "$WORK"' EXIT

LCR() { python3 "$HERE/lcr.py" "$@"; }

echo "── 1/4 配置端点（${ENDPOINT} / ${MODEL}，隔离 LCR_HOME）──"
if [ -n "$APIKEY" ]; then
  LCR config set --endpoint "$ENDPOINT" --model "$MODEL" --api-key "$APIKEY" --timeout 900 >/dev/null
else
  LCR config set --endpoint "$ENDPOINT" --model "$MODEL" --timeout 900 >/dev/null
fi

echo "── 2/4 doctor --ai ──"
LCR doctor --ai --no-color

echo "── 3/4 bench --ai --verify（这步最慢，取决于模型速度）──"
LCR bench --fixture "$FIXTURE" --ai --verify \
  --max-files "$MAXFILES" --max-total-chars "$MAXCHARS" \
  --format json --out "$WORK/eval-ai-report.json"

echo "── 4/4 结果摘要 ──"
python3 - "$WORK/eval-ai-report.json" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))
d = {k: r[k] for k in ("precision", "recall", "f1", "reported", "gold", "false_positives")}
print("确定性层:", json.dumps(d, ensure_ascii=False))
ai = r.get("ai", {})
if ai.get("error"):
    print("AI 层错误:", ai["error"])
    sys.exit(1)
if not ai.get("used"):
    print("AI 层未实际运行（used=False）——评测无效，请检查端点/模型")
    sys.exit(1)
print("AI 增量  :", json.dumps({k: ai.get(k) for k in
      ("enabled", "reported", "new_gold_covered", "duplicates", "false_positives")},
      ensure_ascii=False))
if ai.get("new_gold_detail"):
    for g in ai["new_gold_detail"]:
        print(f"  新覆盖: {g.get('file')}:{g.get('line')} {g.get('rule')} {g.get('note','')}")
print("联合 Recall:", r.get("combined_recall"))
print("完整数据:", sys.argv[1])
EOF
cp "$WORK/eval-ai-report.json" "$HERE/eval-ai-report.json" 2>/dev/null || true
echo "完成。（评测在隔离 LCR_HOME 中进行，全局配置未受影响）"
