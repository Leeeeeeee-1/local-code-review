#!/usr/bin/env bash
# LCR AI 增量评测（一键脚本）
# 在本机已有本地模型（Ollama / vLLM / LM Studio）时，跑金标 fixture 的 AI 增量评测：
#   确定性层结果 → AI 增量发现（新覆盖金标 / 重复 / 误报）→ 两阶段复核效果 → 联合 Recall
#
# 用法：
#   bash scripts/eval-ai.sh                          # 默认 Ollama http://127.0.0.1:11434/v1
#   bash scripts/eval-ai.sh -e http://127.0.0.1:8080/v1 -m qwen2.5-coder-7b -k ollama
#
# 前置：模型服务已启动；脚本只允许内网/本地端点（与 lcr 一致，公网会被拒绝）。
# 注意：给模型足够的上下文窗口（Ollama 建议 Modelfile 设 PARAMETER num_ctx 16384）。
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
[ -n "$MODEL" ] || MODEL="$(basename "$ENDPOINT")-default"

LCR() { python3 "$HERE/lcr.py" "$@"; }

echo "── 1/4 配置端点（${ENDPOINT} / ${MODEL}）──"
if [ -n "$APIKEY" ]; then
  LCR config set --endpoint "$ENDPOINT" --model "$MODEL" --api-key "$APIKEY" --timeout 900 >/dev/null
else
  LCR config set --endpoint "$ENDPOINT" --model "$MODEL" --timeout 900 >/dev/null
fi

echo "── 2/4 doctor --ai ──"
LCR doctor --ai --no-color || true

echo "── 3/4 bench --ai --verify（这步最慢，取决于模型速度）──"
LCR bench --fixture "$FIXTURE" --ai --verify \
  --max-files "$MAXFILES" --max-total-chars "$MAXCHARS" \
  --format json --out "$HERE/eval-ai-report.json"

echo "── 4/4 结果摘要 ──"
python3 - "$HERE/eval-ai-report.json" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))
d = {k: r[k] for k in ("precision", "recall", "f1", "reported", "gold", "false_positives")}
print("确定性层:", json.dumps(d, ensure_ascii=False))
ai = r.get("ai", {})
print("AI 增量  :", json.dumps({k: ai.get(k) for k in
      ("enabled", "reported", "new_gold_covered", "duplicates", "false_positives")},
      ensure_ascii=False))
if ai.get("new_gold_detail"):
    for g in ai["new_gold_detail"]:
        print(f"  新覆盖: {g.get('file')}:{g.get('line')} {g.get('rule')} {g.get('note','')}")
print("联合 Recall:", r.get("combined_recall"))
print("完整数据:", sys.argv[1])
EOF

LCR config clear >/dev/null 2>&1 || true
echo "完成。（配置已清除；如需保留请自行 lcr config set）"
