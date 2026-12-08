#!/usr/bin/env bash
# LCR 影子模式套件（M6 运维化）
# 用法：
#   bash scripts/shadow.sh start <repo>              # 开始影子模式：全库基线 + 账本
#   bash scripts/shadow.sh weekly <repo> [标签]      # 每周增量：只报新增（baseline 抑制）
#   bash shadow.sh report <repo>                     # 汇总 .lcr-shadow/summary.jsonl → markdown
#   bash shadow.sh tune-apply <repo>                 # 将 tune-overrides.json 合并进 .lcr.json
# 产出目录：<repo>/.lcr-shadow/（建议加入仓库 .gitignore 或自行归档）
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
MODE="${1:-}"; REPO="${2:-}"
[ -n "$MODE" ] && [ -n "$REPO" ] || { grep '^#' "$0" | head -8; exit 1; }
# git worktree/submodule 的 .git 是文件而非目录：按工作树判定
git -C "$REPO" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
  || { echo "错误：$REPO 不是 git 工作树"; exit 1; }
SHADOW="$REPO/.lcr-shadow"; mkdir -p "$SHADOW"
LCR_PY="${LCR_PY:-python3}"

run_review() {  # $1=额外参数
  # --trust-project-config：影子模式对本机自用仓库，tune-apply 写入的
  # severity_overrides 需要项目配置生效（v1.19 起默认不信任被审仓库配置）
  (cd "$REPO" && $LCR_PY "$HERE/lcr.py" review "$@" --trust-project-config --format json --no-color)
}

case "$MODE" in
  start)
    echo "── 影子模式开始：$(date +%F) ──"
    run_review --full --update-baseline --ledger "$SHADOW/ledger.json" \
      --out "$SHADOW/baseline.json" || true
    python3 - "$SHADOW/baseline.json" "$SHADOW/meta.json" <<'EOF'
import json, sys, datetime
rep = json.load(open(sys.argv[1], encoding="utf-8"))
meta = {"start_date": datetime.date.today().isoformat(),
        "baseline_findings": rep["summary"]["findings_total"]}
json.dump(meta, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("基线：", json.dumps(meta, ensure_ascii=False))
EOF
    echo "提示：请把 $REPO/.lcr-baseline.json 纳入备份；两周内每周执行 weekly。"
    ;;
  weekly)
    LABEL="${3:-$(date +%F)}"
    run_review --full --baseline "$REPO/.lcr-baseline.json" \
      --ledger "$SHADOW/ledger.json" \
      --out "$SHADOW/week-$LABEL.json" || true
    python3 - "$SHADOW/week-$LABEL.json" "$SHADOW/summary.jsonl" "$LABEL" <<'EOF'
import json, sys, datetime
rep = json.load(open(sys.argv[1], encoding="utf-8"))
row = {"week": sys.argv[3], "ts": rep.get("generated_at"),
       "verdict": rep["summary"]["verdict"],
       "new_findings": rep["summary"]["findings_total"],
       "P0": rep["summary"]["counts"]["P0"], "P1": rep["summary"]["counts"]["P1"],
       "P2": rep["summary"]["counts"]["P2"], "P3": rep["summary"]["counts"]["P3"]}
open(sys.argv[2], "a", encoding="utf-8").write(json.dumps(row, ensure_ascii=False) + "\n")
import shutil
shutil.copyfile(sys.argv[1], sys.argv[2].replace("summary.jsonl", "week-latest.json"))
print("本周新增（基线外）：", json.dumps(row, ensure_ascii=False))
print("→ 请人工标注每条发现的采纳/误报（写入 .lcr-shadow/adoption.csv：week,file,line,rule,decision）")
EOF
    ;;
  report)
    python3 - "$SHADOW/summary.jsonl" <<'EOF'
import json, sys
try:
    rows = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
except FileNotFoundError:
    print("尚无 weekly 数据"); raise SystemExit
print("| 周 | 结论 | 新增 | P0 | P1 | P2 | P3 |")
print("|---|---|---:|---:|---:|---:|---:|")
for r in rows:
    print(f"| {r['week']} | {r['verdict']} | {r['new_findings']} | {r['P0']} | {r['P1']} | {r['P2']} | {r['P3']} |")
print("\n（采纳率统计请结合 adoption.csv：采纳/(采纳+误报)，或运行：bash scripts/shadow.sh adoption <repo>）")
EOF
    ;;
  tune)
    CSV="${3:-$REPO/.lcr-shadow/adoption.csv}"
    REPORT="${4:-$SHADOW/week-latest.json}"
    [ -f "$CSV" ] || { echo "尚无 adoption.csv，先标注 weekly 发现"; exit 1; }
    python3 - "$CSV" "$REPORT" <<'EOF'
import csv, sys, json, os
stats = {}
for r in csv.DictReader(open(sys.argv[1], encoding="utf-8")):
    rule = (r.get("rule") or "").strip()
    d = (r.get("decision") or "").strip().lower()
    if not rule or d not in ("accepted", "false_positive"):
        continue
    s = stats.setdefault(rule, {"accepted": 0, "false_positive": 0})
    s[d] += 1
rep = {}
rp = sys.argv[2]
if rp and os.path.exists(rp):
    try:
        rep = json.load(open(rp, encoding="utf-8"))
    except Exception:
        rep = {}
sev = {f.get("rule"): f.get("severity") for f in rep.get("findings", []) if f.get("rule")}
order = ["P0", "P1", "P2", "P3"]
overrides = {}
print("## 调优建议（低采纳规则）\n")
bad = []
for rule, s in sorted(stats.items(), key=lambda kv: kv[1]["false_positive"] - kv[1]["accepted"], reverse=False):
    fp, ac = s["false_positive"], s["accepted"]
    if fp <= ac:
        continue
    cur = sev.get(rule) or "P2"
    i = order.index(cur) if cur in order else 2
    tgt = order[min(i + 1, 3)]
    if tgt != cur:
        overrides[rule] = tgt
    bad.append(f"- `{rule}` 采纳 {ac} / 误报 {fp}（当前 {cur}）→ 建议降级至 {tgt}")
print("\n".join(bad) if bad else "- 无误报占优规则，保持现状")
if overrides:
    print("\n将以下片段粘入仓库 .lcr.json 即生效：")
    print("```json")
    print(json.dumps({"severity_overrides": overrides}, ensure_ascii=False, indent=2))
    print("```")
    json.dump({"severity_overrides": overrides}, open(os.path.join(os.path.dirname(sys.argv[1]), "tune-overrides.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print("（已同步写出 tune-overrides.json）")
EOF
    ;;
  tune-apply)
    OV="$REPO/.lcr-shadow/tune-overrides.json"
    CFG="$REPO/.lcr.json"
    [ -f "$OV" ] || { echo "错误：$OV 不存在（先运行 tune）"; exit 1; }
    python3 - "$OV" "$CFG" <<'EOF'
import json, sys
ov = json.load(open(sys.argv[1], encoding="utf-8")).get("severity_overrides", {})
try:
    cfg = json.load(open(sys.argv[2], encoding="utf-8"))
except FileNotFoundError:
    cfg = {}
cfg.setdefault("severity_overrides", {}).update(ov)
json.dump(cfg, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("已合并 severity_overrides →", sys.argv[2], ":", json.dumps(ov, ensure_ascii=False))
EOF
    echo "下轮 review 自动应用；如需回滚删除 $CFG 中对应键即可。"
    ;;
  adoption)
    CSV="${3:-$REPO/.lcr-shadow/adoption.csv}"
    if [ ! -f "$CSV" ]; then
      echo "week,file,line,rule,decision" > "$CSV"
      echo "已创建标注模板：$CSV（decision 取值：accepted / false_positive）"
      echo "请将每周报告中的发现逐条标注后重新运行 adoption。"
      exit 0
    fi
    python3 - "$CSV" <<'EOF'
import csv, sys, collections
rows = [r for r in csv.DictReader(open(sys.argv[1], encoding="utf-8")) if (r.get("rule") or "").strip()]
stats = collections.defaultdict(lambda: {"accepted": 0, "false_positive": 0})
for r in rows:
    d = (r.get("decision") or "").strip().lower()
    if d in ("accepted", "false_positive"):
        stats[(r.get("rule") or "?").strip()][d] += 1
total_a = total_f = 0
print("| 规则 | 采纳 | 误报 | 采纳率 |")
print("|---|---:|---:|---:|")
for rule, s in sorted(stats.items(), key=lambda kv: -(kv[1]["accepted"] + kv[1]["false_positive"])):
    a, fp = s["accepted"], s["false_positive"]
    total_a += a; total_f += fp
    rate = f"{a/(a+fp):.0%}" if (a + fp) else "-"
    print(f"| {rule} | {a} | {fp} | {rate} |")
if total_a + total_f:
    print(f"\n**整体采纳率：{total_a/(total_a+total_f):.0%}**（{total_a}/{total_a+total_f}）")
    low = [k for k, s in stats.items() if s["accepted"] < s["false_positive"]]   # 0 采纳/N 误报也入队
    if low:
        print("\n→ 误报占优规则（进入调优队列）：", ", ".join(sorted(low)))
else:
    print("\n暂无有效标注")
EOF
    ;;
  *) echo "未知模式：$MODE"; exit 1 ;;
esac
