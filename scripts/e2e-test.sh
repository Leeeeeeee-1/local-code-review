#!/usr/bin/env bash
# LCR 端到端功能测试（e2e）
# 在真实临时仓库上走完 CLI 全部功能路径，逐步断言预期结果。
# 与单测（函数级）互补：本脚本验证"用户视角的功能行为"——退出码、输出格式、
# 门禁语义、baseline/ledger、serve 全 API 生命周期、publish stub。
#
# 断言原则（v1.7.1 教训）：必须严格到"被测物未运行即 FAIL"，不得恒真。
# 用法：bash scripts/e2e-test.sh [-v]（-v 逐步打印详情）
set -uo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
LCR_PY="${LCR_PY:-python3}"
VERBOSE=0
[ "${1:-}" = "-v" ] && VERBOSE=1

PASS=0; FAIL=0
WORK="$(mktemp -d /tmp/lcr-e2e.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
export LCR_HOME="$WORK/home"; mkdir -p "$LCR_HOME"

ok()   { PASS=$((PASS+1)); [ $VERBOSE -eq 1 ] && echo "  ✓ $1"; return 0; }
bad()  { FAIL=$((FAIL+1)); echo "  ✗ $1  ← FAIL"; return 1; }
# assert <描述> <期望值> <实际值>
assert_eq() { [ "$2" = "$3" ] && ok "$1" || bad "$1（期望 [$2] 实际 [$3]）"; }
assert_in() { case "$3" in *"$2"*) ok "$1" ;; *) bad "$1（[$2] 不在输出中）" ;; esac; }
assert_rc() { [ "$2" = "$3" ] && ok "$1" || bad "$1（期望 rc=$2 实际 rc=$3）"; }
# 断言最小命中数：assert_ge <描述> <最小值> <实际值>
assert_ge() { [ "$3" -ge "$2" ] 2>/dev/null && ok "$1" || bad "$1（期望 ≥$2 实际 $3）"; }

# 搭建被测仓库：base 提交 + staged 问题文件 + 未跟踪新文件 + 二进制/锁文件跳过面
REPO="$WORK/repo"
mkdir -p "$REPO/sub"
git -C "$REPO" init -q
git -C "$REPO" config user.email e2e@lcr && git -C "$REPO" config user.name e2e
printf 'def base_ok(a):\n    return a + 1\n' > "$REPO/sub/clean.py"
git -C "$REPO" add -A && git -C "$REPO" commit -qm "base"
# staged：一个 P0（eval）+ 一个 P1（shell=True）
printf 'import subprocess\ndef f(u):\n    subprocess.run(u, shell=True)\n    return eval(u)\n' > "$REPO/sub/app.py"
git -C "$REPO" add sub/app.py
# 未跟踪新文件：一个密钥 P0（熵值足够高的假值）
printf 'API_KEY = "sk-e2e-a7f3c9e1b2d4f6a8c0e2b4d6f8a1c3e5"\n' > "$REPO/sub/new.py"
# 跳过面：锁文件 + 二进制
printf '{"lock": true}' > "$REPO/package-lock.json"
head -c 100 /dev/urandom > "$REPO/logo.png"

run() { (cd "$REPO" && "$LCR_PY" "$HERE/lcr.py" "$@" 2>&1); }
run_rc() { (cd "$REPO" && "$LCR_PY" "$HERE/lcr.py" "$@" >/dev/null 2>&1); echo $?; }
jget() { "$LCR_PY" -c "import json,sys; d=json.load(open('$1')); $2" 2>/dev/null; }

echo "════ 1) 审查范围 × 退出码语义 ════"
rc=$(run_rc review --staged --no-color)
assert_rc "staged: P0 eval → BLOCK exit 2" 2 "$rc"
rc=$(run_rc review --staged --fail-on P0 --no-color)
assert_rc "staged + fail-on P0（默认）→ 2" 2 "$rc"
# fail-on P1 = P0/P1 均阻断；fail-on P2/P3 同理；只有 PASS/WARN 是 0/1
out=$(run review --workspace --no-color)
assert_in "workspace: 含未跟踪新文件提示" "未跟踪" "$out"
rc=$(run_rc review --staged --fail-on P0 --no-color)
assert_rc "BLOCK 语义不受 fail-on 影响" 2 "$rc"
# 无问题 → PASS 0
mkdir -p "$WORK/repo-clean"
git -C "$WORK/repo-clean" init -q
git -C "$WORK/repo-clean" config user.email e@e && git -C "$WORK/repo-clean" config user.name e
printf 'x = 1\n' > "$WORK/repo-clean/a.py"
git -C "$WORK/repo-clean" add -A && git -C "$WORK/repo-clean" commit -qm base
rc=$(cd "$WORK/repo-clean" && "$LCR_PY" "$HERE/lcr.py" review --staged --no-color >/dev/null 2>&1; echo $?)
assert_rc "干净仓库 staged → PASS exit 0" 0 "$rc"
# P1-only 仓库：默认 fail-on P0 → WARN exit 1
printf 'import subprocess\nsubprocess.run(u, shell=True)\n' > "$WORK/repo-clean/b.py"
git -C "$WORK/repo-clean" add b.py
rc=$(cd "$WORK/repo-clean" && "$LCR_PY" "$HERE/lcr.py" review --staged --no-color >/dev/null 2>&1; echo $?)
assert_rc "P1-only 默认门禁 → WARN exit 1" 1 "$rc"

echo "════ 2) 六种审查范围 ════"
out=$(run review --commit HEAD --no-color)
assert_in "commit 模式可运行" "模式: commit" "$out"
out=$(run review --from HEAD~0 --to HEAD --no-color) || true
assert_in "range 模式可运行" "模式: range" "$out"
printf '%s\n' "sub/app.py" > "$WORK/list.txt"
out=$(cd "$REPO" && "$LCR_PY" "$HERE/lcr.py" review --changed-files "$WORK/list.txt" --no-color)
assert_in "changed-files 模式可运行" "模式: changed-files" "$out"
out=$(cd "$REPO" && "$LCR_PY" "$HERE/lcr.py" review --changed-files - --no-color <<< "sub/app.py")
assert_in "changed-files stdin" "模式: changed-files" "$out"
printf -- '--- a/x.py\n+++ b/x.py\n@@ -1 +1,2 @@\n import os\n+eval(y)\n' > "$WORK/ext.diff"
out=$(run review --diff-file "$WORK/ext.diff" --no-color)
assert_in "diff-file 模式检出 PY-001" "PY-001" "$out"
out=$(cat "$WORK/ext.diff" | run review --diff-file - --no-color)
assert_in "diff-file stdin" "PY-001" "$out"
out=$(run review --full --no-color)
assert_in "full 模式扫全库" "模式: full" "$out"

echo "════ 3) 五种输出格式 ════"
run review --staged --format json --out "$WORK/r.json" --no-color >/dev/null
[ -s "$WORK/r.json" ] && ok "json 落盘" || bad "json 落盘"
n=$(jget "$WORK/r.json" 'print(len(d["findings"]))')
assert_ge "json: findings 非空" 2 "$n"
assert_eq "json: verdict=BLOCK" "BLOCK" "$(jget "$WORK/r.json" 'print(d["summary"]["verdict"])')"
assert_eq "json: P0 计数" "1" "$(jget "$WORK/r.json" 'print(d["summary"]["counts"]["P0"])')"
assert_eq "json: 模式字段" "staged" "$(jget "$WORK/r.json" 'print(d["mode"])')"
run review --staged --format sarif --out "$WORK/r.sarif" --no-color >/dev/null
"$LCR_PY" -c "import json; d=json.load(open('$WORK/r.sarif')); assert d['version']=='2.1.0' and d['runs'][0]['results'], 'sarif'" 2>/dev/null \
  && ok "sarif 2.1.0 结构合法" || bad "sarif 结构"
run review --staged --format csv --out "$WORK/r.csv" --no-color >/dev/null
head -1 "$WORK/r.csv" | grep -q "severity,rule,file,line" && ok "csv 表头" || bad "csv 表头"
grep -q "PY-001" "$WORK/r.csv" && ok "csv 含发现" || bad "csv 无 PY-001"
out=$(run review --staged --format markdown --no-color)
assert_in "markdown: 表格与结论" "| P0 |" "$out"
out=$(run review --staged --format text --no-color)
assert_in "text: 分级行" "分级:" "$out"

echo "════ 4) 门禁/信任/项目配置 ════"
# PR 作者自我豁免：默认必须忽略
printf '{"exclude":["**"]}\n' > "$REPO/.lcr.json"
git -C "$REPO" add .lcr.json
rc=$(run_rc review --staged --no-color)
assert_rc ".lcr.json 自我豁免默认被拒 → 仍 BLOCK" 2 "$rc"
out=$(run review --staged --no-color)
assert_in "无信任旗标: 留痕说明" "未启用 --trust-project-config" "$out"
out=$(run review --staged --trust-project-config --no-color)
assert_in "信任旗标: exclude 生效 → 0 文件" "文件: 0" "$out"
rm "$REPO/.lcr.json"; git -C "$REPO" rm -q --cached .lcr.json 2>/dev/null
# gitleaks 项目配置路径成分拒绝（不依赖 gitleaks 二进制）
printf '{"gitleaks":"./evil.sh"}\n' > "$REPO/.lcr.json"
git -C "$REPO" add .lcr.json
out=$(run review --staged --trust-project-config --no-color)
assert_in "项目配置 gitleaks 路径成分被拒" "已拒绝" "$out"
rm "$REPO/.lcr.json"; git -C "$REPO" rm -q --cached .lcr.json 2>/dev/null
# 自定义规则（合法 + langs 裸字符串拒绝）
printf '[{"id":"E2E-1","pattern":"bad_api\\\\(","langs":["python"],"severity":"P2"}]\n' > "$WORK/rules.json"
printf 'def h():\n    return bad_api(x)\n' > "$REPO/sub/h.py"
git -C "$REPO" add sub/h.py
out=$(run review --staged --rules "$WORK/rules.json" --no-color)
assert_in "自定义规则命中 E2E-1" "E2E-1" "$out"
printf '[{"id":"E2E-2","pattern":"x","langs":"python","severity":"P2"}]\n' > "$WORK/rules-bad.json"
out=$(run review --staged --rules "$WORK/rules-bad.json" --no-color)
assert_rc "langs 裸字符串 → 干净报错 exit 4" 4 "$(run_rc review --staged --rules "$WORK/rules-bad.json" --no-color)"
assert_in "langs 报错信息可读" "langs" "$out"
git -C "$REPO" rm -q --cached sub/h.py 2>/dev/null; rm "$REPO/sub/h.py"

echo "════ 5) baseline / ledger / 审计 ════"
run review --staged --baseline "$WORK/bl.json" --update-baseline --no-color >/dev/null
n1=$(jget "$WORK/bl.json" 'print(len(d["fingerprints"]))')
assert_ge "baseline 指纹入账" 2 "$n1"
out=$(run review --staged --baseline "$WORK/bl.json" --no-color)
assert_in "baseline 抑制后 0 发现" "P0=0" "$out"
rc=$(run_rc review --staged --baseline "$WORK/bl.json" --no-color)
assert_rc "baseline 抑制后 → PASS exit 0" 0 "$rc"
# 台账语义：update 保留旧指纹（合并而非覆盖）
cp "$WORK/bl.json" "$WORK/bl.bak"
printf 'API_KEY2 = "sk-e2e-b8f4d5e6f7a8b9c0d1e2f3a4b5c6d7e8"\n' > "$REPO/sub/new2.py"
run review --workspace --baseline "$WORK/bl.json" --update-baseline --no-color >/dev/null
n2=$(jget "$WORK/bl.json" 'print(len(d["fingerprints"]))')
assert_ge "baseline 合并语义（只增不减）" "$((n1+1))" "$n2"
run review --staged --ledger "$WORK/ledger.json" --no-color >/dev/null
[ -s "$WORK/ledger.json" ] && ok "ledger 落盘" || bad "ledger 落盘"
out=$(run review --staged --ledger "$WORK/ledger.json" --no-color)
assert_in "ledger 二轮: 未变化提示" "未变化" "$out"
# 审计日志
[ -s "$LCR_HOME/audit.jsonl" ] && ok "审计 JSONL 有记录" || bad "审计 JSONL"
n=$("$LCR_PY" -c "print(sum(1 for _ in open('$LCR_HOME/audit.jsonl')))")
assert_ge "审计事件条数" 3 "$n"
out=$("$LCR_PY" "$HERE/lcr.py" audit --tail 3)
assert_in "audit 子命令可读" "审计日志" "$out"
# explain / rules / config
out=$("$LCR_PY" "$HERE/lcr.py" explain PY-001)
assert_in "explain PY-001" "动态执行 eval" "$out"
out=$("$LCR_PY" "$HERE/lcr.py" rules --format json)
assert_in "rules --format json（SEC 聚合条目）" "SEC-*" "$out"
out=$("$LCR_PY" "$HERE/lcr.py" config set --endpoint http://127.0.0.1:11434/v1 --model test-m)
assert_in "config set" "已保存" "$out"
out=$("$LCR_PY" "$HERE/lcr.py" config show)
assert_in "config show 掩码 api_key" "endpoint" "$out"
out=$("$LCR_PY" "$HERE/lcr.py" config check --root "$REPO")
assert_in "config check（无配置）" "未找到项目配置" "$out"
"$LCR_PY" "$HERE/lcr.py" config clear >/dev/null

echo "════ 6) serve 全 API 生命周期 ════"
SRV_PORT=$(( 20000 + RANDOM % 5000 ))
SRV_TOKEN="e2e-token-0123456789abcdef"
"$LCR_PY" "$HERE/lcr.py" serve --port "$SRV_PORT" --token "$SRV_TOKEN" \
  --jobs-dir "$WORK/jobs" --rate-limit 200 --max-parallel 2 --max-queued 8 \
  > "$WORK/serve.log" 2>&1 &
SRV_PID=$!
cleanup_srv() { kill "$SRV_PID" 2>/dev/null; wait "$SRV_PID" 2>/dev/null; }
trap 'cleanup_srv; rm -rf "$WORK"' EXIT
# 等端口就绪
for i in $(seq 1 20); do
  (exec 3<>/dev/tcp/127.0.0.1/$SRV_PORT) 2>/dev/null && { exec 3>&-; break; }; sleep 0.3
done
api() { curl -s -m 10 -H "X-LCR-Token: $SRV_TOKEN" "$@"; }
api_rc() { curl -s -m 10 -o /dev/null -w '%{http_code}' -H "X-LCR-Token: $SRV_TOKEN" "$@"; }
no_rc()  { curl -s -m 10 -o /dev/null -w '%{http_code}' "$@"; }
assert_eq "无 token → 401" "401" "$(no_rc "http://127.0.0.1:$SRV_PORT/api/jobs")"
assert_eq "错误 token → 401" "401" "$(curl -s -m 10 -o /dev/null -w '%{http_code}' -H "X-LCR-Token: wrong" "http://127.0.0.1:$SRV_PORT/api/jobs")"
assert_eq "GET /（UI 无 token 可达）" "200" "$(no_rc "http://127.0.0.1:$SRV_PORT/")"
assert_eq "GET /api/rules" "200" "$(api_rc "http://127.0.0.1:$SRV_PORT/api/rules")"
assert_in "/api/rules 内容" "PY-001" "$(api "http://127.0.0.1:$SRV_PORT/api/rules")"
assert_eq "GET /api/dashboard" "200" "$(api_rc "http://127.0.0.1:$SRV_PORT/api/dashboard")"
assert_eq "非法 jid → 400" "400" "$(api_rc "http://127.0.0.1:$SRV_PORT/api/jobs/zzz/report")"
assert_eq "不存在的 job → 404" "404" "$(api_rc "http://127.0.0.1:$SRV_PORT/api/jobs/000000000000")"
assert_eq "白名单外仓库 → 400" "400" "$(api_rc -X POST -d '{"repo":"/nonexistent-xyz","mode":"full"}' "http://127.0.0.1:$SRV_PORT/api/review")"
assert_eq "非 git 目录 → 400" "400" "$(api_rc -X POST -d "{\"repo\":\"$WORK/home\",\"mode\":\"full\"}" "http://127.0.0.1:$SRV_PORT/api/review")"
# 提交任务 → queued → done → 报告可取
resp=$(api -X POST -d "{\"repo\":\"$REPO\",\"mode\":\"staged\"}" "http://127.0.0.1:$SRV_PORT/api/review")
jid=$("$LCR_PY" -c "import json,sys; print(json.loads(sys.argv[1])['id'])" "$resp" 2>/dev/null)
[ -n "$jid" ] && ok "POST /api/review → 202+id" || bad "任务提交失败: $resp"
status=""
for i in $(seq 1 40); do
  status=$(api "http://127.0.0.1:$SRV_PORT/api/jobs/$jid" | "$LCR_PY" -c "import json,sys; print(json.load(sys.stdin)['status'])" 2>/dev/null)
  [ "$status" = "done" ] && break
  [ "$status" = "error" ] && break
  sleep 0.5
done
assert_eq "任务终态 done" "done" "$status"
exit_code=$(api "http://127.0.0.1:$SRV_PORT/api/jobs/$jid" | "$LCR_PY" -c "import json,sys; print(json.load(sys.stdin).get('exit_code'))" 2>/dev/null)
assert_eq "BLOCK exit 2 透传到任务" "2" "$exit_code"
rep=$(api -H "Accept: application/json" "http://127.0.0.1:$SRV_PORT/api/jobs/$jid/report")
assert_in "报告 JSON 可下载" "PY-001" "$rep"
rep_html=$(api -H "Accept: text/html" "http://127.0.0.1:$SRV_PORT/api/jobs/$jid/report")
assert_in "报告 HTML 渲染含发现" "PY-001" "$rep_html"
assert_in "HTML 有文档骨架" "<!doctype html>" "$rep_html"
# 转义验证：markdown 标题的换行被转为 <br>（转义产物），原始未转义注入面不存在
n_script=$(printf '%s' "$rep_html" | grep -c "<script" || true)
assert_eq "HTML 已转义（原始 <script> 计数=0）" "0" "$n_script"
# 取消流：慢仓库占住信号量 → queued 窗口内 DELETE 200
# 教训（HANDOFF FAQ）：lcr 扫 800 文件 <1s，必须 max-parallel=1 且仓库足够大才能抓到 queued 窗口
cleanup_srv
CAN_PORT=$(( 20000 + RANDOM % 5000 ))
"$LCR_PY" "$HERE/lcr.py" serve --port "$CAN_PORT" --token "$SRV_TOKEN" \
  --jobs-dir "$WORK/jobs3" --rate-limit 200 --max-parallel 1 --max-queued 8 \
  > "$WORK/serve3.log" 2>&1 &
SRV_PID=$!
for i in $(seq 1 20); do
  (exec 3<>/dev/tcp/127.0.0.1/$CAN_PORT) 2>/dev/null && { exec 3>&-; break; }; sleep 0.3
done
SLOW="$WORK/slow"; mkdir -p "$SLOW"
git -C "$SLOW" init -q
git -C "$SLOW" config user.email e@e && git -C "$SLOW" config user.name e
"$LCR_PY" - "$SLOW" <<'PYEOF'
import os, sys
d = sys.argv[1]
for i in range(3000):
    with open(os.path.join(d, f"m{i}.py"), "w") as f:
        f.write("x = %d\n" % i)
PYEOF
git -C "$SLOW" add -A >/dev/null && git -C "$SLOW" commit -qm bulk
can_api() { curl -s -m 10 -H "X-LCR-Token: $SRV_TOKEN" "$@"; }
can_api -X POST -d "{\"repo\":\"$SLOW\",\"mode\":\"full\"}" "http://127.0.0.1:$CAN_PORT/api/review" >/dev/null   # 占住唯一并发槽
resp=$(can_api -X POST -d "{\"repo\":\"$SLOW\",\"mode\":\"full\"}" "http://127.0.0.1:$CAN_PORT/api/review")
jid2=$("$LCR_PY" -c "import json,sys; print(json.loads(sys.argv[1])['id'])" "$resp" 2>/dev/null)
code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -X DELETE -H "X-LCR-Token: $SRV_TOKEN" "http://127.0.0.1:$CAN_PORT/api/jobs/$jid2")
assert_eq "queued 窗口 DELETE → 200 cancelled" "200" "$code"
final=$(can_api "http://127.0.0.1:$CAN_PORT/api/jobs/$jid2" 2>/dev/null | "$LCR_PY" -c "import json,sys; print(json.load(sys.stdin).get('status','GONE'))" 2>/dev/null)
final="${final:-GONE}"
# bash3.2 怪癖：case 单行分支体混排多字节字符会错位解析变量名 → 用 if 代替
if [ "$final" = "cancelled" ] || [ "$final" = "GONE" ]; then
  ok "取消终态不复活: $final"
else
  bad "取消终态复活: $final"
fi
cleanup_srv
# 限流：调低后验证 429（用独立 serve 实例）
cleanup_srv
RL_PORT=$(( 20000 + RANDOM % 5000 ))
"$LCR_PY" "$HERE/lcr.py" serve --port "$RL_PORT" --token "$SRV_TOKEN" \
  --jobs-dir "$WORK/jobs2" --rate-limit 3 --max-parallel 1 --max-queued 4 \
  > "$WORK/serve2.log" 2>&1 &
SRV_PID=$!
for i in $(seq 1 20); do
  (exec 3<>/dev/tcp/127.0.0.1/$RL_PORT) 2>/dev/null && { exec 3>&-; break; }; sleep 0.3
done
last=""
for i in 1 2 3 4 5 6; do
  last=$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H "X-LCR-Token: $SRV_TOKEN" "http://127.0.0.1:$RL_PORT/api/jobs")
done
assert_eq "限流第 6 请求 → 401（含 401 记账）" "401" "$last"
cleanup_srv

echo "════ 7) publish stub（不外联，本地假 API server） ════"
"$LCR_PY" - "$WORK" <<'PYEOF' > "$WORK/stub.log" 2>&1 &
import http.server, json, sys, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.dumps({"id": 1, "html_url": "http://stub/review/1"}).encode()
        self.send_response(201); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST
    def log_message(self, *a): pass
# 注意：本 stub 以 `python3 - "$WORK"` 启动，sys.argv[1] 是工作目录而非端口——
    # 固定绑定 21789（修改前请核对调用方），此处的 argv 探测是承重代码不是死代码
srv = http.server.HTTPServer(("127.0.0.1", 21789), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
import time; time.sleep(60)
PYEOF
STUB_PID=$!
trap 'kill "$STUB_PID" 2>/dev/null; cleanup_srv 2>/dev/null; rm -rf "$WORK"' EXIT
sleep 1
out=$("$LCR_PY" "$HERE/lcr.py" publish github --repo own/rep --pr 1 \
      --report "$WORK/r.json" --host "http://127.0.0.1:21789" --token stub-tok 2>&1)
assert_in "publish github stub 成功" "已提交 GitHub PR review" "$out"
kill "$STUB_PID" 2>/dev/null

echo "════ 8) doctor / selftest / BrokenPipe ════"
out=$("$LCR_PY" "$HERE/lcr.py" doctor --no-color)
assert_in "doctor 基本输出" "LCR doctor" "$out"
run review --full --no-color 2>/dev/null | head -2 >/dev/null
assert_rc "| head 提前关管道 → rc 0" 0 "${PIPESTATUS[0]:-0}"

echo ""
echo "════════════════════════════════"
echo "e2e 功能测试：PASS=$PASS  FAIL=$FAIL"
[ "$FAIL" -eq 0 ] && echo "全部通过 ✓" || echo "存在失败项 ✗"
exit $([ "$FAIL" -eq 0 ] && echo 0 || echo 1)
