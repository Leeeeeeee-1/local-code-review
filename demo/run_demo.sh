#!/usr/bin/env bash
# LCR 演示：在临时仓库中制造带问题的暂存区，跑一遍确定性审查 + doctor
# 说明：文件中的密钥均为公开的“示例假凭据”（如 AWS 文档示例 Key），仅用于演示检测能力。
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEMO_DIR="$(mktemp -d /tmp/lcr-demo.XXXXXX)"
cd "$DEMO_DIR" || exit 1
git init -q .
git config user.email demo@lcr.local
git config user.name lcr-demo

cat > clean.py <<'EOF'
def add(a, b):
    """正常基线文件，不应产生告警。"""
    return a + b
EOF
git add clean.py
git commit -qm "init: clean baseline"

cat > app.py <<'EOF'
import os
import pickle
import random
import hashlib

# 以下凭据均为假数据，仅用于演示检测
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
API_KEY = "sk-demo-a7f3c9e1b2d4f6a8c0e2b4d6f8a1c3e5"


def run_command(user_input):
    os.system("ls " + user_input)          # 命令注入
    eval("2+2")                             # 动态执行
    data = pickle.loads(payload)            # 不安全反序列化
    return data


def weak_hash():
    return hashlib.md5(b"pwd").hexdigest()  # 弱哈希


def fetch(url):
    import requests
    return requests.get(url, verify=False)  # 关闭 TLS 校验


def make_token():
    return random.randint(100000, 999999)   # 非加密随机用于 token


def greet(name=[]):                          # 可变默认参数
    name.append("hi")
    return name
EOF

cat > handler.js <<'EOF'
const { exec } = require("child_process");

function run(cmd) {
  exec("ls " + cmd);                        // 命令注入
}

function render(input) {
  document.getElementById("x").innerHTML = input;  // XSS
}

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";    // 关闭 TLS 校验
EOF

git add app.py handler.js

echo "════════ 演示 1：审查暂存区（确定性层，不调用任何模型） ════════"
python3 "$ROOT/lcr.py" review --staged --no-color
rc=$?
echo
echo "（退出码 = ${rc}；0=PASS 1=WARN 2=BLOCK）"
echo

echo "════════ 演示 2：JSON 输出（前 40 行） ════════"
python3 "$ROOT/lcr.py" review --staged --format json --no-color | head -40
echo

echo "════════ 演示 3：doctor（含出网 canary） ════════"
python3 "$ROOT/lcr.py" doctor --no-color

echo
echo "演示仓库位置：$DEMO_DIR"
