#!/usr/bin/env bash
# 打包 LCR 成品为可分发 tar.gz（dist/lcr-v<版本>.tar.gz）
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER=$(python3 - "$ROOT/lcr.py" <<'EOF'
import re, sys
print(re.search(r'VERSION = "([^"]+)"', open(sys.argv[1], encoding="utf-8").read()).group(1))
EOF
)
OUT="$(dirname "$ROOT")/dist"
mkdir -p "$OUT"
TAR="$OUT/lcr-v$VER.tar.gz"
tar -czf "$TAR" -C "$ROOT" \
  lcr.py README.md README-en.md HANDOFF.md 评测报告.md 开源筛选与集成决策.md \
  THIRD-PARTY-NOTICES.md LICENSE-CHOICE.md CHANGELOG.md LICENSE \
  install.sh ci demo bench rules scripts tests legal
shasum -a 256 "$TAR" > "$TAR.sha256"
echo "打包完成：$TAR ($(du -h "$TAR" | cut -f1))；校验和：$TAR.sha256"
tar -tzf "$TAR"
