#!/usr/bin/env bash
# LCR 安装器：把 lcr.py 安装为可执行命令 lcr
# 默认安装到 ~/.local/bin（可用 LCR_INSTALL_DIR 覆盖）
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)/lcr.py"
DEST_DIR="${LCR_INSTALL_DIR:-$HOME/.local/bin}"

[ -f "$SRC" ] || { echo "错误：未找到 $SRC（请在 lcr/ 目录内运行）"; exit 1; }

mkdir -p "$DEST_DIR"
cp "$SRC" "$DEST_DIR/lcr"
chmod +x "$DEST_DIR/lcr"

echo "已安装：$DEST_DIR/lcr"
"$DEST_DIR/lcr" --version

case ":$PATH:" in
  *":$DEST_DIR:"*) ;;
  *) echo "提示：请将 $DEST_DIR 加入 PATH（例如在 ~/.zshrc 追加：export PATH=\"$DEST_DIR:\$PATH\"）" ;;
esac
