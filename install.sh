#!/usr/bin/env bash
# LCR 安装器：把 lcr.py 安装为可执行命令 lcr
# 默认安装到 ~/.local/bin（可用 LCR_INSTALL_DIR 覆盖）
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd -P)"
SRC="$ROOT/lcr.py"
DEST_DIR="${LCR_INSTALL_DIR:-$HOME/.local/bin}"
DEST="$DEST_DIR/lcr"

python3 - "$SRC" "$DEST_DIR" "$DEST" <<'PY'
import os
import stat
import sys
import tempfile

src, dest_dir, dest = sys.argv[1:]
try:
    src_st = os.lstat(src)
except OSError as exc:
    raise SystemExit(f"错误：未找到普通文件 {src}：{exc}")
if not stat.S_ISREG(src_st.st_mode) or stat.S_ISLNK(src_st.st_mode):
    raise SystemExit(f"错误：拒绝安装非普通文件或符号链接：{src}")
if os.path.islink(dest_dir):
    raise SystemExit(f"错误：拒绝通过符号链接安装：{dest_dir}")
if os.path.lexists(dest) and os.path.islink(dest):
    raise SystemExit(f"错误：拒绝覆盖符号链接：{dest}")
os.makedirs(dest_dir, mode=0o755, exist_ok=True)
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(src, flags)
tmp = None
try:
    with os.fdopen(fd, "rb") as source:
        out_fd, tmp = tempfile.mkstemp(prefix=".lcr-install.", dir=dest_dir)
        with os.fdopen(out_fd, "wb") as target:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
        tmp = None
finally:
    if tmp is not None:
        try:
            os.unlink(tmp)
        except OSError:
            pass
PY

echo "已安装：$DEST"
"$DEST" --version

case ":$PATH:" in
  *":$DEST_DIR:"*) ;;
  *) echo "提示：请将 $DEST_DIR 加入 PATH（例如在 ~/.zshrc 追加：export PATH=\"$DEST_DIR:\$PATH\"）" ;;
esac
