#!/usr/bin/env bash
# 打包 LCR 成品为可分发 tar.gz（dist/lcr-v<版本>.tar.gz）
# 内容直接读取指定 commit 的 blob；工作树/索引差异不会混入发行包。
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
REF="${LCR_PACKAGE_REF:-HEAD}"
if [[ "$REF" != "HEAD" ]] && ! git -C "$ROOT" rev-parse --verify "$REF^{commit}" >/dev/null 2>&1; then
  printf '非法打包 commit：%s\n' "$REF" >&2
  exit 1
fi
RESOLVED_REF="$(git -C "$ROOT" rev-parse --verify "$REF^{commit}")"
VER=$(python3 - "$ROOT" "$RESOLVED_REF" <<'PY'
import re, subprocess, sys
raw = subprocess.check_output(["git", "-C", sys.argv[1], "show", sys.argv[2] + ":lcr.py"])
match = re.search(rb'VERSION = "([^"]+)"', raw)
if not match:
    raise SystemExit("无法从打包 commit 读取 LCR 版本")
print(match.group(1).decode("ascii"))
PY
)
OUT="$ROOT/dist"
TAR_NAME="lcr-v$VER.tar.gz"
TAR="$OUT/$TAR_NAME"
mkdir -p "$OUT"
TMP_TAR=""
SHA_TMP=""
cleanup() {
  if [[ -n "$TMP_TAR" ]]; then rm -f -- "$TMP_TAR"; fi
  if [[ -n "$SHA_TMP" ]]; then rm -f -- "$SHA_TMP"; fi
}
trap cleanup EXIT
TMP_TAR="$(mktemp "$OUT/.lcr-package.XXXXXX")"
SHA_TMP="$(mktemp "$OUT/.lcr-sha256.XXXXXX")"

python3 - "$ROOT" "$RESOLVED_REF" "$TMP_TAR" "$SHA_TMP" "$TAR_NAME" <<'PY'
import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile

root, ref, archive, checksum, name = sys.argv[1:]
raw = subprocess.check_output(["git", "-C", root, "ls-tree", "-r", "-z", ref])
entries = []
for item in raw.split(b"\0"):
    if not item:
        continue
    try:
        meta, path_b = item.split(b"\t", 1)
        mode_b, kind, sha = meta.split(b" ", 2)
        path = path_b.decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise SystemExit(f"非法 git 路径：{exc}")
    if (not path or path.startswith(("-", "/")) or path == ".."
            or path.startswith("../") or "/../" in path or path.endswith("/..")):
        raise SystemExit(f"拒绝打包非法路径：{path}")
    if kind == b"commit":
        raise SystemExit(f"拒绝打包 gitlink：{path}")
    if mode_b == b"120000":
        raise SystemExit(f"拒绝打包符号链接：{path}")
    if kind != b"blob" or mode_b not in (b"100644", b"100755"):
        raise SystemExit(f"拒绝打包特殊文件：{path} ({mode_b!r})")
    lower = path.lower()
    base = os.path.basename(lower)
    excluded = (
        base == ".env" or base.startswith(".env.") and base != ".env.example"
        or base in ("lcr-report.json", "lcr.sarif", ".lcr.json", "audit.jsonl", "serve-token") \
        or base.endswith((".log", ".tar.gz", ".tgz", ".sha256", ".license", ".lic"))
        or base.startswith("license") and base.endswith(".json")
        or base.endswith((".pyc", ".pyo", ".pem", ".key", ".p12", ".pfx", ".lcov"))
        or base in ("id_rsa", "id_ed25519", ".netrc", "credentials.json", ".npmrc", ".pypirc", ".coverage", "coverage.xml")
        or ".lcr-baseline.json" == base
        or any(part in {"dist", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
                        ".tox", ".venv", "node_modules", "coverage", "htmlcov", ".lcr-shadow"}
               for part in lower.split("/")[:-1])
    )
    if not excluded:
        entries.append((path, mode_b, sha.decode("ascii")))
if not entries:
    raise SystemExit("git 追踪清单为空，拒绝打包")
if len(entries) > 10000:
    raise SystemExit("打包文件数超过 10000 上限")

p = subprocess.Popen(["git", "-C", root, "cat-file", "--batch"], stdin=subprocess.PIPE,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
total = 0
try:
    with open(archive, "wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
                for path, mode_b, sha in entries:
                    p.stdin.write((sha + "\n").encode("ascii"))
                    p.stdin.flush()
                    header = p.stdout.readline().split()
                    if len(header) != 3 or header[0].decode("ascii") != sha or header[1] != b"blob":
                        raise SystemExit(f"读取 commit blob 失败：{path}")
                    size = int(header[2])
                    total += size
                    if total > 256 * 1024 * 1024:
                        raise SystemExit("打包内容超过 256MB 上限")
                    data = p.stdout.read(size)
                    if len(data) != size or p.stdout.read(1) != b"\n":
                        raise SystemExit(f"commit blob 不完整：{path}")
                    info = tarfile.TarInfo(path)
                    info.size = size
                    info.mode = 0o755 if mode_b == b"100755" else 0o644
                    info.mtime = 0
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    tf.addfile(info, io.BytesIO(data))
    p.stdin.close()
    if p.wait(timeout=30) != 0:
        raise SystemExit("git cat-file 执行失败")
except BaseException:
    p.kill()
    p.wait()
    raise

with tarfile.open(archive, "r:gz") as tf:
    actual = [m.name for m in tf.getmembers()]
expected = [path for path, _, _ in entries]
if actual != expected:
    raise SystemExit("归档成员与 commit 清单不一致")
digest = hashlib.sha256()
with open(archive, "rb") as f:
    for chunk in iter(lambda: f.read(1024 * 1024), b""):
        digest.update(chunk)
with open(checksum, "w", encoding="ascii") as f:
    f.write(f"{digest.hexdigest()}  {name}\n")
PY

chmod 644 "$TMP_TAR" "$SHA_TMP"
mv -f -- "$TMP_TAR" "$TAR"
TMP_TAR=""
mv -f -- "$SHA_TMP" "$TAR.sha256"
SHA_TMP=""
echo "打包完成：$TAR ($(du -h "$TAR" | cut -f1))；来源 commit：$RESOLVED_REF；校验和：$TAR.sha256"
tar -tzf "$TAR"
