FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b

ARG LCR_SCANNER_SHA=development

# 直接依赖锁定到固定基础镜像可复现的 Debian 版本；基础镜像仍以 digest 固定。
RUN apt-get update && apt-get install -y --no-install-recommends \
    git=1:2.47.3-0+deb13u1 ca-certificates=20250419+deb13u1 \
    && rm -rf /var/lib/apt/lists/*

LABEL maintainer="LCR Team" \
      description="LCR - Local Code Review (offline, zero-dependency)" \
      version="1.21.4" \
      org.opencontainers.image.revision="$LCR_SCANNER_SHA"

RUN groupadd -r -g 10001 lcr && useradd -r -u 10001 -g lcr -d /home/lcr -m lcr

WORKDIR /app

COPY lcr.py .
COPY ci/validate_report.py ci/validate_report.py
COPY rules/ rules/
COPY README.md README.md
COPY README-en.md README-en.md
COPY HANDOFF.md HANDOFF.md
COPY CHANGELOG.md CHANGELOG.md
COPY THIRD-PARTY-NOTICES.md THIRD-PARTY-NOTICES.md
COPY LICENSE LICENSE

# 生产 CI 必须用 --build-arg LCR_SCANNER_SHA=<完整 commit SHA>；本地构建保留 development。
RUN printf '%s\n' "$LCR_SCANNER_SHA" > /app/.lcr-scanner-sha

# 目录必须保留 x 位（遍历权）：chmod -R 444 会把目录置为不可进入 → Permission denied
RUN find /app -type f -exec chmod 444 {} + && \
    find /app -type d -exec chmod 755 {} + && \
    chown -R root:root /app && \
    chown root:root /home/lcr && chmod 755 /home/lcr && \
    mkdir -p /home/lcr/.lcr && \
    chown -R lcr:lcr /home/lcr/.lcr && \
    chmod 700 /home/lcr/.lcr

USER lcr

ENV LCR_HOME=/home/lcr/.lcr \
    PYTHONUNBUFFERED=1

# 离线健康检查：只校验入口与核心依赖，不执行 doctor 的外网 canary。
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD git --version >/dev/null && python3 /app/lcr.py --version >/dev/null || exit 1

ENTRYPOINT ["python3", "/app/lcr.py"]
CMD ["review", "--staged", "--no-color"]
