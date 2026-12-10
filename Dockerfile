# syntax=docker/dockerfile:1
# Multi-stage Alpine image (§13.1): non-root, musllinux wheels for lxml/cryptography,
# no compiler in the final stage.

# Base images digest-pinned (supply-chain: a tag can be repointed upstream with no repo
# diff); Dependabot's docker ecosystem keeps the pins fresh.
FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv

# 3.14, not 3.15: grpcio ships no cp315 musllinux wheel (source build needs a compiler).
FROM python:3.14-alpine@sha256:a18b20ad69e74df6cf6d2e1b1a260d7a1ecf5380fd83b310f83ba88c461cf894 AS builder
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
# Install dependencies first (cached), then the project itself.
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project
COPY README.md ./README.md
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable && \
    find /app/.venv -type f \( -name "*.c" -o -name "*.h" \) -delete

FROM python:3.14-alpine@sha256:a18b20ad69e74df6cf6d2e1b1a260d7a1ecf5380fd83b310f83ba88c461cf894 AS runtime
# Drop pip from the runtime stage. The venv is built in the builder and copied in whole, and it
# sets include-system-site-packages=false, so nothing at runtime imports the base interpreter's
# site-packages: CMD runs `channel-relay` from /app/.venv and HEALTHCHECK uses wget. Keeping pip
# only ships its vendored tree (pip/_vendor/vendor.txt), which is where Trivy finds
# msgpack GHSA-6v7p-g79w-8964 and setuptools CVE-2025-47273 — neither reachable, both HIGH and
# both blocking the image scan. Globbed on python3.* so a base-image minor bump needs no edit.
# Trade-off: `python -m pip` no longer works inside a running container.
RUN find /usr/local/lib/python3.*/site-packages -maxdepth 1 \
      \( -name "pip" -o -name "pip-*.dist-info" \) -exec rm -rf {} + \
    && ! python -c "import pip" 2>/dev/null
# Drop to a non-root user.
RUN addgroup -g 101 -S relay && adduser -u 100 -S -G relay relay
WORKDIR /app
# Release workflow passes the git-tag version via --build-arg APP_VERSION.
ARG APP_VERSION=0.0.0+unknown
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RELAY_VERSION=${APP_VERSION}
COPY --from=builder --chown=relay:relay /app/.venv /app/.venv
USER 100:101
EXPOSE 8080
# Readiness is gated on config and is the image-level health contract.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -q -O - http://127.0.0.1:8080/readiness || exit 1
CMD ["channel-relay"]
