# syntax=docker/dockerfile:1
# Minimal runtime image: no shell, no package manager, no pip, non-root,
# every base pinned by digest (the tag is in the comment). Build args choose the base so another base can be compared
# them from one file; the builder's Python minor version MUST match the runtime's (compiled wheels and .pyc).
#   default:  builder python:3.13-slim-trixie  +  runtime gcr.io/distroless/python3-debian13:nonroot (Python 3.13.5)
#   Debian 12: --build-arg BUILDER_IMAGE=python:3.11-slim-bookworm@sha256:2333bd33... \
#              --build-arg RUNTIME_IMAGE=gcr.io/distroless/python3-debian12:nonroot@sha256:7d1042ce...
# Debugging without a shell (docker debug / kubectl debug).
# The defaults are the two stages below (named so Dependabot can track and update their digests); a build arg can name any other image.
ARG BUILDER_IMAGE=builder-default
ARG RUNTIME_IMAGE=runtime-default

# python:3.13-slim-trixie
FROM python:3.13-slim-trixie@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90 AS builder-default
# gcr.io/distroless/python3-debian13:nonroot (Python 3.13.5)
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:72de1dda9d4c52c370e2ef2d93c28e3e1a8193c92058b7dfa42bace38a83d114 AS runtime-default

# Node build image, pinned by tag and digest. Runs on the build host's platform (the built files are the same for every architecture).
FROM --platform=$BUILDPLATFORM node:25-slim@sha256:81db02c4b671288a03915da9534dbd54f96d0e7c24d80ccc54f5b36b2e684370 AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json frontend/.npmrc ./
RUN npm ci
COPY frontend ./
RUN npm run build

# Official uv image, pinned by tag and digest. Only used to export uv.lock; it never reaches the runtime.
FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

FROM ${BUILDER_IMAGE} AS builder
WORKDIR /build
COPY --from=uv /uv /usr/local/bin/uv
COPY pyproject.toml README.md uv.lock ./
COPY src ./src
# Install into a plain directory (not a venv): only site-packages reaches the runtime, so pip, setuptools and the
# build tooling never do. Bytecode is precompiled because the runtime root filesystem is read-only.
# uv.lock is the only lock file. It is exported to a hashed requirements list at build time and pip installs that with
# --require-hashes, so anything not in the lock is refused. The app itself goes in last.
RUN uv export --frozen --no-dev --no-emit-project --format requirements-txt --no-header -o /tmp/requirements.txt \
    && pip install --no-cache-dir --require-hashes --target /opt/site-packages -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt \
    && pip install --no-cache-dir --no-deps --target /opt/site-packages . \
    && rm -rf /opt/site-packages/bin \
    && find /opt/site-packages -type d \( -name tests -o -name test \) -prune -exec rm -rf {} + \
    && find /opt/site-packages -name '*.pyi' -delete \
    && python -m compileall -q /opt/site-packages \
    && mkdir -p /rootfs/data /rootfs/var/cache/grype /rootfs/tmp \
    && printf '#!/usr/bin/python3\nfrom kresheen.cli.main import cli\ncli()\n' > /rootfs/kresheen

# Official Grype image, pinned by tag and digest (a static Go binary)
FROM anchore/grype:v0.122.1@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c AS grype

FROM ${RUNTIME_IMAGE}
COPY --from=builder /opt/site-packages /opt/site-packages
COPY --from=grype /grype /usr/local/bin/grype
# `kresheen` on PATH for `kubectl exec` / `docker exec` (pip's script was dropped: its shebang names the builder's Python).
COPY --from=builder --chmod=0755 /rootfs/kresheen /usr/local/bin/kresheen
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist
COPY LICENSE NOTICE /app/
# Writable places only: the database volume, the Grype vulnerability DB cache, /tmp (also mount tmpfs/emptyDir there).
COPY --from=builder --chown=65532:65532 /rootfs/data /data
COPY --from=builder --chown=65532:65532 /rootfs/var/cache/grype /var/cache/grype
COPY --from=builder --chown=65532:65532 --chmod=1777 /rootfs/tmp /tmp
# Grype downloads its vulnerability DB on first use (outbound access once), or mount a pre-populated
# GRYPE_DB_CACHE_DIR for air-gapped installs.
ENV PYTHONPATH=/opt/site-packages \
    PYTHONDONTWRITEBYTECODE=1 \
    KRESHEEN_FRONTEND_DIST=/app/frontend/dist \
    KRESHEEN_DB_URL=sqlite:////data/kresheen.db \
    GRYPE_DB_CACHE_DIR=/var/cache/grype \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    HOME=/tmp
WORKDIR /app
USER 65532:65532
EXPOSE 8000
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/bin/python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status == 200 else 1)"]
ENTRYPOINT ["/usr/local/bin/kresheen"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
