# ClusterFuzzLite build image for the Atheris harnesses in fuzz/ (see .clusterfuzzlite/build.sh). The OSS-Fuzz
# Python builder ships Atheris, PyInstaller and its own Python; both images are pinned by digest.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM gcr.io/oss-fuzz-base/base-builder-python:latest@sha256:4b1ece46fb65c8cf16b8bcb5231bdc7b07f81f842efe9cc3fa9f451501b8e5d6
COPY --from=uv /uv /usr/local/bin/uv
COPY . $SRC/kresheen
WORKDIR $SRC/kresheen
COPY .clusterfuzzlite/build.sh $SRC/
