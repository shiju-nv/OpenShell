# SPDX-License-Identifier: Apache-2.0

FROM ghcr.io/astral-sh/uv:0.12.17@sha256:10787c682e4184e4f290de1171fd4703dc63de99221f10fe1c99002ce7fa9acc AS uv
FROM nvcr.io/nvidia/base/ubuntu:24.04@sha256:fef8f2708dbb85fbfcba6503d805397d89d9210f375362ff3b9f7888eb297ca5

COPY --from=uv /uv /usr/local/bin/
# Kubernetes workspace-init reads /sandbox as uid 10001 before the workload runs.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/* \
    && if getent passwd ubuntu >/dev/null; then userdel ubuntu; fi \
    && if getent group ubuntu >/dev/null; then groupdel ubuntu; fi \
    && groupadd --gid 1000 sandbox \
    && useradd --uid 1000 --gid sandbox --create-home --home-dir /sandbox --shell /bin/bash sandbox \
    && chmod 0755 /sandbox \
    && uv venv --python /usr/bin/python3 /usr/local/litellm \
    && uv pip install --no-cache --python /usr/local/litellm/bin/python 'litellm[proxy]==1.116.0'

WORKDIR /sandbox
USER sandbox:sandbox
COPY config.yaml /sandbox/config.yaml
