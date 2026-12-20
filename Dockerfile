FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends curl git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 -s /bin/sh sandbox \
    && mkdir -p /sandbox /sandbox/work \
    && chown -R sandbox:sandbox /sandbox

WORKDIR /sandbox/work
USER sandbox
