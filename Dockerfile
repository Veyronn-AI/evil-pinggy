FROM python:3.12-slim

LABEL org.opencontainers.image.title="evil-pinggy" \
      org.opencontainers.image.description="Evil Pinggy: MCP server for self-healing Pinggy tunnels, reverse shells, SOCKS5 pivots, recon and reporting" \
      org.opencontainers.image.authors="Veyronn Technologie" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssh-client openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home --shell /usr/sbin/nologin pinggy

WORKDIR /app
COPY pyproject.toml README.md LICENSE /app/
COPY src /app/src
RUN pip install .

USER 1000
ENV HOME=/home/pinggy \
    PINGGY_MCP_TRANSPORT=streamable-http \
    PINGGY_MCP_HOST=0.0.0.0 \
    PINGGY_MCP_PORT=8799 \
    PINGGY_MCP_STATE_DIR=/state

EXPOSE 8799
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(f\"http://127.0.0.1:{os.environ.get('PINGGY_MCP_PORT', '8799')}/healthz\", timeout=3)"]
ENTRYPOINT ["evil-pinggy"]
