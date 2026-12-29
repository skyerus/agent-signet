# Agent Signet Isolated Dev Box (`signet-box`)
#
# Runs unmodified `codex app-server` and/or `agy acp` in 100% dangerous mode inside an
# isolated ARM64/x64 Linux container with ZERO Signet bearer tokens, ZERO host signing keys,
# and ZERO access to the host filesystem outside the bind-mounted workspace.
#
# Build:
#   docker build -f deploy/box/Dockerfile -t agent-signet-box:latest .
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates curl git jq openssh-client python3 python3-pip python3-venv \
       ripgrep fd-find build-essential procps sudo \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g @openai/codex \
    && rm -rf /var/lib/apt/lists/*

# Install ONLY the zero-secret stdio-to-socket MCP shim (never the Hub, keys, or tokens).
RUN mkdir -p /opt/agent-signet/adapters
COPY adapters/box_mcp_shim.py /opt/agent-signet/adapters/box_mcp_shim.py
RUN chmod +x /opt/agent-signet/adapters/box_mcp_shim.py

# Install official Antigravity CLI (`agy`) for Linux ARM64/x64 unless disabled with --build-arg INSTALL_AGY=0.
ARG INSTALL_AGY="1"
RUN if [ "$INSTALL_AGY" = "1" ]; then \
      curl -fsSL https://antigravity.google/cli/install.sh | bash \
      && ln -sf /root/.local/bin/agy /usr/local/bin/agy; \
    fi

WORKDIR /workspace
