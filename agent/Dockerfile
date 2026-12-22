# Sandbox for local coding agents: Claude Code CLI talking to Ollama on the
# host. No credentials, no SSH, no git remote; the runner mounts a throwaway
# clone and takes the result back as an mbox. See agent/README.md.
FROM node:22-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298 AS node

FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc
ARG CLAUDE_CODE_VERSION=2.1.353
ARG UV_VERSION=0.11.32
ARG UV_SHA256=aab924fd522efd06f1c5f3b93a243864fc453132c94b2dc49f1371b528a4b967

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
# npm checks the registry integrity hash of the pinned version.
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && npm install -g --no-audit --no-fund --fetch-retries=5 --fetch-retry-maxtimeout=120000 \
      "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
 && npm cache clean --force \
 && claude --version

ADD --checksum=sha256:${UV_SHA256} \
    https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-x86_64-unknown-linux-gnu.tar.gz \
    /tmp/uv.tgz
RUN tar xzf /tmp/uv.tgz -C /usr/local/bin --strip-components=1 && rm /tmp/uv.tgz && uv --version

# Managed settings outrank anything the agent could write into the repo.
COPY managed-settings.json /etc/claude-code/managed-settings.json
COPY entrypoint.sh /usr/local/bin/agent-entrypoint

# Ollama endpoint and dummy auth come from agent/run.sh (docker run -e).
ENV CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    DISABLE_AUTOUPDATER=1 \
    HOME=/home/agent \
    UV_CACHE_DIR=/tmp/uv-cache \
    UV_PROJECT_ENVIRONMENT=/work/.venv
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/agent-entrypoint"]
