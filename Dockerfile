# MCPShield gateway image (HTTP front-end + dashboard).
#   docker build -t mcpshield .
#   docker run --rm -p 8765:8765 -p 8766:8766 -v $PWD/mcpshield.yaml:/app/config/mcpshield.yaml:ro \
#     -v mcpshield-data:/app/.mcpshield mcpshield
FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.8.17 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_HTTP_TIMEOUT=600
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY mcpshield ./mcpshield
COPY attacks ./attacks
COPY policies ./policies
COPY docs ./docs
RUN uv sync --frozen --no-dev

FROM python:3.12-slim
RUN useradd --create-home --uid 10001 shield
WORKDIR /app
COPY --from=build --chown=shield:shield /app /app
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 MCPSHIELD_CONFIG=/app/config/mcpshield.yaml
USER shield
EXPOSE 8765 8766
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=2)" || exit 1
ENTRYPOINT ["mcpshield"]
CMD ["run", "--http"]
