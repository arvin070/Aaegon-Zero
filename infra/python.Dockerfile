# Shared by every Python service.
# - EXTRAS: dependency groups from pyproject.toml, separated by spaces.
# - PACKAGES: the code this service needs. Nothing else is copied into its image.
FROM ghcr.io/astral-sh/uv:0.13.10 AS uv

FROM python:3.12-slim AS source
ARG PACKAGES
WORKDIR /source
COPY . .
RUN mkdir /out && cp -r $PACKAGES /out/

FROM python:3.12-slim
ARG EXTRAS=backend
# OpenMP runtime for XGBoost and scikit-learn.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH=/app \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN options=""; \
    for extra in $EXTRAS; do options="$options --extra $extra"; done; \
    uv sync --frozen --no-dev --no-cache --no-install-project $options
COPY --from=source /out/ ./
# New volumes copy this ownership, so the services that need to can write to them.
RUN install -d -o 10001 -g 10001 /models /audit-anchor
USER 10001:10001
