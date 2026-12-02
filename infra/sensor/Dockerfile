FROM ghcr.io/astral-sh/uv:0.13.10 AS uv

# The build tools stay in this stage.
FROM python:3.12-slim AS build
COPY --from=uv /uv /usr/local/bin/uv
COPY infra/sensor/requirements.txt /tmp/requirements.txt
# Only hash-checked, ready-built packages are installed, so no build scripts run. The
# lockfile lists every dependency and deliberately leaves out some that OpenCanary
# declares but these services do not use, so uv must not add any.
RUN uv venv --python /usr/local/bin/python3.12 /opt/canary \
    && uv pip install --python /opt/canary/bin/python --no-cache --link-mode copy \
        --no-deps --require-hashes --only-binary :all: -r /tmp/requirements.txt

FROM python:3.12-slim
COPY --from=build /opt/canary /opt/canary
COPY infra/sensor/sensor.tac infra/sensor/supervisor.py /app/
WORKDIR /tmp
USER 10002:10002
CMD ["python", "-I", "-B", "/app/supervisor.py"]
