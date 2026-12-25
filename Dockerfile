# Multi-stage production Dockerfile for SentinelCI API
FROM python:3.11-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

ARG REQUIREMENTS_FILE=requirements.txt

WORKDIR /build

COPY requirements/ /build/requirements/
COPY app/requirements*.txt /build/app/

RUN python -m venv /opt/venv && \
    /opt/venv/bin/python -m pip install --upgrade pip setuptools wheel && \
    if [ -f "/build/requirements/${REQUIREMENTS_FILE}" ]; then \
      /opt/venv/bin/python -m pip install -r "/build/requirements/${REQUIREMENTS_FILE}"; \
    else \
      /opt/venv/bin/python -m pip install -r "/build/app/${REQUIREMENTS_FILE}"; \
    fi

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /workspace

RUN apt-get update && \
    apt-get upgrade -y --no-install-recommends && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --create-home --uid 10001 appuser

COPY --from=builder /opt/venv /opt/venv
COPY sentinelci_core/ /workspace/sentinelci_core/
COPY worker/ /workspace/worker/
COPY schemas/ /workspace/schemas/
COPY alembic.ini /workspace/alembic.ini
COPY alembic/ /workspace/alembic/
COPY scripts/seed_demo.py /workspace/scripts/seed_demo.py
COPY app/ /workspace/app/

# Strip any test or requirements files that may bypass build context filters.
RUN rm -f /workspace/app/test_*.py /workspace/app/requirements*.txt && \
    rm -rf /workspace/app/dashboard/.vercel /workspace/app/.pytest_cache && \
    chown -R appuser:appuser /workspace

USER appuser

ENV PORT=8000

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8000\")}/health', timeout=3)"

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
