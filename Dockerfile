# Imagem PromptSentry (CPU-only, Linux AMD64 padrão para Docker Desktop Windows e Hetzner Ubuntu 24.04; ARM64 opcional via REQUIREMENTS_FILE).
# Não inclui datasets, pesos de modelos, tokens ou credenciais.
FROM python:3.12.10-slim-bookworm

ARG APP_UID=1000
ARG APP_GID=1000
ARG REQUIREMENTS_FILE=requirements-prod-linux-amd64.txt

LABEL org.opencontainers.image.title="PromptSentry" \
      org.opencontainers.image.description="PoC acadêmica de detecção de prompt injection em CPU (SIN 323 - UFV)"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libgomp1 \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid "${APP_GID}" promptsentry \
    && useradd --uid "${APP_UID}" --gid "${APP_GID}" --create-home --home-dir /home/promptsentry --shell /usr/sbin/nologin promptsentry

COPY ${REQUIREMENTS_FILE} /tmp/requirements-prod.txt
RUN python -m pip install --no-cache-dir --only-binary=:all: -r /tmp/requirements-prod.txt \
    && python -m pip check \
    && if grep -qi "^torch==" /tmp/requirements-prod.txt; then python -c "import torch; assert torch.__version__.startswith('2.10.0') and torch.version.cuda is None, torch.__version__"; fi \
    && rm -f /tmp/requirements-prod.txt

WORKDIR /app

COPY --chown=root:promptsentry app.py /app/app.py
COPY --chown=root:promptsentry prompt_sentry /app/prompt_sentry
COPY --chown=root:promptsentry scripts/lab_admin.py scripts/lab_backup.py scripts/verify_deployment.py scripts/prepare_prompt_guard.py scripts/railway_bootstrap.py /app/scripts/

RUN mkdir -p /app/data/lab /app/models \
    && chown root:promptsentry /app /app/data \
    && chmod 755 /app /app/data \
    && chmod -R a+rX,a-w /app/app.py /app/prompt_sentry /app/scripts \
    && chown promptsentry:promptsentry /app/data/lab /app/models \
    && chmod 750 /app/data/lab \
    && chmod 750 /app/models

COPY --chown=root:promptsentry models/baseline.joblib /app/models/baseline.joblib
RUN chmod 444 /app/models/baseline.joblib && chmod 550 /app/models

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/home/promptsentry \
    OMP_NUM_THREADS=1 \
    OPENBLAS_NUM_THREADS=1 \
    MKL_NUM_THREADS=1 \
    NUMEXPR_NUM_THREADS=1 \
    TOKENIZERS_PARALLELISM=false \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1 \
    HF_HUB_DISABLE_TELEMETRY=1 \
    HF_HUB_DISABLE_XET=1 \
    PROMPT_SENTRY_BASELINE_PATH=/app/models/baseline.joblib \
    PROMPT_SENTRY_PROMPT_GUARD_PATH=/app/models/prompt-guard-2-86m \
    PROMPT_SENTRY_LAB_DATABASE=/app/data/lab/lab.sqlite3 \
    PROMPT_SENTRY_LAB_ENABLED=false \
    PROMPT_SENTRY_LAB_PROFILE_APPROVED=false

USER promptsentry
EXPOSE 8501
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; port = os.environ.get('PORT', '8501'); resp = urllib.request.urlopen(f'http://127.0.0.1:{port}/_stcore/health', timeout=5); body = resp.read().strip(); raise SystemExit(0 if resp.status == 200 and body == b'ok' else 1)"]

CMD ["sh", "-c", "exec python -m uvicorn app:app --host 0.0.0.0 --port ${PORT:-8501}"]
