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
    && python -c "import torch; assert torch.__version__.startswith('2.10.0') and torch.version.cuda is None, torch.__version__" \
    && rm -f /tmp/requirements-prod.txt

WORKDIR /app

COPY --chown=root:promptsentry app.py /app/app.py
COPY --chown=root:promptsentry .streamlit/config.toml /app/.streamlit/config.toml
COPY --chown=root:promptsentry prompt_sentry /app/prompt_sentry
COPY --chown=root:promptsentry scripts/lab_admin.py scripts/lab_backup.py scripts/verify_deployment.py scripts/prepare_prompt_guard.py /app/scripts/

RUN mkdir -p /app/data/lab /app/models \
    && chown root:promptsentry /app /app/data \
    && chmod 755 /app /app/data \
    && chmod -R a+rX,a-w /app/app.py /app/.streamlit /app/prompt_sentry /app/scripts \
    && chown promptsentry:promptsentry /app/data/lab /app/models \
    && chmod 750 /app/data/lab \
    && chmod 550 /app/models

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
    STREAMLIT_SERVER_ADDRESS=0.0.0.0 \
    STREAMLIT_SERVER_PORT=8501 \
    STREAMLIT_SERVER_HEADLESS=true \
    STREAMLIT_SERVER_FILE_WATCHER_TYPE=none \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false \
    STREAMLIT_SERVER_ENABLE_CORS=true \
    STREAMLIT_SERVER_ENABLE_XSRF_PROTECTION=true \
    STREAMLIT_SERVER_MAX_UPLOAD_SIZE=1 \
    STREAMLIT_SERVER_MAX_MESSAGE_SIZE=10 \
    STREAMLIT_SERVER_WEBSOCKET_PING_INTERVAL=30 \
    STREAMLIT_CLIENT_TOOLBAR_MODE=minimal \
    STREAMLIT_CLIENT_SHOW_ERROR_DETAILS=none \
    PROMPT_SENTRY_BASELINE_PATH=/app/models/baseline.joblib \
    PROMPT_SENTRY_PROMPT_GUARD_PATH=/app/models/prompt-guard-2-86m \
    PROMPT_SENTRY_LAB_DATABASE=/app/data/lab/lab.sqlite3 \
    PROMPT_SENTRY_LAB_ENABLED=false \
    PROMPT_SENTRY_LAB_PROFILE_APPROVED=false

USER promptsentry
EXPOSE 8501
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD ["python", "-c", "import urllib.request; resp = urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=5); body = resp.read().strip(); raise SystemExit(0 if resp.status == 200 and body == b'ok' else 1)"]

CMD ["python", "-m", "streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true", "--server.fileWatcherType=none", "--browser.gatherUsageStats=false"]
