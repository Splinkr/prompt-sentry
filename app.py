"""Ponto de entrada web da PoC PromptSentry (Starlette + Uvicorn)."""

from prompt_sentry.web.server import create_app

app = create_app()
