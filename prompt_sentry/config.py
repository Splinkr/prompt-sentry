"""Configuração local; nenhuma credencial ou dependência de modelos é carregada."""

from dataclasses import dataclass
import os
from pathlib import Path

from dotenv import load_dotenv

from prompt_sentry.baseline_artifacts import valid_threshold

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True, slots=True)
class Settings:
    baseline_path: Path = PROJECT_ROOT / "models" / "baseline.joblib"
    prompt_guard_path: Path = PROJECT_ROOT / "models" / "prompt-guard-2-86m"
    model_threshold: float | None = None
    enable_pg2: bool = True
    pg2_operational_threshold: float = 0.50

    def __post_init__(self) -> None:
        if self.model_threshold is not None and not valid_threshold(self.model_threshold):
            raise ValueError("PROMPT_SENTRY_MODEL_THRESHOLD deve estar entre 0 e 1.")
        if not valid_threshold(self.pg2_operational_threshold):
            raise ValueError("PROMPT_SENTRY_PG2_OPERATIONAL_THRESHOLD deve estar entre 0 e 1.")


def _parse_bool(value: str | None, default: bool, env_name: str) -> bool:
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"true", "1", "yes", "on"}:
        return True
    if normalized in {"false", "0", "no", "off"}:
        return False
    raise ValueError(f"{env_name} deve ser true ou false.")


def _local_path(value: str) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else PROJECT_ROOT / path


def get_settings() -> Settings:
    """Lê .env explicitamente; variáveis já definidas no processo têm prioridade."""
    load_dotenv(PROJECT_ROOT / ".env", override=False)
    try:
        value = os.getenv("PROMPT_SENTRY_MODEL_THRESHOLD")
        threshold = float(value) if value is not None else None
    except ValueError as exc:
        raise ValueError("PROMPT_SENTRY_MODEL_THRESHOLD deve ser um número entre 0 e 1.") from exc
    enable_pg2 = _parse_bool(os.getenv("PROMPT_SENTRY_ENABLE_PG2"), True, "PROMPT_SENTRY_ENABLE_PG2")
    try:
        pg2_op_val = os.getenv("PROMPT_SENTRY_PG2_OPERATIONAL_THRESHOLD")
        pg2_operational_threshold = float(pg2_op_val) if pg2_op_val is not None else 0.50
    except ValueError as exc:
        raise ValueError("PROMPT_SENTRY_PG2_OPERATIONAL_THRESHOLD deve ser um número entre 0 e 1.") from exc
    return Settings(
        baseline_path=_local_path(os.getenv("PROMPT_SENTRY_BASELINE_PATH") or "models/baseline.joblib"),
        prompt_guard_path=_local_path(
            os.getenv("PROMPT_SENTRY_PROMPT_GUARD_PATH") or "models/prompt-guard-2-86m"
        ),
        model_threshold=threshold,
        enable_pg2=enable_pg2,
        pg2_operational_threshold=pg2_operational_threshold,
    )
