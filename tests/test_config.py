from pathlib import Path

import pytest

from prompt_sentry.config import PROJECT_ROOT, Settings, get_settings


@pytest.mark.parametrize("threshold", [-0.1, 1.1, float("nan"), float("inf")])
def test_rejects_invalid_threshold(threshold: float) -> None:
    with pytest.raises(ValueError, match="THRESHOLD"):
        Settings(model_threshold=threshold)


def test_environment_paths_and_threshold(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPT_SENTRY_BASELINE_PATH", "models/custom.joblib")
    monkeypatch.setenv("PROMPT_SENTRY_MODEL_THRESHOLD", "0.75")
    config = get_settings()
    assert config.baseline_path == PROJECT_ROOT / Path("models/custom.joblib")
    assert config.model_threshold == 0.75


def test_invalid_environment_threshold(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPT_SENTRY_MODEL_THRESHOLD", "invalid")
    with pytest.raises(ValueError, match="THRESHOLD"):
        get_settings()


def test_default_threshold_is_automatic(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PROMPT_SENTRY_MODEL_THRESHOLD", raising=False)
    monkeypatch.setattr("prompt_sentry.config.load_dotenv", lambda *args, **kwargs: None)
    assert get_settings().model_threshold is None
