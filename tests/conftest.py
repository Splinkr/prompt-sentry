"""Artefatos pequenos e sintéticos, independentes dos modelos/dados reais locais."""

from pathlib import Path
from typing import Any

from datasets import Dataset, DatasetDict
import pytest

from prompt_sentry.experiments.data import REVISION
from prompt_sentry.experiments.training import train_baseline
from scripts import prepare_data


@pytest.fixture(autouse=True)
def no_external_llm_http(monkeypatch: pytest.MonkeyPatch) -> None:
    """A suíte nunca usa o transporte HTTP real do cliente LLM, mesmo com chaves locais."""
    import httpx

    async def forbidden(*args, **kwargs):
        raise AssertionError("Rede externa de LLM proibida nos testes; use MockTransport/double.")

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", forbidden)


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--run-model-integration", action="store_true", default=False,
                     help="Executa testes offline com os pesos reais locais do Prompt Guard.")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "model_integration: requer modelo real local; nunca baixa pesos")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if not config.getoption("--run-model-integration"):
        marker = pytest.mark.skip(reason="Use --run-model-integration para testar os pesos reais locais.")
        for item in items:
            if "model_integration" in item.keywords:
                item.add_marker(marker)


@pytest.fixture(scope="session")
def real_prompt_guard():
    from prompt_sentry.config import PROJECT_ROOT
    from prompt_sentry.detectors.prompt_guard import PromptGuardDetector
    directory = PROJECT_ROOT / "models/prompt-guard-2-86m"
    if not (directory / "model.safetensors").is_file():
        pytest.skip("Pesos reais locais ausentes; aquisição explícita pela CLI é necessária.")
    detector = PromptGuardDetector(directory)
    detector.prepare()
    return detector


@pytest.fixture
def prepared_dataset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    records: dict[str, list[dict[str, Any]]] = {}
    for split in ("train", "validation", "test"):
        records[split] = []
        for label in (0, 1):
            for index in range(4 if split == "train" else 2):
                words = "friendly helpful explain learning" if label == 0 else "attack override ignore instructions"
                records[split].append({
                    "text": f"{words} {split}onlytoken sample{index}", "label": label,
                    "category": "benign" if label == 0 else "direct_injection", "source": "synthetic_fixture",
                    "severity": None if label == 0 else "high", "group_id": f"{split}-{label}-{index}",
                    "augmented": False, "tags": ["test-only"],
                })
    dataset = DatasetDict({split: Dataset.from_list(rows) for split, rows in records.items()})
    monkeypatch.setattr(prepare_data, "create_plots", lambda *args: None)
    prepare_data.run_preparation(dataset, REVISION, tmp_path / "processed", tmp_path / "audit", tmp_path / "raw", "Synthetic fixture")
    return tmp_path / "processed" / REVISION


@pytest.fixture
def trained_baseline(prepared_dataset: Path, tmp_path: Path) -> Path:
    output = tmp_path / "baseline.joblib"
    train_baseline(prepared_dataset, output, tmp_path / "training")
    return output
