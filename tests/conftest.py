"""Artefatos pequenos e sintéticos, independentes dos modelos/dados reais locais."""

from pathlib import Path
from typing import Any

from datasets import Dataset, DatasetDict
import pytest

from prompt_sentry.experiments.data import REVISION
from prompt_sentry.experiments.training import train_baseline
from scripts import prepare_data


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
