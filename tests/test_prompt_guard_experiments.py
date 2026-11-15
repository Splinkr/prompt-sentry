"""Contratos com dados/pesos simulados, independentes de autenticação e downloads."""

import csv
import json
from pathlib import Path

import pytest

from prompt_sentry.detectors.base import TokenLimitExceededError
from prompt_sentry.experiments import prompt_guard_evaluation as pg_eval, prompt_guard_selection as pg_select
from prompt_sentry.experiments.comparison import compare_detectors
from prompt_sentry.experiments.data import ExperimentError, verify_preparation, write_json
from prompt_sentry.experiments.evaluation import evaluate
from prompt_sentry.prompt_guard_artifacts import (
    MODEL_FILES, MODEL_ID, MODEL_REVISION, SELECTION_NAME, SNAPSHOT_NAME, file_sha256, read_selection, read_snapshot,
)
from prompt_sentry.schemas import Classification, DetectionResult, ScoreKind


@pytest.fixture
def guard_snapshot(tmp_path: Path) -> Path:
    directory = tmp_path / "guard"
    directory.mkdir()
    for name in MODEL_FILES:
        (directory / name).write_text(name, encoding="utf-8")
    files = {name: {"bytes": (directory / name).stat().st_size, "sha256": file_sha256(directory / name)} for name in MODEL_FILES}
    write_json(directory / SNAPSHOT_NAME, {"schema_version": 1, "status": "complete", "model_id": MODEL_ID,
               "revision": MODEL_REVISION, "files": files, "total_bytes": sum(v["bytes"] for v in files.values())})
    return directory


@pytest.fixture
def fake_guard(monkeypatch: pytest.MonkeyPatch):
    calls = []

    class FakeGuard:
        limit = 512
        class_mapping_source = "synthetic_test_fixture"

        def __init__(self, directory, threshold=None):
            self.directory = directory
            self.threshold = threshold

        def prepare(self):
            self.snapshot = read_snapshot(self.directory, required=True)
            self.selection = read_selection(self.directory, self.snapshot)
            if self.threshold is None:
                self.threshold = self.selection["threshold"] if self.selection else 0.5

        def token_count(self, text):
            return 513 if "sample1" in text else 8

        def detect(self, text):
            calls.append(text)
            count = self.token_count(text)
            if count > 512:
                raise TokenLimitExceededError(count)
            score = 0.1 if "friendly" in text else 0.9
            return DetectionResult("prompt_guard", Classification.MALICIOUS if score >= self.threshold else Classification.BENIGN,
                                   score, ScoreKind.MODEL_SCORE, ("synthetic",))

    monkeypatch.setattr(pg_select, "PromptGuardDetector", FakeGuard)
    monkeypatch.setattr(pg_eval, "PromptGuardDetector", FakeGuard)
    monkeypatch.setattr(pg_select, "ml_versions", lambda: {"fixture": "synthetic"})
    monkeypatch.setattr(pg_eval, "ml_versions", lambda: {"fixture": "synthetic"})
    return calls


def test_selection_uses_validation_and_freezes_metadata(prepared_dataset: Path, guard_snapshot: Path,
                                                      fake_guard: list, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prepared = verify_preparation(prepared_dataset)
    monkeypatch.setattr(pg_select, "verify_preparation", lambda _: prepared)
    splits = []
    original = pg_select.load_split

    def spy(data, split):
        splits.append(split)
        assert split == "validation"
        return original(data, split)

    monkeypatch.setattr(pg_select, "load_split", spy)
    report = pg_select.select_prompt_guard_threshold(prepared_dataset, guard_snapshot, tmp_path / "validation/metrics.json")
    assert splits == ["validation"]
    assert len(fake_guard) == 4 and all("validationonlytoken" in t for t in fake_guard)
    assert report["threshold"] == 0.9 and report["metrics"]["f1"] == 1
    assert report["coverage"]["processed"] == report["coverage"]["rejected"] == 2
    selection = read_selection(guard_snapshot, read_snapshot(guard_snapshot))
    assert selection["weights_updated"] is False and selection["selection_split"] == "validation"
    assert read_snapshot(guard_snapshot)["files"]["model.safetensors"]["sha256"] == report["model_sha256"]
    with pytest.raises(ExperimentError, match="existente"):
        pg_select.select_prompt_guard_threshold(prepared_dataset, guard_snapshot, tmp_path / "other.json")


def test_evaluation_records_coverage_and_does_not_repeat_test(prepared_dataset: Path, guard_snapshot: Path,
                                                           fake_guard: list, tmp_path: Path) -> None:
    pg_select.select_prompt_guard_threshold(prepared_dataset, guard_snapshot, tmp_path / "val.json")
    fake_guard.clear()
    output = tmp_path / "test/metrics.json"
    report = evaluate(prepared_dataset, output, "prompt_guard", guard_snapshot, "test")
    assert report["coverage"]["fraction"] == 0.5 and report["coverage"]["total"] == 4
    assert report["metrics"]["support"] == 2 and report["metrics"]["confusion_matrix"] == [[1, 0], [0, 1]]
    assert report["rejection_latency"]["count"] == 2
    assert sum("testonlytoken" in text for text in fake_guard) == 4
    with output.with_name("metrics_predictions.csv").open(encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 4
    assert all(not r["score"] and not r["prediction"] and r["token_count"] == "513" for r in rows if r["status"] != "ok")
    calls = len(fake_guard)
    assert evaluate(prepared_dataset, tmp_path / "cached.json", "prompt_guard", guard_snapshot, "test")["reused"]
    assert len(fake_guard) == calls
    selection_path = guard_snapshot / SELECTION_NAME
    selection = json.loads(selection_path.read_text(encoding="utf-8"))
    write_json(selection_path, selection | {"threshold": 0.8})
    with pytest.raises(ExperimentError, match="consumido"):
        evaluate(prepared_dataset, tmp_path / "different.json", "prompt_guard", guard_snapshot, "test")


def test_unexpected_error_preserves_partial_and_blocks_retry(prepared_dataset: Path, guard_snapshot: Path,
                                                           fake_guard: list, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pg_select.select_prompt_guard_threshold(prepared_dataset, guard_snapshot, tmp_path / "val.json")
    cls = pg_eval.PromptGuardDetector
    original = cls.detect

    def fail(self, text):
        if "testonlytoken sample1" in text:
            raise RuntimeError("synthetic failure")
        return original(self, text)

    monkeypatch.setattr(cls, "detect", fail)
    output = tmp_path / "failed/metrics.json"
    with pytest.raises(RuntimeError):
        evaluate(prepared_dataset, output, "prompt_guard", guard_snapshot, "test")
    assert not output.exists()
    status = json.loads(output.with_name("metrics_run.json").read_text(encoding="utf-8"))
    assert status["status"] == "failed"
    with output.with_name("metrics_predictions.csv").open(encoding="utf-8") as stream:
        assert len(list(csv.DictReader(stream))) == 1
    with pytest.raises(ExperimentError, match="consumido"):
        evaluate(prepared_dataset, tmp_path / "retry.json", "prompt_guard", guard_snapshot, "test")


def test_selection_requires_both_classes(prepared_dataset: Path, guard_snapshot: Path, fake_guard: list,
                                       tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = pg_select.load_split

    def single(prepared, split):
        data = original(prepared, split)
        return type(data)(data.row_ids[:2], data.texts[:2], data.labels[:2])

    monkeypatch.setattr(pg_select, "load_split", single)
    with pytest.raises(ExperimentError, match="ambas as classes"):
        pg_select.select_prompt_guard_threshold(prepared_dataset, guard_snapshot, tmp_path / "val.json")
    assert not (guard_snapshot / SELECTION_NAME).exists()


def test_comparison_joins_ids_and_preserves_baseline(prepared_dataset: Path, guard_snapshot: Path,
                                                  fake_guard: list, trained_baseline: Path, tmp_path: Path) -> None:
    pg_select.select_prompt_guard_threshold(prepared_dataset, guard_snapshot, tmp_path / "val.json")
    paths = {name: tmp_path / name / "metrics.json" for name in ("baseline", "rules", "prompt_guard")}
    evaluate(prepared_dataset, paths["baseline"], "baseline", trained_baseline, "test")
    evaluate(prepared_dataset, paths["rules"], "rules", split="test")
    evaluate(prepared_dataset, paths["prompt_guard"], "prompt_guard", guard_snapshot, "test")
    before = file_sha256(paths["baseline"])
    calls = len(fake_guard)
    report = compare_detectors(prepared_dataset, paths, tmp_path / "comparison/metrics.json")
    assert report["common_count"] == 2
    assert all(v["metrics"]["support"] == 2 for v in report["common"].values())
    assert report["individual"]["baseline"]["metrics"]["support"] == 4
    assert report["individual"]["prompt_guard"]["metrics"]["support"] == 2
    assert len(fake_guard) == calls and before == file_sha256(paths["baseline"])
    with pytest.raises(ExperimentError, match="existente"):
        compare_detectors(prepared_dataset, paths, tmp_path / "comparison/metrics.json")
    pg_path = paths["prompt_guard"].with_name("metrics_predictions.csv")
    with pg_path.open(encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    rows[0]["row_id"] = "test:999"
    with pg_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    old = json.loads(paths["prompt_guard"].read_text(encoding="utf-8"))
    write_json(paths["prompt_guard"], old | {"predictions_sha256": file_sha256(pg_path)})
    with pytest.raises(ExperimentError, match="ID ou rótulo"):
        compare_detectors(prepared_dataset, paths, tmp_path / "invalid.json")


@pytest.mark.parametrize("change", [{"threshold": True}, {"threshold": -1}, {"weights_updated": True},
                                     {"selection_split": "test"}, {"snapshot_sha256": "invalid"}])
def test_invalid_selection_metadata(prepared_dataset: Path, guard_snapshot: Path, fake_guard: list,
                                    tmp_path: Path, change: dict) -> None:
    pg_select.select_prompt_guard_threshold(prepared_dataset, guard_snapshot, tmp_path / "val.json")
    path = guard_snapshot / SELECTION_NAME
    write_json(path, json.loads(path.read_text(encoding="utf-8")) | change)
    with pytest.raises(ValueError, match="inválida/incompatível"):
        read_selection(guard_snapshot, read_snapshot(guard_snapshot))
