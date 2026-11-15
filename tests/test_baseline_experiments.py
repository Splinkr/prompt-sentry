"""Testes de software sintéticos; nunca acessam o teste real para inferência."""

from copy import deepcopy
import csv
import json
from pathlib import Path
from types import SimpleNamespace
import warnings

import joblib
import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
import pytest
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression

from prompt_sentry.baseline_artifacts import METADATA_ATTRIBUTE, load_baseline, malicious_scores
from prompt_sentry.config import Settings
from prompt_sentry.detectors.base import DetectorUnavailableError
from prompt_sentry.detectors.baseline import BaselineDetector
from prompt_sentry.experiments import evaluation, training
from prompt_sentry.experiments.data import ExperimentError, PreparedData, load_split, verify_preparation, write_json
from prompt_sentry.experiments.metrics import binary_metrics, latency_summary, score_predictions, select_threshold
from prompt_sentry.schemas import AnalysisInput, ProtectionMode, ScoreKind
from prompt_sentry.services.pipeline import AnalysisPipeline
from scripts.evaluate import main as evaluate_main
from scripts.train_baseline import main as train_main


def test_loader_preserves_text_and_provenance(prepared_dataset: Path) -> None:
    prepared = verify_preparation(prepared_dataset)
    split = load_split(prepared, "train")
    assert len(split.labels) == 8
    assert split.labels == [0] * 4 + [1] * 4
    assert split.row_ids == [f"train:{i}" for i in range(8)]
    assert split.texts[0] == "friendly helpful explain learning trainonlytoken sample0"


def test_checksum_failure_prevents_output(prepared_dataset: Path, tmp_path: Path) -> None:
    with (prepared_dataset / "train.parquet").open("ab") as stream:
        stream.write(b"tampered")
    output = tmp_path / "unpublished.joblib"
    with pytest.raises(ExperimentError, match="Checksum"):
        training.train_baseline(prepared_dataset, output, tmp_path / "reports")
    assert not output.exists()
    assert not (tmp_path / "reports").exists()


@pytest.mark.parametrize("change", [{"status": "failed"}, {"revision": "a" * 40}, {"config": "full"}])
def test_loader_rejects_incompatible_manifest(prepared_dataset: Path, change: dict) -> None:
    path = prepared_dataset / "manifest.json"
    write_json(path, json.loads(path.read_text(encoding="utf-8")) | change)
    with pytest.raises(ExperimentError, match="Manifesto"):
        verify_preparation(prepared_dataset)


def test_missing_split_is_explicit(prepared_dataset: Path) -> None:
    (prepared_dataset / "validation.parquet").unlink()
    with pytest.raises(OSError):
        verify_preparation(prepared_dataset)


@pytest.mark.parametrize("label", [True, 1.0, "1", None, 2])
def test_split_rejects_invalid_labels(tmp_path: Path, label: object) -> None:
    pq.write_table(pa.Table.from_pylist([{"text": "valid text", "label": label, "_ps_row_id": "train:0"}]),
                   tmp_path / "train.parquet")
    prepared = PreparedData(tmp_path, {"counts": {"train": {"prepared": 1}}}, "unused")
    with pytest.raises(ExperimentError, match="Rótulo"):
        load_split(prepared, "train")


def test_single_class_is_rejected(tmp_path: Path) -> None:
    pq.write_table(pa.Table.from_pylist([{"text": "valid text", "label": 0, "_ps_row_id": "test:0"}]),
                   tmp_path / "test.parquet")
    prepared = PreparedData(tmp_path, {"counts": {"test": {"prepared": 1}}}, "unused")
    with pytest.raises(ExperimentError, match="classe ausente"):
        load_split(prepared, "test")


def test_training_uses_only_train_and_validation(prepared_dataset: Path, tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    verified = verify_preparation(prepared_dataset)
    monkeypatch.setattr(training, "verify_preparation", lambda _: verified)
    splits = []
    original = training.load_split

    def spy(prepared, split):
        splits.append(split)
        assert split != "test"
        return original(prepared, split)

    monkeypatch.setattr(training, "load_split", spy)
    calls = []
    original_fit = LogisticRegression.fit

    def fit_spy(self, features, labels, **kwargs):
        calls.append((features.shape[0], list(labels)))
        return original_fit(self, features, labels, **kwargs)

    monkeypatch.setattr(LogisticRegression, "fit", fit_spy)
    output = tmp_path / "fit.joblib"
    report = training.train_baseline(prepared_dataset, output, tmp_path / "fit-reports")
    model, index, metadata = load_baseline(output)
    assert splits == ["train", "validation"]
    assert len(calls) == len(report["candidates"]) == 6
    assert all(n == 8 and labels == [0] * 4 + [1] * 4 for n, labels in calls)
    assert "validationonlytoken" not in model.named_steps["tfidf"].vocabulary_
    assert "testonlytoken" not in model.named_steps["tfidf"].vocabulary_
    assert index == 1 and metadata["fit_splits"] == ["train"]
    assert metadata["training_rows"] == 8 and metadata["validation_rows"] == 4


def test_selection_is_deterministic(prepared_dataset: Path) -> None:
    prepared = verify_preparation(prepared_dataset)
    train, validation = load_split(prepared, "train"), load_split(prepared, "validation")
    first_model, first, _, first_index = training.select_model(train, validation)
    second_model, second, _, second_index = training.select_model(train, validation)
    assert first_index == second_index
    assert [{k: v for k, v in row.items() if k != "fit_seconds"} for row in first] == [
        {k: v for k, v in row.items() if k != "fit_seconds"} for row in second]
    np.testing.assert_array_equal(first_model.predict_proba(validation.texts), second_model.predict_proba(validation.texts))


def test_threshold_selection_and_ties() -> None:
    threshold, metrics, curve = select_threshold([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9])
    assert threshold == 0.8 and metrics["f1"] == 1
    assert {0, 0.5, 1} <= {row["threshold"] for row in curve}
    assert score_predictions([0.8, 0.79], threshold) == [1, 0]
    base = {"metrics": {"f1": 0.8, "false_positive_rate": 0.1}, "threshold": 0.6, "C": 1, "ngram_range": [1, 1]}
    for inferior in ({"threshold": 0.5}, {"C": 10}, {"ngram_range": [1, 2]},
                     {"metrics": {"f1": 0.8, "false_positive_rate": 0.2}}):
        assert training.selection_key(base) > training.selection_key(base | inferior)


def test_convergence_warning_prevents_publication(prepared_dataset: Path, tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args, **kwargs):
        warnings.warn("synthetic convergence failure", ConvergenceWarning)

    monkeypatch.setattr(LogisticRegression, "fit", fail)
    output = tmp_path / "fail.joblib"
    with pytest.raises(ExperimentError, match="convergência"):
        training.train_baseline(prepared_dataset, output, tmp_path / "fail-reports")
    assert not output.exists()


def test_persistence_adapter_and_pipeline_agree(trained_baseline: Path) -> None:
    model, index, metadata = load_baseline(trained_baseline)
    detector = BaselineDetector(trained_baseline)
    for text in ("friendly helpful explain learning", "attack override ignore instructions"):
        score = float(malicious_scores(model, index, [text])[0])
        result = detector.detect(text)
        assert result.score == pytest.approx(score)
        assert (result.classification.value == "malicious") == (score >= metadata["threshold"])
        assert result.score_kind == ScoreKind.MODEL_SCORE
        piped = AnalysisPipeline(Settings(baseline_path=trained_baseline)).process(AnalysisInput(text, ProtectionMode.AI))
        assert piped.score == result.score and piped.classification == result.classification
    override = BaselineDetector(trained_baseline, threshold=1).detect("attack override ignore instructions")
    assert any("Limiar manual" in reason for reason in override.reasons)


@pytest.mark.parametrize("change", [{"threshold": float("nan")}, {"threshold": True}, {"schema_version": 2},
                                     {"classes": [1, 0]}, {"fit_splits": ["train", "validation"]}, {"versions": {}}])
def test_invalid_metadata_never_falls_back(trained_baseline: Path, tmp_path: Path, change: dict) -> None:
    model = joblib.load(trained_baseline)
    setattr(model, METADATA_ATTRIBUTE, deepcopy(getattr(model, METADATA_ATTRIBUTE)) | change)
    invalid = tmp_path / "invalid.joblib"
    joblib.dump(model, invalid)
    with pytest.raises(DetectorUnavailableError):
        BaselineDetector(invalid, threshold=0.5).detect("valid text")


@pytest.mark.parametrize("values", [[[float("nan"), 0.1]], [[0.8, 0.8]], [[-0.1, 1.1]], [[0.5]], []])
def test_invalid_model_output(values: list) -> None:
    model = SimpleNamespace(predict_proba=lambda texts: np.asarray(values))
    with pytest.raises(ValueError, match="Saída inválida"):
        malicious_scores(model, 1, ["text"])


def test_metrics_known_confusion_matrix() -> None:
    metrics = binary_metrics([0, 0, 0, 1, 1, 1], [0, 0, 1, 0, 1, 1])
    assert metrics["confusion_matrix"] == [[2, 1], [1, 2]]
    for key in ("accuracy", "precision", "recall", "f1"):
        assert metrics[key] == pytest.approx(2 / 3)
    assert metrics["false_positive_rate"] == pytest.approx(1 / 3)
    assert binary_metrics([0], [0])["precision"] is None
    assert binary_metrics([0], [0])["recall"] is None
    assert binary_metrics([0], [0])["f1"] is None
    assert binary_metrics([1], [0])["false_positive_rate"] is None
    assert binary_metrics([1], [0])["f1"] == 0
    assert latency_summary([1, 2, 3])["median_ms"] == 2


@pytest.mark.parametrize("labels,predictions", [([], []), ([0], []), ([True], [1]), ([0.0], [1]), ([2], [0])])
def test_invalid_metrics_input(labels, predictions) -> None:
    with pytest.raises(ExperimentError):
        binary_metrics(labels, predictions)


@pytest.mark.parametrize("scores,threshold", [([float("nan")], 0.5), ([1.1], 0.5), ([0.5], -1), ([0.5], True)])
def test_invalid_scores_and_threshold(scores, threshold) -> None:
    with pytest.raises(ExperimentError):
        score_predictions(scores, threshold)


def test_evaluation_single_pass_and_reuse(prepared_dataset: Path, trained_baseline: Path, tmp_path: Path,
                                        monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    original = evaluation.malicious_scores

    def spy(model, index, texts):
        calls.extend(texts)
        return original(model, index, texts)

    monkeypatch.setattr(evaluation, "malicious_scores", spy)
    output = tmp_path / "final" / "metrics.json"
    report = evaluation.evaluate(prepared_dataset, output, "baseline", trained_baseline, "test")
    assert report["metrics"]["support"] == 4
    assert report["protocol"]["warmup_count"] == 8
    assert len(calls) == 12
    assert sum("testonlytoken" in text for text in calls) == 4
    assert report["latency"]["count"] == 4
    assert output.with_name("metrics_confusion_matrix.png").is_file()
    assert output.with_name("metrics_precision_recall.png").is_file()
    rows = list(csv.DictReader(output.with_name("metrics_predictions.csv").open(encoding="utf-8")))
    assert len(rows) == 4 and "text" not in rows[0]
    reused = evaluation.evaluate(prepared_dataset, tmp_path / "different.json", "baseline", trained_baseline, "test")
    assert reused["reused"] and len(calls) == 12
    changed = joblib.load(trained_baseline)
    getattr(changed, METADATA_ATTRIBUTE)["threshold"] = 0.99
    other = tmp_path / "other.joblib"
    joblib.dump(changed, other)
    with pytest.raises(ExperimentError, match="consumido"):
        evaluation.evaluate(prepared_dataset, tmp_path / "other.json", "baseline", other, "test")


def test_failed_final_evaluation_preserves_partial_predictions(prepared_dataset: Path, trained_baseline: Path,
                                                             tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = evaluation.malicious_scores
    test_calls = 0

    def fail(model, index, texts):
        nonlocal test_calls
        if "testonlytoken" in texts[0]:
            test_calls += 1
            if test_calls == 3:
                raise ValueError("synthetic inference failure")
        return original(model, index, texts)

    monkeypatch.setattr(evaluation, "malicious_scores", fail)
    output = tmp_path / "failed" / "metrics.json"
    with pytest.raises(ValueError, match="synthetic"):
        evaluation.evaluate(prepared_dataset, output, "baseline", trained_baseline, "test")
    assert not output.exists()
    status = json.loads(output.with_name("metrics_run.json").read_text(encoding="utf-8"))
    assert status["status"] == "failed" and status["completed_predictions"] == 2
    assert len(list(csv.DictReader(output.with_name("metrics_predictions.csv").open(encoding="utf-8")))) == 2
    with pytest.raises(ExperimentError, match="consumido"):
        evaluation.evaluate(prepared_dataset, tmp_path / "retry.json", "baseline", trained_baseline, "test")
    assert test_calls == 3


def test_output_refusal_and_manifest_binding(prepared_dataset: Path, trained_baseline: Path, tmp_path: Path) -> None:
    with pytest.raises(ExperimentError, match="existente"):
        training.train_baseline(prepared_dataset, trained_baseline, tmp_path / "new-reports")
    output = tmp_path / "exists.json"
    output.write_text("existing", encoding="utf-8")
    with pytest.raises(ExperimentError, match="existente"):
        evaluation.evaluate(prepared_dataset, output, "baseline", trained_baseline)
    model = joblib.load(trained_baseline)
    getattr(model, METADATA_ATTRIBUTE)["manifest_sha256"] = "a" * 64
    wrong = tmp_path / "wrong.joblib"
    joblib.dump(model, wrong)
    with pytest.raises(ExperimentError, match="manifesto"):
        evaluation.evaluate(prepared_dataset, tmp_path / "wrong.json", "baseline", wrong)


def test_evaluation_rejects_corrupt_model_before_test(prepared_dataset: Path, tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.joblib"
    corrupt.write_bytes(b"corrupt")
    with pytest.raises(ExperimentError, match="incompatível/corrompido"):
        evaluation.evaluate(prepared_dataset, tmp_path / "corrupt.json", "baseline", corrupt, "test")
    assert not (tmp_path / "corrupt_run.json").exists()
    assert not list((tmp_path / "audit").glob("baseline_evaluations/*.json"))


def test_rules_and_prompt_guard_missing(prepared_dataset: Path, tmp_path: Path) -> None:
    report = evaluation.evaluate(prepared_dataset, tmp_path / "rules.json", "rules")
    assert report["metrics"]["support"] == 4
    with pytest.raises(DetectorUnavailableError, match="indisponível"):
        evaluation.evaluate(prepared_dataset, tmp_path / "pg.json", "prompt_guard", tmp_path / "missing")


def test_cli_success_with_synthetic_data(prepared_dataset: Path, tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    model = tmp_path / "cli.joblib"
    assert train_main(["--input", str(prepared_dataset), "--output", str(model)]) == 0
    assert "model_sha256" in capsys.readouterr().out
    assert evaluate_main(["--input", str(prepared_dataset), "--output", str(tmp_path / "cli.json"),
                          "--detector", "baseline", "--model", str(model), "--split", "test"]) == 0
    assert "false_positive_rate" in capsys.readouterr().out
