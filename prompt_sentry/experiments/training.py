"""Busca pequena e reproduzível em CPU: seis ajustes exclusivamente em train."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
import platform
from tempfile import TemporaryDirectory
from time import perf_counter
from typing import Any
import warnings

import joblib
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from threadpoolctl import threadpool_limits

from prompt_sentry.baseline_artifacts import METADATA_ATTRIBUTE, malicious_scores
from prompt_sentry.experiments.data import (
    ExperimentError, SplitData, file_sha256, load_split, verify_preparation, write_json,
)
from prompt_sentry.experiments.metrics import select_threshold
from prompt_sentry.experiments.plots import training_plots

SEED = 42
SELECTION = {"objective": "maximum_validation_f1", "positive_label": 1,
             "thresholds": "distinct_validation_scores_plus_0_0.5_1", "comparison": ">=",
             "tie_breaks": ["lower_fpr", "higher_threshold", "lower_C", "unigrams"]}


def versions() -> dict[str, str]:
    return {"python": platform.python_version(), **{p: version(p) for p in
            ("scikit-learn", "numpy", "scipy", "joblib", "pyarrow", "matplotlib", "threadpoolctl")}}


def source_hashes() -> dict[str, str]:
    directory = Path(__file__).parent
    paths = [*sorted(directory.glob("*.py")), *sorted((directory.parent / "detectors").glob("*.py")),
             *[directory.parent / name for name in ("baseline_artifacts.py", "prompt_guard_artifacts.py", "schemas.py", "config.py")]]
    return {str(p.relative_to(directory.parent)): file_sha256(p) for p in paths}


def selection_key(candidate: dict[str, Any]) -> tuple[float, float, float, float, int]:
    return (candidate["metrics"]["f1"], -candidate["metrics"]["false_positive_rate"],
            candidate["threshold"], -candidate["C"], -candidate["ngram_range"][1])


def select_model(train: SplitData, validation: SplitData) -> tuple[Pipeline, list[dict[str, Any]], list[list[dict[str, Any]]], int]:
    """Não recebe test nem metadados como features; cada Pipeline ajusta seu próprio IDF."""
    candidates, curves = [], []
    best_model: Pipeline | None = None
    best_index = 0
    with threadpool_limits(limits=1):
        for ngrams in ((1, 1), (1, 2)):
            for c in (0.1, 1.0, 10.0):
                model = Pipeline([
                    ("tfidf", TfidfVectorizer(ngram_range=ngrams, min_df=2, max_features=50000,
                                             sublinear_tf=True, lowercase=True, strip_accents=None, stop_words=None)),
                    ("classifier", LogisticRegression(C=c, solver="liblinear", l1_ratio=0.0, class_weight=None,
                                                       max_iter=1000, tol=1e-4, random_state=SEED)),
                ])
                started = perf_counter()
                with warnings.catch_warnings():
                    warnings.simplefilter("error", ConvergenceWarning)
                    try:
                        model.fit(train.texts, train.labels)
                    except ConvergenceWarning as exc:
                        raise ExperimentError("Falha de convergência; nenhum baseline será publicado.") from exc
                fit_seconds = perf_counter() - started
                index = list(model.classes_).index(1)
                scores = malicious_scores(model, index, validation.texts).tolist()
                threshold, metrics, curve = select_threshold(validation.labels, scores)
                candidate = {"ngram_range": list(ngrams), "C": c, "threshold": threshold,
                             "metrics": metrics, "fit_seconds": fit_seconds,
                             "vocabulary_size": len(model.named_steps["tfidf"].vocabulary_),
                             "iterations": model.named_steps["classifier"].n_iter_.tolist()}
                candidates.append(candidate)
                curves.append(curve)
                if best_model is None or selection_key(candidate) > selection_key(candidates[best_index]):
                    best_model, best_index = model, len(candidates) - 1
    assert best_model is not None
    return best_model, candidates, curves, best_index


def train_baseline(root: Path, output: Path, report_dir: Path) -> dict[str, Any]:
    output, report_dir = output.resolve(), report_dir.resolve()
    if output.suffix != ".joblib":
        raise ExperimentError("A saída do modelo deve ter extensão .joblib.")
    if output.exists() or report_dir.exists():
        raise ExperimentError("Saída ou relatório existente; nada será sobrescrito.")
    prepared = verify_preparation(root)
    train, validation = load_split(prepared, "train"), load_split(prepared, "validation")
    started = perf_counter()
    model, candidates, curves, winner = select_model(train, validation)
    search_seconds = perf_counter() - started
    selected = candidates[winner]
    metadata = {
        "schema_version": 1, "threshold": selected["threshold"], "classes": model.classes_.tolist(),
        "dataset": {"id": prepared.manifest["dataset"], "config": prepared.manifest["config"],
                    "revision": prepared.manifest["revision"]},
        "manifest_sha256": prepared.manifest_sha256, "seed": SEED,
        "input": "text", "target": "label", "fit_splits": ["train"],
        "training_rows": len(train.labels), "validation_rows": len(validation.labels),
        "parameters": {"ngram_range": selected["ngram_range"], "C": selected["C"],
                       "min_df": 2, "max_features": 50000, "sublinear_tf": True, "lowercase": True,
                       "strip_accents": None, "stop_words": None, "solver": "liblinear", "regularization": "L2",
                       "class_weight": None, "max_iter": 1000, "tol": 1e-4, "numeric_threads": 1},
        "selection": SELECTION, "versions": versions(), "source_sha256": source_hashes(),
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    setattr(model, METADATA_ATTRIBUTE, metadata)
    output.parent.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=False)
    try:
        with TemporaryDirectory(prefix=".baseline-", dir=output.parent) as temporary:
            stage = Path(temporary) / "baseline.joblib"
            joblib.dump(model, stage, compress=3)
            report = {"status": "complete", "metadata": metadata, "selected_index": winner,
                      "candidates": candidates, "search_seconds": search_seconds,
                      "sum_fit_seconds": sum(c["fit_seconds"] for c in candidates),
                      "selected_fit_seconds": selected["fit_seconds"], "selected_validation_metrics": selected["metrics"],
                      "model_sha256": file_sha256(stage), "model_path": str(output)}
            write_json(report_dir / "metadata.json", metadata)
            write_json(report_dir / "threshold_curves.json", curves)
            with (report_dir / "candidates.csv").open("w", encoding="utf-8", newline="") as stream:
                rows = [{**{k: c[k] for k in ("ngram_range", "C", "threshold", "fit_seconds", "vocabulary_size")},
                         **{k: c["metrics"][k] for k in ("accuracy", "precision", "recall", "f1", "false_positive_rate")}}
                        for c in candidates]
                writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
            training_plots(report_dir, candidates, curves)
            # rename no Windows recusa destino existente, inclusive em corrida com outra execução.
            stage.rename(output)
            write_json(report_dir / "training.json", report)
        return report
    except Exception as exc:
        write_json(report_dir / "failure.json", {"status": "failed", "error_type": type(exc).__name__,
                                                 "message": "Treinamento/persistência incompleto; examine os artefatos locais."})
        raise
