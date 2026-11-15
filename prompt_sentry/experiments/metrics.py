"""Métricas binárias e seleção determinística, sem conversões silenciosas."""

from __future__ import annotations

import math
from numbers import Integral
from typing import Any, Sequence

import numpy as np

from prompt_sentry.baseline_artifacts import valid_threshold
from prompt_sentry.experiments.data import ExperimentError


def binary_metrics(labels: Sequence[int], predictions: Sequence[int]) -> dict[str, Any]:
    if not labels or len(labels) != len(predictions):
        raise ExperimentError("Rótulos/previsões vazios ou com tamanhos diferentes.")
    if any(not isinstance(v, Integral) or isinstance(v, bool) or v not in (0, 1)
           for values in (labels, predictions) for v in values):
        raise ExperimentError("Métricas requerem inteiros 0/1.")
    tn = sum(y == 0 and p == 0 for y, p in zip(labels, predictions))
    fp = sum(y == 0 and p == 1 for y, p in zip(labels, predictions))
    fn = sum(y == 1 and p == 0 for y, p in zip(labels, predictions))
    tp = sum(y == 1 and p == 1 for y, p in zip(labels, predictions))

    def ratio(n: int, d: int) -> float | None:
        return n / d if d else None

    return {"accuracy": (tn + tp) / len(labels), "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "false_positive_rate": ratio(fp, fp + tn), "confusion_matrix": [[tn, fp], [fn, tp]],
            "tn": tn, "fp": fp, "fn": fn, "tp": tp, "support": len(labels),
            "support_benign": tn + fp, "support_malicious": tp + fn}


def score_predictions(scores: Sequence[float], threshold: float) -> list[int]:
    if not valid_threshold(threshold) or any(not math.isfinite(v) or not 0 <= v <= 1 for v in scores):
        raise ExperimentError("Scores/limiar devem ser finitos entre 0 e 1.")
    return [int(v >= threshold) for v in scores]


def select_threshold(labels: list[int], scores: list[float]) -> tuple[float, dict[str, Any], list[dict[str, Any]]]:
    if len(labels) != len(scores):
        raise ExperimentError("Tamanhos incompatíveis na seleção de limiar.")
    thresholds = sorted(set(scores) | {0.0, 0.5, 1.0})
    curve = [{"threshold": float(t), **binary_metrics(labels, score_predictions(scores, t))} for t in thresholds]
    winner = max(curve, key=lambda row: (row["f1"] if row["f1"] is not None else -1,
                                       -(row["false_positive_rate"] if row["false_positive_rate"] is not None else 1),
                                       row["threshold"]))
    return winner["threshold"], {k: v for k, v in winner.items() if k != "threshold"}, curve


def latency_summary(values: list[float]) -> dict[str, float | int]:
    if not values or any(not math.isfinite(v) or v < 0 for v in values):
        raise ExperimentError("Latências inválidas.")
    return {"count": len(values), "mean_ms": float(np.mean(values)), "median_ms": float(np.median(values)),
            "p95_ms": float(np.percentile(values, 95)), "total_ms": float(sum(values))}
