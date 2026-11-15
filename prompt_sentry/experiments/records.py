"""Registros completos de cobertura, incluindo rejeições esperadas."""

from collections import Counter
import csv
from pathlib import Path
import sys
from time import perf_counter
from typing import Any

from prompt_sentry.detectors.base import TokenLimitExceededError
from prompt_sentry.experiments.data import SplitData
from prompt_sentry.experiments.metrics import binary_metrics, latency_summary

FIELDS = ["row_id", "label", "status", "token_count", "score", "prediction", "reason", "latency_ms"]


def coverage_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    ok = [row for row in rows if row["status"] == "ok"]
    rejected = [row for row in rows if row["status"] != "ok"]
    return {"total": len(rows), "processed": len(ok), "rejected": len(rejected),
            "fraction": len(ok) / len(rows) if rows else None,
            "reasons": dict(Counter(row["reason"] for row in rejected)),
            "by_label": {str(label): {"total": sum(r["label"] == label for r in rows),
                                      "processed": sum(r["label"] == label for r in ok),
                                      "rejected": sum(r["label"] == label for r in rejected)} for label in (0, 1)}}


def summarize_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    ok = [row for row in rows if row["status"] == "ok"]
    rejected = [row for row in rows if row["status"] != "ok"]
    return {"coverage": coverage_summary(rows),
            "metrics": binary_metrics([r["label"] for r in ok], [r["prediction"] for r in ok]) if ok else None,
            "latency": latency_summary([r["latency_ms"] for r in ok]) if ok else None,
            "rejection_latency": latency_summary([r["latency_ms"] for r in rejected]) if rejected else None}


def collect_guard_rows(detector: Any, data: SplitData, output: Path) -> list[dict[str, Any]]:
    rows = []
    with output.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        for row_id, text, label in zip(data.row_ids, data.texts, data.labels):
            count = detector.token_count(text)  # Auditoria fora do intervalo; detect tokeniza novamente, sem truncar.
            started = perf_counter()
            try:
                detection = detector.detect(text)
                row = {"row_id": row_id, "label": label, "status": "ok", "token_count": count,
                       "score": detection.score, "prediction": int(detection.classification.value == "malicious"), "reason": ""}
            except TokenLimitExceededError as exc:
                row = {"row_id": row_id, "label": label, "status": "not_processed", "token_count": exc.token_count,
                       "score": None, "prediction": None, "reason": "token_limit_exceeded"}
            row["latency_ms"] = (perf_counter() - started) * 1000
            rows.append(row)
            writer.writerow(row)
            stream.flush()
            if len(rows) % 100 == 0 or len(rows) == len(data.row_ids):
                print(f"Analisados {len(rows)}/{len(data.row_ids)} registros; rejeições: "
                      f"{sum(r['status'] != 'ok' for r in rows)}", file=sys.stderr, flush=True)
    return rows


def write_rows(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
