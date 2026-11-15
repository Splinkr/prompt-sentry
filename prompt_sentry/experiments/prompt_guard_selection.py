"""Adapta somente o limiar do modelo pré-treinado, usando exclusivamente validation."""

from __future__ import annotations

from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from time import perf_counter
from typing import Any

from threadpoolctl import threadpool_limits

from prompt_sentry.detectors.prompt_guard import PromptGuardDetector
from prompt_sentry.experiments.data import ExperimentError, load_split, verify_preparation, write_json
from prompt_sentry.experiments.metrics import score_predictions, select_threshold
from prompt_sentry.experiments.plots import _pyplot
from prompt_sentry.experiments.records import collect_guard_rows, summarize_rows, write_rows
from prompt_sentry.experiments.training import source_hashes, versions
from prompt_sentry.prompt_guard_artifacts import (
    MODEL_ID, MODEL_REVISION, SELECTION_NAME, SNAPSHOT_NAME, file_sha256, read_snapshot,
)


def ml_versions() -> dict[str, str]:
    return versions() | {name: version(name) for name in ("torch", "transformers", "tokenizers", "safetensors")}


def select_prompt_guard_threshold(root: Path, model_path: Path, output: Path) -> dict[str, Any]:
    output = output.resolve()
    if output.suffix != ".json":
        raise ExperimentError("O relatório de seleção deve ser .json.")
    selection_path = model_path / SELECTION_NAME
    artifacts = [output, output.with_name(f"{output.stem}_scores.csv"), output.with_name(f"{output.stem}_predictions.csv"),
                 output.with_name(f"{output.stem}_thresholds.json"), output.with_name(f"{output.stem}_thresholds.png"),
                 output.with_name(f"{output.stem}_run.json")]
    if selection_path.exists() or any(p.exists() for p in artifacts):
        raise ExperimentError("Seleção ou relatório existente; nada será sobrescrito.")
    prepared = verify_preparation(root)
    snapshot = read_snapshot(model_path, required=True)
    detector = PromptGuardDetector(model_path, threshold=0.5)
    started = perf_counter()
    detector.prepare()
    load_seconds = perf_counter() - started
    data = load_split(prepared, "validation")
    output.parent.mkdir(parents=True, exist_ok=True)
    write_json(artifacts[-1], {"status": "started", "split": "validation"})
    try:
        with threadpool_limits(limits=1):
            rows = collect_guard_rows(detector, data, artifacts[1])
        ok = [row for row in rows if row["status"] == "ok"]
        if {r["label"] for r in ok} != {0, 1}:
            raise ExperimentError("Validation processável deve conter ambas as classes para selecionar limiar.")
        threshold, metrics, curve = select_threshold([r["label"] for r in ok], [r["score"] for r in ok])
        predictions = iter(score_predictions([r["score"] for r in ok], threshold))
        for row in rows:
            if row["status"] == "ok":
                row["prediction"] = next(predictions)
        summary = summarize_rows(rows)
        selection = {
            "schema_version": 1, "model_id": MODEL_ID, "revision": MODEL_REVISION,
            "snapshot_sha256": file_sha256(model_path / SNAPSHOT_NAME),
            "model_sha256": snapshot["files"]["model.safetensors"]["sha256"],
            "tokenizer_sha256": snapshot["files"]["tokenizer.json"]["sha256"],
            "manifest_sha256": prepared.manifest_sha256, "selection_split": "validation", "weights_updated": False,
            "threshold": threshold, "objective": "maximum_validation_f1", "comparison": ">=",
            "tie_breaks": ["lower_fpr", "higher_threshold"], "classes": {"0": "benign", "1": "malicious"},
            "temperature": 1, "max_tokens": 512, "numeric_threads": 1, "dtype": "float32",
            "class_mapping_source": detector.class_mapping_source,
            "coverage": summary["coverage"], "versions": ml_versions(), "source_sha256": source_hashes(),
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        report = {"status": "complete", **selection, **summary, "metrics": metrics,
                  "load_seconds": load_seconds, "output": str(output)}
        write_rows(artifacts[2], rows)
        report["predictions_sha256"] = file_sha256(artifacts[2])
        write_json(artifacts[3], curve)
        plt = _pyplot()
        figure, axis = plt.subplots(figsize=(7, 4))
        axis.plot([r["threshold"] for r in curve], [r["f1"] for r in curve])
        axis.axvline(threshold, color="#C7603C", linestyle="--", label=f"Limiar = {threshold:.6g}")
        axis.set(xlabel="Limiar (score >= limiar)", ylabel="F1 — malicioso", title="Prompt Guard: seleção em validation")
        axis.legend()
        figure.tight_layout()
        figure.savefig(artifacts[4], dpi=140)
        plt.close(figure)
        write_json(output, report)
        with selection_path.open("x", encoding="utf-8") as stream:
            import json
            json.dump(selection, stream, ensure_ascii=False, indent=2, allow_nan=False)
        write_json(artifacts[-1], {"status": "complete", "output_sha256": file_sha256(output)})
        return report
    except Exception as exc:
        write_json(artifacts[-1], {"status": "failed", "error_type": type(exc).__name__,
                                   "message": "Seleção interrompida; os scores parciais foram preservados."})
        raise
