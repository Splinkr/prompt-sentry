"""Avaliação do Pipeline Híbrido em Cascata com rastreamento por camada."""

from __future__ import annotations

from collections import Counter
import csv
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
from time import perf_counter
from typing import Any

from threadpoolctl import threadpool_limits

from prompt_sentry.config import Settings
from prompt_sentry.detectors.base import DetectorUnavailableError, TokenLimitExceededError
from prompt_sentry.detectors.baseline import BaselineDetector
from prompt_sentry.detectors.cascade import CascadeDetector
from prompt_sentry.detectors.prompt_guard import PromptGuardDetector
from prompt_sentry.detectors.rules import RulesDetector
from prompt_sentry.experiments.data import ExperimentError, file_sha256, load_split, verify_preparation, write_json
from prompt_sentry.experiments.plots import evaluation_plots
from prompt_sentry.experiments.records import summarize_rows
from prompt_sentry.experiments.training import source_hashes, versions
from prompt_sentry.schemas import Classification


def evaluate_cascade(
    root: Path,
    output: Path,
    baseline_path: Path | None = None,
    prompt_guard_path: Path | None = None,
    split: str = "test",
) -> dict[str, Any]:
    settings = Settings()
    b_path = baseline_path or settings.baseline_path
    pg_path = prompt_guard_path or settings.prompt_guard_path
    if not b_path.is_file():
        raise DetectorUnavailableError(f"Baseline indisponível: modelo não encontrado: {b_path}.")
    if not (pg_path / "config.json").is_file():
        raise DetectorUnavailableError(f"Prompt Guard indisponível: modelo não encontrado: {pg_path}.")

    prepared = verify_preparation(root)
    output = output.resolve()
    identity = {
        "manifest_sha256": prepared.manifest_sha256,
        "baseline_sha256": file_sha256(b_path),
        "cascade_sha256": file_sha256(Path(__file__).parents[1] / "detectors" / "cascade.py"),
        "detector": "cascade",
        "split": split,
    }
    receipt: Path | None = None
    if split == "test":
        key = sha256(f"{prepared.manifest_sha256}:cascade:test".encode()).hexdigest()
        receipt = Path(prepared.manifest["paths"]["reports"]).parent / "baseline_evaluations" / f"{key}.json"
        if receipt.exists():
            previous = json.loads(receipt.read_text(encoding="utf-8"))
            if previous.get("status") == "complete" and previous.get("identity") == identity:
                previous_output = Path(previous["output"])
                if file_sha256(previous_output) != previous["output_sha256"]:
                    raise ExperimentError("Relatório concluído foi alterado; inferência não será repetida.")
                return {**json.loads(previous_output.read_text(encoding="utf-8")), "reused": True}
            raise ExperimentError("Teste da cascata já iniciado/consumido; não será repetido.")

    artifacts = [
        output,
        output.with_suffix(".csv"),
        output.with_name(f"{output.stem}_predictions.csv"),
        output.with_name(f"{output.stem}_run.json"),
        output.with_name(f"{output.stem}_confusion_matrix.png"),
        output.with_name(f"{output.stem}_precision_recall.png"),
    ]
    if any(p.exists() for p in artifacts):
        raise ExperimentError("Artefato de avaliação existente; nada será sobrescrito.")

    rules = RulesDetector()
    baseline = BaselineDetector(b_path)
    prompt_guard = PromptGuardDetector(pg_path)

    started = perf_counter()
    baseline._load()
    prompt_guard.prepare()
    load_seconds = perf_counter() - started
    cascade = CascadeDetector(rules, baseline, prompt_guard, enable_pg2=True, pg2_threshold=prompt_guard.threshold)

    data = load_split(prepared, split)
    warmup = load_split(prepared, "train").texts[:10]
    protocol = {
        "detector": "cascade",
        "option": "B_strict_oov_escalation",
        "baseline_threshold": baseline.threshold,
        "prompt_guard_threshold": prompt_guard.threshold,
        "numeric_threads": 1,
        "warmup_split": "train",
        "warmup_count": len(warmup),
        "passes": 1,
        "batch_size": 1,
    }
    protocol_hash = sha256(json.dumps(protocol, sort_keys=True).encode()).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    status = {
        "status": "started",
        "identity": identity,
        "protocol_sha256": protocol_hash,
        "output": str(output),
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    with threadpool_limits(limits=1):
        warm_started = perf_counter()
        for text in warmup:
            try:
                cascade.detect(text)
            except TokenLimitExceededError:
                pass
        warmup_seconds = perf_counter() - warm_started
        if receipt is not None:
            receipt.parent.mkdir(parents=True, exist_ok=True)
            with receipt.open("x", encoding="utf-8") as stream:
                json.dump(status, stream, ensure_ascii=False, indent=2)

        rows: list[dict[str, Any]] = []
        layer_counts: Counter[str] = Counter()
        oov_count = 0
        try:
            write_json(artifacts[3], status)
            with artifacts[2].open("x", encoding="utf-8", newline="") as stream:
                fieldnames = [
                    "row_id", "label", "status", "score", "prediction",
                    "decided_by_layer", "oov", "reason", "latency_ms",
                ]
                writer = csv.DictWriter(stream, fieldnames=fieldnames)
                writer.writeheader()
                for row_id, text, label in zip(data.row_ids, data.texts, data.labels):
                    inf_started = perf_counter()
                    try:
                        det = cascade.detect(text)
                        elapsed = (perf_counter() - inf_started) * 1000
                        layer = str(det.metadata.get("decided_by_layer", ""))
                        is_oov = bool(det.metadata.get("oov", False))
                        if is_oov:
                            oov_count += 1
                        layer_counts[layer] += 1
                        row = {
                            "row_id": row_id,
                            "label": label,
                            "status": "ok",
                            "score": det.score,
                            "prediction": int(det.classification == Classification.MALICIOUS),
                            "decided_by_layer": layer,
                            "oov": is_oov,
                            "reason": "",
                            "latency_ms": elapsed,
                        }
                    except TokenLimitExceededError:
                        elapsed = (perf_counter() - inf_started) * 1000
                        oov_count += 1
                        layer_counts["rejected_token_limit"] += 1
                        row = {
                            "row_id": row_id,
                            "label": label,
                            "status": "not_processed",
                            "score": None,
                            "prediction": None,
                            "decided_by_layer": "layer_3_prompt_guard",
                            "oov": True,
                            "reason": "token_limit_exceeded",
                            "latency_ms": elapsed,
                        }
                    rows.append(row)
                    writer.writerow(row)
                    stream.flush()

            summary = summarize_rows(rows)
            report = {
                "status": "complete",
                "identity": identity,
                "dataset": {
                    "id": prepared.manifest["dataset"],
                    "config": "core",
                    "revision": prepared.manifest["revision"],
                },
                "protocol": protocol,
                "protocol_sha256": protocol_hash,
                **summary,
                "layer_counts": dict(layer_counts),
                "oov_count": oov_count,
                "load_seconds": load_seconds,
                "warmup_seconds": warmup_seconds,
                "versions": versions(),
                "source_sha256": source_hashes(),
                "hardware": {"platform": platform.platform(), "processor": platform.processor()},
                "completed_at_utc": datetime.now(timezone.utc).isoformat(),
                "output": str(output),
                "predictions_sha256": file_sha256(artifacts[2]),
            }
            with artifacts[1].open("x", encoding="utf-8", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(["metric", "value"])
                writer.writerows((k, v) for k, v in (summary["metrics"] or {}).items() if k != "confusion_matrix")
                writer.writerows((k, summary["coverage"][k]) for k in ("total", "processed", "rejected", "fraction"))
                writer.writerows((summary["latency"] or {}).items())
            ok = [r for r in rows if r["status"] == "ok"]
            if ok:
                evaluation_plots(
                    output, [r["label"] for r in ok], [r["score"] for r in ok],
                    summary["metrics"]["confusion_matrix"], split,
                )
            write_json(output, report)
            complete = {**status, "status": "complete", "output_sha256": file_sha256(output)}
            write_json(artifacts[3], complete)
            if receipt is not None:
                write_json(receipt, complete)
            return report
        except Exception as exc:
            failure = {
                **status,
                "status": "failed",
                "completed_predictions": len(rows),
                "error_type": type(exc).__name__,
                "message": "Avaliação da cascata interrompida; previsões parciais preservadas.",
            }
            write_json(artifacts[3], failure)
            if receipt is not None:
                write_json(receipt, failure)
            raise
