"""Avaliação final única, com previsões incrementais e recibo persistente."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
from time import perf_counter
from typing import Any, Callable

from threadpoolctl import threadpool_limits

from prompt_sentry.baseline_artifacts import load_baseline, malicious_scores
from prompt_sentry.config import Settings
from prompt_sentry.detectors.base import DetectorUnavailableError
from prompt_sentry.detectors.rules import RulesDetector
from prompt_sentry.experiments.data import ExperimentError, file_sha256, load_split, verify_preparation, write_json
from prompt_sentry.experiments.metrics import binary_metrics, latency_summary, score_predictions
from prompt_sentry.experiments.plots import evaluation_plots
from prompt_sentry.experiments.training import source_hashes, versions


def evaluate(root: Path, output: Path, detector: str = "baseline", model_path: Path | None = None,
             split: str = "validation") -> dict[str, Any]:
    if split not in ("validation", "test"):
        raise ExperimentError("Avaliação aceita somente validation ou test.")
    if output.suffix != ".json":
        raise ExperimentError("A saída da avaliação deve ter extensão .json.")
    if detector == "prompt_guard":
        from prompt_sentry.experiments.prompt_guard_evaluation import evaluate_prompt_guard
        return evaluate_prompt_guard(root, output, model_path or Settings().prompt_guard_path, split)
    if detector == "cascade":
        from prompt_sentry.experiments.cascade_evaluation import evaluate_cascade
        return evaluate_cascade(root, output, baseline_path=model_path, split=split)
    prepared = verify_preparation(root)
    output = output.resolve()
    if detector == "baseline":
        model_path = model_path or Settings().baseline_path
        if not model_path.is_file():
            raise DetectorUnavailableError(f"Baseline indisponível: modelo não encontrado: {model_path}.")
        model_hash = file_sha256(model_path)
    elif detector == "rules":
        model_hash = file_sha256(Path(__file__).parents[1] / "detectors" / "rules.py")
    else:
        raise ExperimentError("Detector inválido.")
    identity = {"manifest_sha256": prepared.manifest_sha256, "model_sha256": model_hash,
                "detector": detector, "split": split}
    receipt: Path | None = None
    if split == "test":
        key = sha256(f"{prepared.manifest_sha256}:{detector}:test".encode()).hexdigest()
        receipt = Path(prepared.manifest["paths"]["reports"]).parent / "baseline_evaluations" / f"{key}.json"
        if receipt.exists():
            previous = json.loads(receipt.read_text(encoding="utf-8"))
            if previous.get("status") == "complete" and previous.get("identity") == identity:
                previous_output = Path(previous["output"])
                if file_sha256(previous_output) != previous["output_sha256"]:
                    raise ExperimentError("Relatório concluído foi alterado; inferência não será repetida.")
                return {**json.loads(previous_output.read_text(encoding="utf-8")), "reused": True}
            raise ExperimentError("Teste já iniciado/consumido; não será repetido com este ou outro modelo.")
    artifacts = [output, output.with_suffix(".csv"), output.with_name(f"{output.stem}_predictions.csv"),
                 output.with_name(f"{output.stem}_confusion_matrix.png"), output.with_name(f"{output.stem}_precision_recall.png"),
                 output.with_name(f"{output.stem}_run.json")]
    if any(path.exists() for path in artifacts):
        raise ExperimentError("Artefato de avaliação existente; nada será sobrescrito.")
    started = perf_counter()
    metadata = None
    score_one: Callable[[str], float]
    if detector == "baseline":
        try:
            model, index, metadata = load_baseline(model_path)
        except Exception as exc:
            raise ExperimentError("Baseline incompatível/corrompido; avaliação não iniciada.") from exc
        if metadata is None or metadata["manifest_sha256"] != prepared.manifest_sha256:
            raise ExperimentError("Avaliação exige baseline com metadados vinculado a este manifesto.")
        if metadata["dataset"] != {"id": prepared.manifest["dataset"], "config": "core", "revision": prepared.manifest["revision"]}:
            raise ExperimentError("Origem do baseline incompatível com a avaliação.")
        threshold = metadata["threshold"]
        score_one = lambda text: float(malicious_scores(model, index, [text])[0])
    else:
        rules = RulesDetector()
        threshold = 0.5
        score_one = lambda text: float(rules.detect(text).score)
    load_seconds = perf_counter() - started
    data = load_split(prepared, split)
    warmup = load_split(prepared, "train").texts[:10]
    protocol = {"threshold": threshold, "comparison": ">=", "numeric_threads": 1,
                "warmup_split": "train", "warmup_count": len(warmup), "passes": 1, "batch_size": 1,
                "timing": "perf_counter; TF-IDF + classifier + score validation; excludes load, I/O, UI",
                "selection": "frozen_before_test"}
    protocol_hash = sha256(json.dumps(protocol, sort_keys=True).encode()).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    run_path = artifacts[-1]
    status = {"status": "started", "identity": identity, "protocol_sha256": protocol_hash,
              "output": str(output), "started_at_utc": datetime.now(timezone.utc).isoformat()}
    with threadpool_limits(limits=1):
        warm_started = perf_counter()
        for text in warmup:
            score_one(text)
        warmup_seconds = perf_counter() - warm_started
        if receipt is not None:
            receipt.parent.mkdir(parents=True, exist_ok=True)
            with receipt.open("x", encoding="utf-8") as stream:
                json.dump(status, stream, ensure_ascii=False, indent=2)
        scores: list[float] = []
        predictions: list[int] = []
        latencies: list[float] = []
        try:
            write_json(run_path, status)
            with artifacts[2].open("x", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=["row_id", "label", "score", "prediction", "latency_ms"])
                writer.writeheader()
                for row_id, text, label in zip(data.row_ids, data.texts, data.labels):
                    inference_started = perf_counter()
                    score = score_one(text)
                    elapsed = (perf_counter() - inference_started) * 1000
                    prediction = score_predictions([score], threshold)[0]
                    scores.append(score)
                    predictions.append(prediction)
                    latencies.append(elapsed)
                    writer.writerow({"row_id": row_id, "label": label, "score": score,
                                     "prediction": prediction, "latency_ms": elapsed})
                    stream.flush()
            metrics = binary_metrics(data.labels, predictions)
            report = {"status": "complete", "identity": identity, "dataset": {
                          "id": prepared.manifest["dataset"], "config": "core", "revision": prepared.manifest["revision"]},
                      "protocol": protocol, "protocol_sha256": protocol_hash, "metadata": metadata,
                      "metrics": metrics, "latency": latency_summary(latencies), "load_seconds": load_seconds,
                      "warmup_seconds": warmup_seconds, "versions": versions(), "source_sha256": source_hashes(),
                      "hardware": {"platform": platform.platform(), "processor": platform.processor()},
                      "completed_at_utc": datetime.now(timezone.utc).isoformat(), "output": str(output),
                      "predictions_sha256": file_sha256(artifacts[2])}
            with artifacts[1].open("x", encoding="utf-8", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(["metric", "value"])
                writer.writerows((key, value) for key, value in metrics.items() if key != "confusion_matrix")
                writer.writerows(report["latency"].items())
            evaluation_plots(output, data.labels, scores, metrics["confusion_matrix"], split)
            write_json(output, report)
            complete = {**status, "status": "complete", "output_sha256": file_sha256(output)}
            write_json(run_path, complete)
            if receipt is not None:
                write_json(receipt, complete)
            return report
        except Exception as exc:
            failure = {**status, "status": "failed", "completed_predictions": len(scores),
                       "error_type": type(exc).__name__, "message": "Avaliação interrompida; não repetir automaticamente."}
            write_json(run_path, failure)
            if receipt is not None:
                write_json(receipt, failure)
            raise
