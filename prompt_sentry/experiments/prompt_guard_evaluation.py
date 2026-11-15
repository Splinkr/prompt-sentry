"""Teste final do Prompt Guard com cobertura explícita e configuração congelada."""

from datetime import datetime, timezone
from hashlib import sha256
import csv
import json
from pathlib import Path
import platform
from time import perf_counter
from typing import Any

from threadpoolctl import threadpool_limits

from prompt_sentry.detectors.base import DetectorUnavailableError
from prompt_sentry.detectors.prompt_guard import PromptGuardDetector
from prompt_sentry.experiments.data import ExperimentError, load_split, verify_preparation, write_json
from prompt_sentry.experiments.plots import evaluation_plots
from prompt_sentry.experiments.prompt_guard_selection import ml_versions
from prompt_sentry.experiments.records import collect_guard_rows, summarize_rows
from prompt_sentry.experiments.training import source_hashes
from prompt_sentry.prompt_guard_artifacts import (
    MODEL_ID, MODEL_REVISION, SELECTION_NAME, SNAPSHOT_NAME, file_sha256, read_selection, read_snapshot,
)


def evaluate_prompt_guard(root: Path, output: Path, model_path: Path, split: str) -> dict[str, Any]:
    if not (model_path / "config.json").is_file():
        raise DetectorUnavailableError("Prompt Guard indisponível: pesos locais ausentes; nenhum download realizado.")
    prepared = verify_preparation(root)
    snapshot = read_snapshot(model_path, required=True)
    selection = read_selection(model_path, snapshot)
    if selection is None or selection["manifest_sha256"] != prepared.manifest_sha256:
        raise ExperimentError("Selecione o limiar somente em validation deste manifesto antes de avaliar.")
    output = output.resolve()
    identity = {"manifest_sha256": prepared.manifest_sha256, "model_sha256": selection["model_sha256"],
                "snapshot_sha256": file_sha256(model_path / SNAPSHOT_NAME),
                "selection_sha256": file_sha256(model_path / SELECTION_NAME), "detector": "prompt_guard", "split": split}
    receipt = None
    if split == "test":
        key = sha256(f"{prepared.manifest_sha256}:prompt_guard:test".encode()).hexdigest()
        receipt = Path(prepared.manifest["paths"]["reports"]).parent / "baseline_evaluations" / f"{key}.json"
        if receipt.exists():
            old = json.loads(receipt.read_text(encoding="utf-8"))
            if old.get("status") == "complete" and old.get("identity") == identity:
                saved = Path(old["output"])
                report = json.loads(saved.read_text(encoding="utf-8"))
                if (file_sha256(saved) != old["output_sha256"]
                        or file_sha256(saved.with_name(f"{saved.stem}_predictions.csv")) != report["predictions_sha256"]):
                    raise ExperimentError("Artefato concluído alterado; teste não será repetido.")
                return report | {"reused": True}
            raise ExperimentError("Teste já iniciado/consumido; inferência não será repetida.")
    artifacts = [output, output.with_suffix(".csv"), output.with_name(f"{output.stem}_predictions.csv"),
                 output.with_name(f"{output.stem}_run.json"), output.with_name(f"{output.stem}_confusion_matrix.png"),
                 output.with_name(f"{output.stem}_precision_recall.png")]
    if any(p.exists() for p in artifacts):
        raise ExperimentError("Artefato de avaliação existente; nada será sobrescrito.")
    detector = PromptGuardDetector(model_path)
    started = perf_counter()
    detector.prepare()
    load_seconds = perf_counter() - started
    train = load_split(prepared, "train")
    warmup = []
    for text in train.texts:
        if detector.token_count(text) <= detector.limit:
            warmup.append(text)
        if len(warmup) == 10:
            break
    if not warmup:
        raise ExperimentError("Nenhum exemplo de train processável para aquecimento.")
    protocol = {"threshold": detector.threshold, "temperature": 1, "max_tokens": 512,
                "numeric_threads": 1, "dtype": "float32", "batch_size": 1, "passes": 1,
                "warmup_split": "train", "warmup_count": len(warmup), "selection": "frozen_before_test",
                "comparison": ">=", "timing": "perf_counter; tokenization + model + score validation; excludes load, I/O, UI and token audit"}
    protocol_hash = sha256(json.dumps(protocol, sort_keys=True).encode()).hexdigest()
    status = {"status": "started", "identity": identity, "protocol_sha256": protocol_hash,
              "output": str(output), "started_at_utc": datetime.now(timezone.utc).isoformat()}
    output.parent.mkdir(parents=True, exist_ok=True)
    with threadpool_limits(limits=1):
        started = perf_counter()
        for text in warmup:
            detector.detect(text)
        warmup_seconds = perf_counter() - started
        if receipt is not None:
            receipt.parent.mkdir(parents=True, exist_ok=True)
            with receipt.open("x", encoding="utf-8") as stream:
                json.dump(status, stream, indent=2)
        try:
            write_json(artifacts[3], status)
            rows = collect_guard_rows(detector, load_split(prepared, split), artifacts[2])
            summary = summarize_rows(rows)
            report = {"status": "complete", "identity": identity, "model_id": MODEL_ID, "model_revision": MODEL_REVISION,
                      "dataset": {"id": prepared.manifest["dataset"], "config": "core", "revision": prepared.manifest["revision"]},
                      "protocol": protocol, "protocol_sha256": protocol_hash, "selection": selection, **summary,
                      "class_mapping_source": detector.class_mapping_source,
                      "load_seconds": load_seconds, "warmup_seconds": warmup_seconds, "versions": ml_versions(),
                      "source_sha256": source_hashes(), "hardware": {"platform": platform.platform(), "processor": platform.processor()},
                      "completed_at_utc": datetime.now(timezone.utc).isoformat(), "output": str(output),
                      "predictions_sha256": file_sha256(artifacts[2])}
            with artifacts[1].open("x", encoding="utf-8", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(["metric", "value"])
                writer.writerows((k, v) for k, v in (summary["metrics"] or {}).items() if k != "confusion_matrix")
                writer.writerows((k, summary["coverage"][k]) for k in ("total", "processed", "rejected", "fraction"))
                writer.writerows((summary["latency"] or {}).items())
            ok = [r for r in rows if r["status"] == "ok"]
            if ok:
                evaluation_plots(output, [r["label"] for r in ok], [r["score"] for r in ok], summary["metrics"]["confusion_matrix"], split)
            write_json(output, report)
            complete = status | {"status": "complete", "output_sha256": file_sha256(output)}
            write_json(artifacts[3], complete)
            if receipt is not None:
                write_json(receipt, complete)
            return report
        except Exception as exc:
            failure = status | {"status": "failed", "error_type": type(exc).__name__,
                                "message": "Avaliação interrompida; previsões parciais preservadas; não repetir automaticamente."}
            write_json(artifacts[3], failure)
            if receipt is not None:
                write_json(receipt, failure)
            raise
