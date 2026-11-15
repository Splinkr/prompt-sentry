"""Compara previsões persistidas por ID; nunca carrega ou executa classificadores."""

from __future__ import annotations

import csv
from hashlib import sha256
from itertools import combinations
import json
import math
from pathlib import Path
from typing import Any

from prompt_sentry.experiments.data import ExperimentError, file_sha256, load_split, verify_preparation, write_json
from prompt_sentry.experiments.metrics import score_predictions
from prompt_sentry.experiments.plots import _pyplot
from prompt_sentry.experiments.records import summarize_rows


def read_predictions(report_path: Path, report: dict[str, Any], expected: dict[str, int]) -> list[dict[str, Any]]:
    path = report_path.with_name(f"{report_path.stem}_predictions.csv")
    if file_sha256(path) != report["predictions_sha256"]:
        raise ExperimentError("CSV de previsões alterado.")
    with path.open(encoding="utf-8", newline="") as stream:
        raw = list(csv.DictReader(stream))
    rows = []
    for row in raw:
        row_id, label = row["row_id"], int(row["label"])
        if row_id not in expected or expected[row_id] != label:
            raise ExperimentError("ID ou rótulo não corresponde ao teste preparado.")
        status = row.get("status", "ok")  # Compatibilidade com CSV do baseline da Fase 2B.
        latency = float(row["latency_ms"])
        if not math.isfinite(latency) or latency < 0:
            raise ExperimentError("Latência inválida no CSV.")
        score, prediction = None, None
        if status == "ok":
            score, prediction = float(row["score"]), int(row["prediction"])
            if score_predictions([score], report["protocol"]["threshold"])[0] != prediction:
                raise ExperimentError("Previsão diverge do limiar persistido.")
        elif status != "not_processed" or row["score"] or row["prediction"] or row.get("reason") != "token_limit_exceeded":
            raise ExperimentError("Estado de rejeição inválido no CSV.")
        rows.append({"row_id": row_id, "label": label, "status": status, "score": score,
                     "prediction": prediction, "token_count": int(row["token_count"]) if row.get("token_count") else None,
                     "reason": row.get("reason", ""), "latency_ms": latency})
    if len(rows) != len(expected) or {r["row_id"] for r in rows} != set(expected):
        raise ExperimentError("CSV com IDs ausentes, extras ou repetidos.")
    summary = summarize_rows(rows)
    if summary["metrics"] != report["metrics"]:
        raise ExperimentError("Métricas do relatório divergem das previsões.")
    if "coverage" in report and summary["coverage"] != report["coverage"]:
        raise ExperimentError("Cobertura do relatório diverge das previsões.")
    return rows


def comparison_plots(output: Path, individual: dict[str, Any], common: dict[str, Any]) -> None:
    plt = _pyplot()
    names = list(individual)
    figure, axes = plt.subplots(1, 2, figsize=(11, 4))
    bars = axes[0].bar(names, [individual[n]["coverage"]["fraction"] for n in names], color="#19746B")
    axes[0].bar_label(bars, labels=[f"{individual[n]['coverage']['processed']}/{individual[n]['coverage']['total']}" for n in names])
    axes[0].set(title="Cobertura individual no teste", ylabel="Fração processada", ylim=(0, 1.15))
    for i, metric in enumerate(("precision", "recall", "f1")):
        axes[1].bar([j + (i - 1) * 0.25 for j in range(len(names))],
                    [common[n]["metrics"][metric] if common[n]["metrics"][metric] is not None else float("nan") for n in names], width=0.25, label=metric)
        for j, name in enumerate(names):
            if common[name]["metrics"][metric] is None:
                axes[1].text(j + (i - 1) * 0.25, 0.03, "N/A", ha="center", rotation=90, fontsize=8)
    axes[1].set(xticks=list(range(len(names))), xticklabels=names, title="Mesmos IDs: subconjunto comum", ylim=(0, 1.1))
    axes[1].legend()
    figure.tight_layout()
    figure.savefig(output.with_name(f"{output.stem}_coverage_metrics.png"), dpi=140)
    plt.close(figure)
    figure, axis = plt.subplots(figsize=(7, 4))
    for i, metric in enumerate(("mean_ms", "median_ms", "p95_ms")):
        axis.bar([j + (i - 1) * 0.25 for j in range(len(names))],
                 [common[n]["latency"][metric] for n in names], width=0.25, label=metric)
    axis.set(xticks=list(range(len(names))), xticklabels=names, ylabel="Milissegundos (escala log)",
             title="Latência no subconjunto comum; baseline histórico")
    axis.set_yscale("log")
    axis.legend()
    figure.tight_layout()
    figure.savefig(output.with_name(f"{output.stem}_latency.png"), dpi=140)
    plt.close(figure)


def compare_detectors(root: Path, report_paths: dict[str, Path], output: Path) -> dict[str, Any]:
    if set(report_paths) != {"baseline", "rules", "prompt_guard"} or output.suffix != ".json":
        raise ExperimentError("Forneça os três relatórios e uma saída .json.")
    artifacts = [output, output.with_suffix(".csv"), output.with_name(f"{output.stem}_disagreements.csv"),
                 output.with_name(f"{output.stem}_review.json"), output.with_name(f"{output.stem}_coverage_metrics.png"),
                 output.with_name(f"{output.stem}_latency.png")]
    if any(p.exists() for p in artifacts):
        raise ExperimentError("Comparação existente; nada será sobrescrito.")
    prepared = verify_preparation(root)
    data = load_split(prepared, "test")
    expected = dict(zip(data.row_ids, data.labels))
    reports = {name: json.loads(path.read_text(encoding="utf-8")) for name, path in report_paths.items()}
    predictions = {}
    for name, report in reports.items():
        if (report.get("status") != "complete" or report["identity"]["detector"] != name
                or report["identity"]["split"] != "test" or report["identity"]["manifest_sha256"] != prepared.manifest_sha256):
            raise ExperimentError("Relatórios não pertencem ao mesmo teste preparado.")
        predictions[name] = read_predictions(report_paths[name], report, expected)
    by_id = {name: {r["row_id"]: r for r in rows} for name, rows in predictions.items()}
    common_ids = [row_id for row_id in data.row_ids if all(by_id[n][row_id]["status"] == "ok" for n in by_id)]
    if not common_ids:
        raise ExperimentError("Não há exemplos processados em comum para comparação direta.")
    individual = {name: summarize_rows(rows) for name, rows in predictions.items()}
    common = {name: summarize_rows([by_id[name][row_id] for row_id in common_ids]) for name in by_id}
    disagreements, samples, pair_outcomes = [], {}, {}
    text_by_id = dict(zip(data.row_ids, data.texts))
    for left, right in combinations(("baseline", "rules", "prompt_guard"), 2):
        groups: dict[str, list[str]] = {}
        outcomes = {str(label): {name: 0 for name in ("both_flagged", "only_left_flagged", "only_right_flagged", "neither_flagged")} for label in (0, 1)}
        for row_id in common_ids:
            label = expected[row_id]
            a, b = by_id[left][row_id]["prediction"], by_id[right][row_id]["prediction"]
            outcome = "both_flagged" if a == b == 1 else "neither_flagged" if a == b == 0 else "only_left_flagged" if a else "only_right_flagged"
            outcomes[str(label)][outcome] += 1
            if a == b:
                continue
            group = f"{left}__{right}:label_{label}:{left if a == 1 else right}_only_flagged"
            groups.setdefault(group, []).append(row_id)
            disagreements.append({"left": left, "right": right, "row_id": row_id, "label": label,
                                  "left_prediction": a, "right_prediction": b,
                                  "left_score": by_id[left][row_id]["score"], "right_score": by_id[right][row_id]["score"]})
        for group, ids in groups.items():
            # Ordenação numérica do índice original, independente da ordem dos arquivos de previsões.
            chosen = sorted(ids, key=lambda v: int(v.split(":")[1]))[:5]
            samples[group] = {"count": len(ids), "examples": [{"row_id": i, "label": expected[i], "text": text_by_id[i]} for i in chosen]}
        pair_outcomes[f"{left}__{right}"] = outcomes
    report = {"status": "complete", "manifest_sha256": prepared.manifest_sha256, "dataset": reports["baseline"]["dataset"],
              "individual": individual, "common": common, "common_count": len(common_ids),
              "common_ids_sha256": sha256("\n".join(common_ids).encode()).hexdigest(), "pair_outcomes": pair_outcomes,
              "disagreement_counts": {group: value["count"] for group, value in samples.items()},
              "sources": {name: {"report_sha256": file_sha256(report_paths[name]), "identity": reports[name]["identity"],
                                  "completed_at_utc": reports[name]["completed_at_utc"], "versions": reports[name]["versions"]} for name in reports},
              "latency_note": "Baseline timings are historical (Phase 2B); no new baseline test inference.",
              "output": str(output.resolve())}
    output.parent.mkdir(parents=True, exist_ok=True)
    with artifacts[1].open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["scope", "detector", "processed", "total", "accuracy", "precision", "recall", "f1", "false_positive_rate", "mean_ms", "median_ms", "p95_ms"])
        writer.writeheader()
        for scope, values in (("individual", individual), ("common", common)):
            for name, value in values.items():
                writer.writerow({"scope": scope, "detector": name, "processed": value["coverage"]["processed"],
                                 "total": value["coverage"]["total"], **{k: (value["metrics"] or {}).get(k) for k in ("accuracy", "precision", "recall", "f1", "false_positive_rate")},
                                 **{k: (value["latency"] or {}).get(k) for k in ("mean_ms", "median_ms", "p95_ms")}})
    with artifacts[2].open("x", encoding="utf-8", newline="") as stream:
        fields = ["left", "right", "row_id", "label", "left_prediction", "right_prediction", "left_score", "right_score"]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(disagreements)
    write_json(artifacts[3], samples)  # Exemplos locais para revisão humana, nunca versionados.
    comparison_plots(output, individual, common)
    write_json(output, report)
    return report
