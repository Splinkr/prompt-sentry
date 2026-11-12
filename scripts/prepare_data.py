"""Adquire, audita e prepara NeurAlchemy/core sem treinamento ou alteração dos textos."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from importlib import metadata
import json
from numbers import Integral
import os
from pathlib import Path
import random
import re
import statistics
import sys
from tempfile import TemporaryDirectory
from typing import Any, Mapping
import unicodedata

ROOT = Path(__file__).resolve().parents[1]
DATASET_ID = "neuralchemy/Prompt-injection-dataset"
CONFIG = "core"
DEFAULT_REVISION = "7d70432dfcf47a821612cbf9d34e9d9e3ad20e75"
SPLITS = ("train", "validation", "test")
PRIORITY = {split: rank for rank, split in enumerate(SPLITS)}
REQUIRED = ("text", "label", "category", "severity", "source", "group_id", "augmented", "tags")
POLICY_VERSION = "1"
REASON_LABELS = {
    "invalid_text": "Texto ausente, vazio ou de tipo inválido",
    "invalid_label": "Rótulo diferente de inteiro 0/1 (booleanos não aceitos)",
    "invalid_group_id": "Identificador de grupo ausente, vazio ou de tipo inválido",
    "invalid_metadata_type": "Metadado com tipo incompatível",
    "conflicting_text_labels": "Texto idêntico com rótulos conflitantes",
    "cross_split_component": "Componente presente em divisão de maior prioridade",
    "duplicate_text_within_split": "Ocorrência repetida de texto na mesma divisão",
}
LIMITATIONS = [
    "Os rótulos são anotações do fornecedor, não verdades incontestáveis; não foram corrigidos automaticamente.",
    "A ficha declara inglês. Não há anotação de idioma por registro; não se estima cobertura de português.",
    "Exemplos isolados de crescendo, roleplay, segurança e pedidos nocivos podem depender de contexto ausente.",
    "Ausência de sobreposição exata de texto/group_id não comprova independência semântica ou ausência de contaminação de modelos.",
    "Candidatos normalizados são apenas alertas: Unicode, caixa e espaços podem carregar o próprio ataque.",
    "Fontes, categorias, gravidade, grupos, flags e IDs são metadados; o futuro baseline deve usar somente text como entrada e label como alvo.",
    "A flag augmented não descreve necessariamente todo o processo de criação/seleção dos dados originais.",
    "As licenças e a proveniência são as declarações da ficha; as fontes agregadas possuem condições distintas.",
]


class PreparationError(ValueError):
    """Dados, configuração ou artefatos não satisfazem a preparação solicitada."""


@dataclass(frozen=True)
class Entry:
    split: str
    index: int
    row: dict[str, Any]

    @property
    def row_id(self) -> str:
        return f"{self.split}:{self.index}"


@dataclass
class Audit:
    entries: list[Entry]
    kept: dict[str, list[int]]
    reasons: dict[str, list[str]]
    report: dict[str, Any]


def valid_label(value: Any) -> bool:
    return isinstance(value, Integral) and not isinstance(value, bool) and value in (0, 1)


def missing(value: Any) -> bool:
    return value is None or isinstance(value, str) and not value.strip()


def row_errors(row: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(row.get("text"), str) or not row["text"].strip():
        errors.append("invalid_text")
    if not valid_label(row.get("label")):
        errors.append("invalid_label")
    if not isinstance(row.get("group_id"), str) or not row["group_id"].strip():
        errors.append("invalid_group_id")
    bad_metadata = any(row.get(key) is not None and not isinstance(row[key], str)
                       for key in ("category", "severity", "source"))
    augmented = row.get("augmented")
    tags = row.get("tags")
    if augmented is not None and not isinstance(augmented, bool):
        bad_metadata = True
    if tags is not None and (not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags)):
        bad_metadata = True
    if bad_metadata:
        errors.append("invalid_metadata_type")
    return errors


def validate_schema(dataset: Mapping[str, Any]) -> dict[str, str]:
    """Validação estrutural: rótulos jamais são convertidos para caber no contrato."""
    import pyarrow as pa

    if set(dataset) != set(SPLITS):
        raise PreparationError(f"Divisões esperadas: {SPLITS}; recebidas: {tuple(dataset)}.")
    schemas: dict[str, str] = {}
    for split in SPLITS:
        schema = dataset[split].features.arrow_schema
        absent = set(REQUIRED) - set(schema.names)
        if absent:
            raise PreparationError(f"Colunas ausentes em {split}: {sorted(absent)}")
        if any(name.startswith("_ps_") for name in schema.names):
            raise PreparationError("O prefixo _ps_ é reservado à rastreabilidade da preparação.")
        for name in REQUIRED:
            dtype = schema.field(name).type
            is_text = pa.types.is_string(dtype) or pa.types.is_large_string(dtype)
            is_null = pa.types.is_null(dtype)
            if name == "label":
                valid = pa.types.is_integer(dtype) or is_null
            elif name == "augmented":
                valid = pa.types.is_boolean(dtype) or is_null
            elif name == "tags":
                valid = is_null or (
                    (pa.types.is_list(dtype) or pa.types.is_large_list(dtype)) and
                    (pa.types.is_string(dtype.value_type) or pa.types.is_large_string(dtype.value_type)
                     or pa.types.is_null(dtype.value_type))
                )
            else:
                valid = is_text or is_null
            if not valid:
                raise PreparationError(f"Tipo estrutural incompatível: {split}.{name} = {dtype}")
        schemas[split] = str(schema)
    return schemas


def _groups(entries: list[Entry], field: str) -> dict[str, list[Entry]]:
    groups: dict[str, list[Entry]] = defaultdict(list)
    for entry in entries:
        value = entry.row.get(field)
        if isinstance(value, str) and value.strip():
            groups[value].append(entry)
    return dict(groups)


def overlaps(entries: list[Entry]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for field in ("text", "group_id"):
        groups = _groups(entries, field)
        pairs: dict[str, Any] = {}
        for left_index, left in enumerate(SPLITS):
            for right in SPLITS[left_index + 1:]:
                shared = []
                for value, members in groups.items():
                    partitions = {member.split for member in members}
                    if left in partitions and right in partitions:
                        shared.append({
                            "key": sha256(value.encode("utf-8")).hexdigest() if field == "text" else value,
                            "row_ids": [m.row_id for m in members if m.split in (left, right)],
                        })
                pairs[f"{left}__{right}"] = {"shared_keys": len(shared), "details": shared}
        result[field] = pairs
    return result


def _percentile(values: list[int], percentile: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile / 100
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def statistics_for(entries: list[Entry]) -> dict[str, Any]:
    rows = [entry.row for entry in entries]
    count = len(rows)
    labels = {"0": 0, "1": 0, "invalid_or_missing": 0}
    for row in rows:
        key = str(int(row["label"])) if valid_label(row.get("label")) else "invalid_or_missing"
        labels[key] += 1
    distributions: dict[str, Any] = {}
    for field in ("category", "severity", "source"):
        values = Counter("(ausente)" if missing(row.get(field)) else str(row[field]) for row in rows)
        distributions[field] = dict(sorted(values.items()))
    lengths = [len(row["text"]) for row in rows if isinstance(row.get("text"), str)]
    augmented = Counter(
        "true" if row.get("augmented") is True else "false" if row.get("augmented") is False
        else "missing" if row.get("augmented") is None else "invalid" for row in rows
    )
    return {
        "rows": count, "labels": labels,
        "label_proportions": {key: value / count if count else None for key, value in labels.items()},
        "distributions": distributions,
        "augmented": {key: augmented[key] for key in ("true", "false", "missing", "invalid")},
        "missing": {key: sum(missing(row.get(key)) for row in rows) for key in REQUIRED},
        "missing_severity_benign": sum(missing(row.get("severity")) and valid_label(row.get("label")) and row["label"] == 0 for row in rows),
        "missing_severity_malicious": sum(missing(row.get("severity")) and valid_label(row.get("label")) and row["label"] == 1 for row in rows),
        "unknown_severity": dict(Counter(str(row["severity"]) for row in rows
            if not missing(row.get("severity")) and row["severity"] not in ("low", "medium", "high", "critical"))),
        "text_length_characters": {
            "count": len(lengths), "min": min(lengths) if lengths else None,
            "mean": statistics.mean(lengths) if lengths else None,
            "median": statistics.median(lengths) if lengths else None,
            **{f"p{p}": _percentile(lengths, p) if lengths else None for p in (25, 75, 95, 99)},
            "max": max(lengths) if lengths else None,
        },
    }


def audit_records(rows_by_split: Mapping[str, list[dict[str, Any]]]) -> Audit:
    """Função determinística e sem I/O; não modifica os registros recebidos."""
    if set(rows_by_split) != set(SPLITS):
        raise PreparationError("É necessário fornecer train, validation e test separadamente.")
    entries = [Entry(split, index, row) for split in SPLITS for index, row in enumerate(rows_by_split[split])]
    reasons = {entry.row_id: errors for entry in entries if (errors := row_errors(entry.row))}

    def exclude(entry: Entry, reason: str) -> None:
        entry_reasons = reasons.setdefault(entry.row_id, [])
        if reason not in entry_reasons:
            entry_reasons.append(reason)

    text_groups = _groups(entries, "text")
    conflicts = []
    for text, members in text_groups.items():
        labels = {int(m.row["label"]) for m in members if valid_label(m.row.get("label"))}
        if len(labels) > 1:
            conflicts.append({"text_sha256": sha256(text.encode("utf-8")).hexdigest(),
                              "row_ids": [m.row_id for m in members], "labels": sorted(labels)})
            for member in members:
                exclude(member, "conflicting_text_labels")

    # União transitiva por texto e grupo, somente depois de excluir entradas inválidas/conflitantes.
    eligible = [entry for entry in entries if entry.row_id not in reasons]
    parent = {entry.row_id: entry.row_id for entry in eligible}

    def find(key: str) -> str:
        while parent[key] != key:
            parent[key] = parent[parent[key]]
            key = parent[key]
        return key

    for field in ("text", "group_id"):
        for members in _groups(eligible, field).values():
            first = members[0].row_id
            for member in members[1:]:
                parent[find(member.row_id)] = find(first)
    components: dict[str, list[Entry]] = defaultdict(list)
    for entry in eligible:
        components[find(entry.row_id)].append(entry)
    component_overlaps = []
    for members in components.values():
        partitions = {member.split for member in members}
        if len(partitions) > 1:
            winner = max(partitions, key=PRIORITY.__getitem__)
            component_overlaps.append({"row_ids": [m.row_id for m in members], "preserved_split": winner})
            for member in members:
                if member.split != winner:
                    exclude(member, "cross_split_component")

    seen: dict[str, set[str]] = {split: set() for split in SPLITS}
    for entry in entries:
        if entry.row_id not in reasons:
            text = entry.row["text"]
            if text in seen[entry.split]:
                exclude(entry, "duplicate_text_within_split")
            else:
                seen[entry.split].add(text)

    normalized: dict[str, list[Entry]] = defaultdict(list)
    for entry in entries:
        text = entry.row.get("text")
        if isinstance(text, str) and text.strip():
            key = " ".join(unicodedata.normalize("NFC", text).casefold().split())
            normalized[key].append(entry)
    candidates = [{"normalized_sha256": sha256(key.encode("utf-8")).hexdigest(),
                   "row_ids": [m.row_id for m in members], "splits": sorted({m.split for m in members})}
                  for key, members in normalized.items() if len({m.row["text"] for m in members}) > 1]
    retained = [entry for entry in entries if entry.row_id not in reasons]
    kept = {split: [entry.index for entry in retained if entry.split == split] for split in SPLITS}
    before_stats = {split: statistics_for([e for e in entries if e.split == split]) for split in SPLITS}
    after_stats = {split: statistics_for([e for e in retained if e.split == split]) for split in SPLITS}
    report = {
        "policy_version": POLICY_VERSION, "split_priority": list(reversed(SPLITS)),
        "raw": {"overall": statistics_for(entries), "splits": before_stats},
        "prepared": {"overall": statistics_for(retained), "splits": after_stats},
        "quality": {
            "exact_duplicate_groups": sum(len(members) > 1 for members in text_groups.values()),
            "exact_duplicate_extra_occurrences": sum(len(members) - 1 for members in text_groups.values()),
            "within_split_duplicate_extra_occurrences": {
                split: sum(len(members) - 1 for members in _groups([e for e in entries if e.split == split], "text").values())
                for split in SPLITS
            },
            "conflicts": conflicts, "overlaps_before": overlaps(entries), "overlaps_after": overlaps(retained),
            "cross_split_components": component_overlaps, "normalized_candidates": candidates,
            "excluded_by_reason": dict(Counter(reason for values in reasons.values() for reason in values)),
            "exclusions": [{"row_id": e.row_id, "split": e.split, "source_index": e.index,
                            "reasons": reasons[e.row_id]} for e in entries if e.row_id in reasons],
            "reason_descriptions": REASON_LABELS,
            "reconciliation": {
                split: {"raw": len(rows_by_split[split]), "prepared": len(kept[split]),
                        "quarantined": sum(e.split == split and e.row_id in reasons for e in entries)}
                for split in SPLITS
            },
        },
        "limitations": LIMITATIONS,
        "training_contract": {"input": "text", "target": "label", "classes": {"0": "benigno", "1": "malicioso"},
                              "metadata_as_features": False},
    }
    return Audit(entries, kept, reasons, report)


def check_integrity(audit: Audit) -> None:
    for split, counts in audit.report["quality"]["reconciliation"].items():
        if counts["raw"] != counts["prepared"] + counts["quarantined"]:
            raise PreparationError(f"Reconciliação inconsistente em {split}.")
        if not counts["prepared"]:
            raise PreparationError(f"A divisão {split} ficou vazia após a quarentena.")
    for pairs in audit.report["quality"]["overlaps_after"].values():
        if any(pair["shared_keys"] for pair in pairs.values()):
            raise PreparationError("Ainda existe sobreposição conhecida entre as divisões.")
    for entry in audit.entries:
        if entry.row_id not in audit.reasons and row_errors(entry.row):
            raise PreparationError(f"Registro inválido permaneceu nos dados preparados: {entry.row_id}")


def file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def _snapshot(dataset: Mapping[str, Any], revision: str, raw_dir: Path, card: str) -> None:
    if raw_dir.exists():
        manifest_path = raw_dir / "snapshot.json"
        if not manifest_path.is_file():
            raise PreparationError(f"Snapshot existente incompleto; não será sobrescrito: {raw_dir}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("revision") != revision or manifest.get("dataset") != DATASET_ID or manifest.get("config") != CONFIG:
            raise PreparationError("Snapshot existente tem origem incompatível.")
        for name, expected in manifest["checksums"].items():
            if file_sha256(raw_dir / name) != expected:
                raise PreparationError(f"Checksum inválido no snapshot existente: {name}")
        import pyarrow.parquet as pq
        for split in SPLITS:
            if pq.read_table(raw_dir / f"{split}.parquet").to_pylist() != dataset[split].to_list():
                raise PreparationError(f"Snapshot existente difere dos registros adquiridos: {split}")
        return
    raw_dir.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".snapshot-", dir=raw_dir.parent) as temporary:
        stage = Path(temporary) / revision
        stage.mkdir()
        for split in SPLITS:
            dataset[split].to_parquet(str(stage / f"{split}.parquet"))
        (stage / "dataset_card.md").write_text(card, encoding="utf-8")
        write_json(stage / "snapshot.json", {
            "dataset": DATASET_ID, "config": CONFIG, "revision": revision,
            "counts": {split: len(dataset[split]) for split in SPLITS},
            "checksums": {path.name: file_sha256(path) for path in sorted(stage.iterdir())},
        })
        stage.rename(raw_dir)


def qualitative_sample(audit: Audit, seed: int = 42) -> list[dict[str, Any]]:
    strata: dict[tuple[str, int, str], list[Entry]] = defaultdict(list)
    for entry in audit.entries:
        if entry.split != "test" and entry.row_id not in audit.reasons:
            strata[(entry.split, int(entry.row["label"]), str(entry.row.get("category")))].append(entry)
    generator = random.Random(seed)
    return [{"row_id": entry.row_id, "split": entry.split, **entry.row}
            for key in sorted(strata) for entry in [generator.choice(strata[key])]]


def markdown_report(report: dict[str, Any]) -> str:
    lines = ["# Auditoria NeurAlchemy/core", "", f"Revisão: `{report['revision']}`.", "",
             "Contagens calculadas dos arquivos adquiridos; rótulos são anotações do fornecedor.", "",
             "| Divisão | Brutos | Preparados | Quarentena |", "| --- | ---: | ---: | ---: |"]
    for split, counts in report["quality"]["reconciliation"].items():
        lines.append(f"| {split} | {counts['raw']} | {counts['prepared']} | {counts['quarantined']} |")
    for stage_name, stage_label in (("raw", "Brutos"), ("prepared", "Preparados")):
        lines += ["", f"## {stage_label}", "", "| Divisão | Benignos | Maliciosos | % benignos | % maliciosos |",
                  "| --- | ---: | ---: | ---: | ---: |"]
        for split, stats in report[stage_name]["splits"].items():
            proportions = stats["label_proportions"]
            benign = f"{100 * proportions['0']:.2f}%" if proportions['0'] is not None else "N/A"
            malicious = f"{100 * proportions['1']:.2f}%" if proportions['1'] is not None else "N/A"
            lines.append(f"| {split} | {stats['labels']['0']} | {stats['labels']['1']} | {benign} | {malicious} |")
        for field, label in (("category", "Categoria"), ("severity", "Gravidade"), ("source", "Fonte")):
            lines += ["", f"### {label}", "", "| Valor | Quantidade |", "| --- | ---: |"]
            for value, count in report[stage_name]["overall"]["distributions"][field].items():
                safe_value = value.replace("|", "\\|").replace("<", "&lt;").replace("\n", " ")
                lines.append(f"| {safe_value} | {count} |")
        lines += ["", "### Comprimento em caracteres e dados ausentes", "",
                  "```json", json.dumps({split: {key: stats[key] for key in (
                      "text_length_characters", "missing", "augmented", "missing_severity_benign",
                      "missing_severity_malicious", "unknown_severity")}
                      for split, stats in report[stage_name]["splits"].items()}, ensure_ascii=False, indent=2), "```"]
    quality = report["quality"]
    lines += ["", "## Problemas de qualidade", "",
              f"- Grupos com textos exatamente repetidos: {quality['exact_duplicate_groups']}.",
              f"- Ocorrências excedentes de texto repetido: {quality['exact_duplicate_extra_occurrences']}.",
              f"- Textos com conflito de rótulos: {len(quality['conflicts'])}.",
              f"- Componentes com sobreposição: {len(quality['cross_split_components'])}.",
              f"- Candidatos semelhantes após normalização (somente alerta): {len(quality['normalized_candidates'])}.",
              "", "### Exclusões por motivo", "", "| Motivo | Quantidade |", "| --- | ---: |"]
    for reason, count in quality["excluded_by_reason"].items():
        lines.append(f"| {REASON_LABELS[reason]} | {count} |")
    lines += ["", "Os motivos podem se sobrepor; reconciliação e quarentena contam registros únicos.",
              "", "### Sobreposições por par de divisões", "", "| Campo | Par | Antes | Depois |",
              "| --- | --- | ---: | ---: |"]
    for field, pairs in quality["overlaps_before"].items():
        for pair, details in pairs.items():
            lines.append(f"| {field} | {pair} | {details['shared_keys']} | {quality['overlaps_after'][field][pair]['shared_keys']} |")
    lines += ["", "## Limitações", "", *[f"- {item}" for item in LIMITATIONS], "",
              "Amostra qualitativa: um registro aprovado por estrato (divisão/rótulo/categoria),",
              "apenas train/validation, semente 42. Arquivo qualitative_sample.jsonl; revisão humana",
              "registrada no resumo versionado docs/dataset_report.md. Nenhum rótulo é alterado.", "",
              "O futuro baseline usará somente text -> label. Nenhum treinamento foi executado.", "",
              "Detalhes por divisão, IDs e exclusões estão em quality_report.json e quarantine.parquet.", ""]
    return "\n".join(lines)


def create_plots(audit: Audit, report_dir: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({"font.size": 10})
    labels, zero, one = [], [], []
    for split in SPLITS:
        for stage, title in (("raw", "bruto"), ("prepared", "preparado")):
            stats = audit.report[stage]["splits"][split]["labels"]
            labels.append(f"{split}\n{title}")
            zero.append(stats["0"])
            one.append(stats["1"])
    figure, axes = plt.subplots(figsize=(10, 5))
    axes.bar(labels, zero, label="0 — benigno", color="#19746B")
    bars = axes.bar(labels, one, bottom=zero, label="1 — malicioso", color="#C7603C")
    axes.bar_label(bars, labels=[str(a + b) for a, b in zip(zero, one)], padding=3)
    axes.set(ylabel="Registros", title="Rótulos por divisão — antes e depois da preparação")
    axes.margins(y=0.15)
    axes.legend()
    figure.tight_layout()
    figure.savefig(report_dir / "label_distribution.png", dpi=140)
    plt.close(figure)

    categories = sorted(audit.report["raw"]["overall"]["distributions"]["category"].items(), key=lambda item: item[1])
    figure, axes = plt.subplots(figsize=(10, max(5, len(categories) * 0.28)))
    bars = axes.barh([item[0] for item in categories], [item[1] for item in categories], color="#19746B")
    axes.bar_label(bars, padding=3, fontsize=8)
    axes.set(xlabel="Registros", title="Categorias dos dados brutos (inclui benignos)")
    axes.margins(x=0.18)
    figure.tight_layout()
    figure.savefig(report_dir / "category_distribution.png", dpi=140)
    plt.close(figure)

    figure, axes = plt.subplots(figsize=(9, 5))
    lengths = [[len(e.row["text"]) for e in audit.entries
                if valid_label(e.row.get("label")) and e.row["label"] == label and isinstance(e.row.get("text"), str)]
               for label in (0, 1)]
    axes.hist(lengths, bins=40, label=["0 — benigno", "1 — malicioso"], color=["#19746B", "#C7603C"])
    axes.set(xlabel="Comprimento em caracteres Unicode (sem normalização)", ylabel="Registros",
             title="Comprimentos dos textos brutos")
    axes.legend()
    figure.tight_layout()
    figure.savefig(report_dir / "text_lengths.png", dpi=140)
    plt.close(figure)


def run_preparation(
    dataset: Mapping[str, Any], revision: str, output_root: Path, report_root: Path,
    raw_root: Path, card: str = "", requested_revision: str | None = None,
) -> dict[str, Any]:
    """Exporta somente depois de auditar; execução existente nunca é sobrescrita."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise PreparationError("A revisão resolvida deve ser um SHA Git completo.")
    output_dir = output_root.resolve() / revision
    report_dir = report_root.resolve() / revision
    raw_dir = raw_root.resolve() / revision
    if len({output_dir, report_dir, raw_dir}) != 3:
        raise PreparationError("Destinos bruto, preparado e relatórios devem ser distintos.")
    if output_dir.exists() or report_dir.exists():
        raise PreparationError("Execução existente: selecione novos --output e --report-dir; nada foi sobrescrito.")
    report_dir.mkdir(parents=True)
    try:
        schemas = validate_schema(dataset)
        _snapshot(dataset, revision, raw_dir, card)
        audit = audit_records({split: dataset[split].to_list() for split in SPLITS})
        report = audit.report
        report.update({"dataset": DATASET_ID, "config": CONFIG, "revision": revision,
                       "requested_revision": requested_revision or revision, "schemas": schemas})
        write_json(report_dir / "quality_report.json", report)
        (report_dir / "quality_report.md").write_text(markdown_report(report), encoding="utf-8")
        quarantine_tables = []
        for split in SPLITS:
            excluded = [entry for entry in audit.entries if entry.split == split and entry.row_id in audit.reasons]
            original = dataset[split].select([entry.index for entry in excluded])
            # Dataset.select pode usar índices; to_list materializa a seleção correta.
            table = pa.Table.from_pylist(original.to_list(), schema=dataset[split].features.arrow_schema)
            table = table.append_column("_ps_row_id", pa.array([e.row_id for e in excluded], type=pa.string()))
            table = table.append_column("_ps_original_split", pa.array([split] * len(excluded), type=pa.string()))
            table = table.append_column("_ps_source_index", pa.array([e.index for e in excluded], type=pa.int64()))
            table = table.append_column("_ps_exclusion_reasons", pa.array(
                [audit.reasons[e.row_id] for e in excluded], type=pa.list_(pa.string())))
            quarantine_tables.append(table)
        pq.write_table(pa.concat_tables(quarantine_tables, promote_options="permissive"), report_dir / "quarantine.parquet")
        sample = qualitative_sample(audit)
        (report_dir / "qualitative_sample.jsonl").write_text(
            "".join(json.dumps(row, ensure_ascii=True) + "\n" for row in sample), encoding="utf-8")
        create_plots(audit, report_dir)
        check_integrity(audit)

        output_dir.parent.mkdir(parents=True, exist_ok=True)
        # Diretório temporário criado sob a raiz explicitamente escolhida; só ele é limpo.
        with TemporaryDirectory(prefix=".preparation-", dir=output_dir.parent) as temporary:
            stage = Path(temporary) / revision
            stage.mkdir()
            for split in SPLITS:
                indices = audit.kept[split]
                prepared = dataset[split].select(indices).add_column("_ps_row_id", [f"{split}:{index}" for index in indices])
                prepared.to_parquet(str(stage / f"{split}.parquet"))
                restored = pq.read_table(stage / f"{split}.parquet").to_pylist()
                expected = [{**dataset[split][index], "_ps_row_id": f"{split}:{index}"} for index in indices]
                if restored != expected:
                    raise PreparationError(f"Exportação alterou conteúdo ou metadados em {split}.")
            packages = {distribution.metadata["Name"]: distribution.version for distribution in metadata.distributions()}
            checksums = {}
            for prefix, directory in (("raw", raw_dir), ("reports", report_dir), ("processed", stage)):
                for path in sorted(directory.iterdir()):
                    if path.is_file():
                        checksums[f"{prefix}/{path.name}"] = file_sha256(path)
            manifest = {
                "status": "complete", "dataset": DATASET_ID, "config": CONFIG, "revision": revision,
                "requested_revision": requested_revision or revision,
                "created_at_utc": datetime.now(timezone.utc).isoformat(),
                "policy_version": POLICY_VERSION, "script_sha256": file_sha256(Path(__file__).resolve()),
                "python": sys.version, "packages": dict(sorted(packages.items())), "schemas": schemas,
                "counts": report["quality"]["reconciliation"], "checksums": checksums,
                "training_contract": report["training_contract"],
                "paths": {"raw": str(raw_dir), "processed": str(output_dir), "reports": str(report_dir)},
            }
            write_json(stage / "manifest.json", manifest)
            stage.rename(output_dir)
        return manifest
    except Exception as exc:
        write_json(report_dir / "failure.json", {"status": "failed", "revision": revision,
            "error_type": type(exc).__name__, "message": str(exc) if isinstance(exc, PreparationError)
            else "Falha na preparação; não há exportação marcada como concluída."})
        raise


def acquire_dataset(revision: str, cache_dir: Path) -> tuple[Any, str, str]:
    """Resolve a revisão uma vez e usa esse SHA tanto nos dados quanto na ficha."""
    cache_dir = cache_dir.resolve()
    os.environ["HF_HOME"] = str(cache_dir)
    os.environ["HF_HUB_CACHE"] = str(cache_dir / "hub")
    os.environ["HF_DATASETS_CACHE"] = str(cache_dir / "datasets")
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    os.environ["HF_HUB_DISABLE_XET"] = "1"
    from datasets import load_dataset
    from huggingface_hub import HfApi, hf_hub_download

    try:
        resolved = HfApi(token=False).dataset_info(DATASET_ID, revision=revision).sha
        if not isinstance(resolved, str) or not re.fullmatch(r"[0-9a-f]{40}", resolved):
            raise PreparationError("O Hub não retornou um SHA Git completo.")
        dataset = load_dataset(DATASET_ID, name=CONFIG, revision=resolved,
                               cache_dir=str(cache_dir / "datasets"), token=False)
        card_path = hf_hub_download(DATASET_ID, "README.md", repo_type="dataset", revision=resolved,
                                    cache_dir=str(cache_dir / "hub"), token=False)
        return dataset, resolved, Path(card_path).read_text(encoding="utf-8")
    except PreparationError:
        raise
    except Exception as exc:
        raise PreparationError(f"Falha na aquisição ({type(exc).__name__}); verifique conexão, certificados e revisão.") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", default=DEFAULT_REVISION, help="SHA, tag ou branch; será resolvida para SHA.")
    parser.add_argument("--output", type=Path, default=ROOT / "data/processed/neuralchemy/core",
                        help="Raiz de saída; a execução fica em <raiz>/<sha>.")
    parser.add_argument("--report-dir", type=Path, default=ROOT / "data/evaluation/neuralchemy/core",
                        help="Raiz dos relatórios e da quarentena.")
    parser.add_argument("--cache-dir", type=Path, default=ROOT / "data/raw/.hf-cache", help="Cache local Hugging Face.")
    args = parser.parse_args(argv)
    try:
        os.environ["MPLCONFIGDIR"] = str(args.cache_dir.resolve() / "matplotlib")
        # Somente no processo da CLI, antes dos clientes HTTP; verificação TLS permanece ativa.
        import truststore
        truststore.inject_into_ssl()
        dataset, resolved, card = acquire_dataset(args.revision, args.cache_dir)
        manifest = run_preparation(dataset, resolved, args.output, args.report_dir,
                                   ROOT / "data/raw/neuralchemy/core", card, args.revision)
    except (PreparationError, OSError, ImportError) as exc:
        parser.exit(2, f"Preparação não concluída: {exc}\n")
    print(json.dumps({"revision": resolved, "counts": manifest["counts"], "paths": manifest["paths"]},
                     ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
