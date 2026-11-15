"""Leitura e verificação dos artefatos da Fase 2A, sem aquisição ou alterações."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from numbers import Integral
from pathlib import Path
import re
from typing import Any

DATASET_ID = "neuralchemy/Prompt-injection-dataset"
REVISION = "7d70432dfcf47a821612cbf9d34e9d9e3ad20e75"
SPLITS = ("train", "validation", "test")


class ExperimentError(ValueError):
    """O experimento não pode prosseguir com os artefatos fornecidos."""


def file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


@dataclass(frozen=True)
class PreparedData:
    root: Path
    manifest: dict[str, Any]
    manifest_sha256: str


@dataclass(frozen=True)
class SplitData:
    row_ids: list[str]
    texts: list[str]
    labels: list[int]


def _rows(path: Path) -> list[dict[str, Any]]:
    import pyarrow.parquet as pq

    return pq.read_table(path).to_pylist()


def load_split(prepared: PreparedData, split: str) -> SplitData:
    if split not in SPLITS:
        raise ExperimentError("Divisão inválida.")
    rows = _rows(prepared.root / f"{split}.parquet")
    if len(rows) != prepared.manifest["counts"][split]["prepared"] or not rows:
        raise ExperimentError(f"Contagem inválida ou divisão vazia: {split}.")
    texts, labels, ids = [], [], []
    for row in rows:
        text, label, row_id = row.get("text"), row.get("label"), row.get("_ps_row_id")
        if not isinstance(text, str) or not text.strip():
            raise ExperimentError(f"Texto inválido em {split}.")
        if not isinstance(label, Integral) or isinstance(label, bool) or label not in (0, 1):
            raise ExperimentError(f"Rótulo inválido em {split}; esperado inteiro 0/1.")
        if not isinstance(row_id, str) or not re.fullmatch(rf"{split}:\d+", row_id):
            raise ExperimentError(f"ID de origem inválido em {split}.")
        texts.append(text)
        labels.append(int(label))
        ids.append(row_id)
    if len(set(ids)) != len(ids) or set(labels) != {0, 1}:
        raise ExperimentError(f"IDs repetidos ou uma classe ausente em {split}.")
    return SplitData(ids, texts, labels)


def verify_preparation(root: Path) -> PreparedData:
    """Auditoria prévia pode ler test; seleção/ajuste recebem somente train/validation."""
    root = root.resolve()
    if not root.is_dir():
        raise ExperimentError(f"Diretório preparado não encontrado: {root}")
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (manifest.get("status") != "complete" or manifest.get("dataset") != DATASET_ID
            or manifest.get("config") != "core" or manifest.get("revision") != REVISION
            or manifest.get("policy_version") != "1"):
        raise ExperimentError("Manifesto incompleto ou origem/revisão/política incompatível.")
    if manifest.get("training_contract") != {
        "input": "text", "target": "label", "classes": {"0": "benigno", "1": "malicioso"},
        "metadata_as_features": False,
    }:
        raise ExperimentError("Contrato de treinamento incompatível no manifesto.")
    directories = {"processed": root, **{key: Path(manifest["paths"][key]).resolve() for key in ("raw", "reports")}}
    checksums = manifest["checksums"]
    required = {f"{prefix}/{split}.parquet" for prefix in ("raw", "processed") for split in SPLITS}
    required |= {"raw/snapshot.json", "raw/dataset_card.md", "reports/quality_report.json", "reports/quarantine.parquet"}
    if not required <= checksums.keys():
        raise ExperimentError("Checksums obrigatórios ausentes.")
    for artifact, expected in checksums.items():
        parts = artifact.split("/")
        if len(parts) != 2 or parts[0] not in directories or parts[1] in ("", ".", "..") or "\\" in parts[1]:
            raise ExperimentError("Caminho inválido no manifesto.")
        if file_sha256(directories[parts[0]] / parts[1]) != expected:
            raise ExperimentError(f"Checksum divergente: {artifact}.")
    prepared = PreparedData(root, manifest, file_sha256(manifest_path))
    report = json.loads((directories["reports"] / "quality_report.json").read_text(encoding="utf-8"))
    # Reutiliza a política original, evitando uma segunda implementação de quarentena.
    from scripts.prepare_data import audit_records, check_integrity

    raw = {split: _rows(directories["raw"] / f"{split}.parquet") for split in SPLITS}
    audit = audit_records(raw)
    check_integrity(audit)
    if audit.report["quality"] != report["quality"]:
        raise ExperimentError("Auditoria reproduzida diverge do relatório original.")
    for split in SPLITS:
        expected_rows = [{**raw[split][i], "_ps_row_id": f"{split}:{i}"} for i in audit.kept[split]]
        if _rows(root / f"{split}.parquet") != expected_rows:
            raise ExperimentError(f"Conteúdo ou divisão original alterado: {split}.")
        if manifest["counts"][split] != audit.report["quality"]["reconciliation"][split]:
            raise ExperimentError(f"Reconciliação divergente: {split}.")
        load_split(prepared, split)
    quarantine = _rows(directories["reports"] / "quarantine.parquet")
    excluded = {entry.row_id: entry for entry in audit.entries if entry.row_id in audit.reasons}
    if len(quarantine) != len(excluded) or {row.get("_ps_row_id") for row in quarantine} != set(excluded):
        raise ExperimentError("Quarentena divergente.")
    for row in quarantine:
        entry = excluded[row["_ps_row_id"]]
        expected = {**entry.row, "_ps_row_id": entry.row_id, "_ps_original_split": entry.split,
                    "_ps_source_index": entry.index, "_ps_exclusion_reasons": audit.reasons[entry.row_id]}
        if row != expected:
            raise ExperimentError("Conteúdo da quarentena alterado.")
    return prepared
