"""Proveniência e limiar locais do Prompt Guard; nenhum download ou import de ML."""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from typing import Any

from prompt_sentry.baseline_artifacts import valid_threshold

MODEL_ID = "meta-llama/Llama-Prompt-Guard-2-86M"
MODEL_REVISION = "a8ded8e697ce7c355e395a0df51f94adb4a2fd27"
MODEL_FILES = ("config.json", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json",
               "model.safetensors", "README.md", "LICENSE", "USE_POLICY.md")
SNAPSHOT_NAME = "prompt_sentry_snapshot.json"
SELECTION_NAME = "prompt_sentry_selection.json"


def file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_snapshot(directory: Path, *, required: bool = False) -> dict[str, Any] | None:
    path = directory / SNAPSHOT_NAME
    if not path.exists() and not required:
        return None
    value = json.loads(path.read_text(encoding="utf-8"))
    if (value.get("schema_version") != 1 or value.get("status") != "complete"
            or value.get("model_id") != MODEL_ID or value.get("revision") != MODEL_REVISION
            or set(value.get("files", {})) != set(MODEL_FILES)):
        raise ValueError("Manifesto local do Prompt Guard incompatível.")
    for name in MODEL_FILES:
        record = value["files"][name]
        if ((directory / name).stat().st_size != record["bytes"]
                or file_sha256(directory / name) != record["sha256"]):
            raise ValueError(f"Arquivo do Prompt Guard alterado/incompleto: {name}.")
    if value.get("total_bytes") != sum(v["bytes"] for v in value["files"].values()):
        raise ValueError("Tamanho total do snapshot divergente.")
    return value


def read_selection(directory: Path, snapshot: dict[str, Any] | None) -> dict[str, Any] | None:
    path = directory / SELECTION_NAME
    if not path.exists():
        return None
    value = json.loads(path.read_text(encoding="utf-8"))
    if (snapshot is None or type(value.get("schema_version")) is not int or value["schema_version"] != 1
            or not valid_threshold(value.get("threshold"))
            or value.get("snapshot_sha256") != file_sha256(directory / SNAPSHOT_NAME)
            or value.get("model_sha256") != snapshot["files"]["model.safetensors"]["sha256"]
            or value.get("tokenizer_sha256") != snapshot["files"]["tokenizer.json"]["sha256"]
            or value.get("selection_split") != "validation" or value.get("weights_updated") is not False
            or value.get("temperature") != 1 or value.get("max_tokens") != 512
            or value.get("classes") != {"0": "benign", "1": "malicious"}):
        raise ValueError("Seleção de limiar do Prompt Guard inválida/incompatível.")
    import re
    if not isinstance(value.get("manifest_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", value["manifest_sha256"]):
        raise ValueError("Origem dos dados da seleção ausente.")
    coverage = value.get("coverage", {})
    if (any(type(coverage.get(k)) is not int or coverage[k] < 0 for k in ("total", "processed", "rejected"))
            or coverage["processed"] == 0 or coverage["processed"] + coverage["rejected"] != coverage["total"]):
        raise ValueError("Cobertura da seleção inválida.")
    return value
