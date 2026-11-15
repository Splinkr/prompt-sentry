"""Aquisição explícita e autenticada do snapshot oficial, somente pela CLI."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import json
import os
import sys

from prompt_sentry.prompt_guard_artifacts import (
    MODEL_FILES, MODEL_ID, MODEL_REVISION, SNAPSHOT_NAME, file_sha256, read_snapshot,
)


class AuthenticationRequiredError(ValueError):
    """A conta aprovada deve autenticar pela CLI oficial, fora do chat."""


def download_prompt_guard(output: Path, revision: str = MODEL_REVISION) -> dict[str, Any]:
    if revision != MODEL_REVISION:
        raise ValueError("Use a revisão SHA fixada para a Fase 3A.")
    output = output.resolve()
    if output.exists():
        existing = read_snapshot(output, required=True)
        return {**existing, "reused": True}
    import truststore
    truststore.inject_into_ssl()
    os.environ.setdefault("HF_HUB_DISABLE_XET", "1")
    os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")
    from huggingface_hub import HfApi, get_token, hf_hub_download

    if not get_token():
        raise AuthenticationRequiredError("Autentique a conta aprovada com .venv\\Scripts\\hf.exe auth login; não envie tokens ao chat.")
    api = HfApi(token=True)
    try:
        api.auth_check(MODEL_ID, repo_type="model", token=True)
        info = api.model_info(MODEL_ID, revision=revision, files_metadata=True, timeout=30)
    except Exception as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status in (401, 403):
            raise AuthenticationRequiredError("Conta sem acesso ao modelo; confira login e aprovação no Hugging Face.") from None
        raise ValueError(f"Consulta ao Hub falhou ({type(exc).__name__}); nenhum token foi registrado.") from None
    if info.sha != revision:
        raise ValueError("O Hub retornou revisão diferente da solicitada.")
    files = {entry.rfilename: entry for entry in info.siblings}
    if not set(MODEL_FILES) <= files.keys():
        raise ValueError("Snapshot oficial sem os arquivos necessários.")
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = output.parent / f".{output.name}.download-{revision}"
    marker = stage / "acquisition.json"
    expected = {"model_id": MODEL_ID, "revision": revision}
    if stage.exists():
        if not marker.is_file() or json.loads(marker.read_text(encoding="utf-8")) != expected:
            raise ValueError("Diretório parcial incompatível; nada será sobrescrito.")
    else:
        stage.mkdir()
        marker.write_text(json.dumps(expected), encoding="utf-8")
    records = {}
    for name in MODEL_FILES:
        print(f"Adquirindo {name}: {files[name].size} bytes", file=sys.stderr, flush=True)
        try:
            downloaded = Path(hf_hub_download(MODEL_ID, name, revision=revision, local_dir=stage, token=True))
        except Exception as exc:
            # Preserva downloads parciais para retomada; mensagens externas podem conter URLs assinadas.
            raise ValueError(f"Download incompleto ({type(exc).__name__}); arquivos parciais preservados.") from None
        if downloaded.resolve() != (stage / name).resolve():
            raise ValueError("O Hub retornou um caminho inesperado.")
        size, digest = downloaded.stat().st_size, file_sha256(downloaded)
        if size != files[name].size:
            raise ValueError(f"Tamanho divergente: {name}.")
        lfs = files[name].lfs
        if lfs is not None and digest != lfs.sha256:
            raise ValueError(f"SHA-256 oficial divergente: {name}.")
        records[name] = {"bytes": size, "sha256": digest}
    snapshot = {"schema_version": 1, "status": "complete", **expected, "files": records,
                "total_bytes": sum(record["bytes"] for record in records.values()),
                "created_at_utc": datetime.now(timezone.utc).isoformat()}
    (stage / SNAPSHOT_NAME).write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    read_snapshot(stage, required=True)
    # Ambos os caminhos resolvidos ficam sob o diretório de destino explicitamente escolhido.
    if stage.resolve().parent != output.parent or output.exists():
        raise ValueError("Destino alterado durante a aquisição; publicação interrompida.")
    stage.rename(output)
    return snapshot
