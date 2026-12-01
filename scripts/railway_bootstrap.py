"""Bootstrap idempotente do volume persistente (/data) no Railway via CLI."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, "") and str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from prompt_sentry.config import get_settings
from prompt_sentry.lab.config import get_lab_settings
from prompt_sentry.lab.store import LabStore
from prompt_sentry.prompt_guard_artifacts import MODEL_REVISION


def _ensure_writable_dir(directory: Path) -> None:
    try:
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".write-check-", delete=True):
            pass
    except OSError as exc:
        raise PermissionError(
            f"Diretório sem permissão de escrita ({directory}): {exc}. "
            "No Railway, defina RAILWAY_RUN_UID=0 ou ajuste as permissões do volume /data."
        ) from exc


def _download_pg2_online(prompt_guard_path: Path) -> dict[str, Any]:
    from prompt_sentry.experiments.model_acquisition import download_prompt_guard

    saved = {key: os.environ.pop(key, None) for key in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE")}
    try:
        report = download_prompt_guard(prompt_guard_path, MODEL_REVISION)
    finally:
        for key, value in saved.items():
            if value is not None:
                os.environ[key] = value
    return {
        "downloaded": not report.get("reused", False),
        "reused": bool(report.get("reused", False)),
        "model_id": report["model_id"],
        "revision": report["revision"],
        "total_bytes": report["total_bytes"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download-pg2", action="store_true", help="Baixa Prompt Guard 2 86M na revisão fixada.")
    parser.add_argument("--enable-lab", action="store_true", help="Habilita chamadas no ledger SQLite do Chat.")
    parser.add_argument("--verify", action="store_true", help="Executa verify_deployment.py ao final.")
    parser.add_argument("--prompt-guard-path", type=Path, help="Diretório destino do Prompt Guard 2 86M.")
    parser.add_argument("--database", type=Path, help="Caminho do banco SQLite do laboratório.")
    args = parser.parse_args(argv)

    try:
        settings = get_settings()
        lab_settings = get_lab_settings()
        prompt_guard_path = (
            args.prompt_guard_path if args.prompt_guard_path is not None else settings.prompt_guard_path
        ).resolve()
        database_path = (args.database if args.database is not None else lab_settings.database).resolve()

        _ensure_writable_dir(prompt_guard_path.parent)
        _ensure_writable_dir(database_path.parent)

        store = LabStore(database_path)
        enable_on_init = bool(args.enable_lab or lab_settings.unavailable_reason() is None)
        store.ensure_public_ready(lab_settings.limits, enable_calls=enable_on_init)
        if args.enable_lab:
            store.set_enabled(True)
        db_status = store.status()

        pg2_info: dict[str, Any] = {
            "path": str(prompt_guard_path),
            "present": (prompt_guard_path / "config.json").is_file(),
            "downloaded": False,
            "reused": False,
        }
        if args.download_pg2:
            download_info = _download_pg2_online(prompt_guard_path)
            pg2_info.update(download_info)
            pg2_info["present"] = (prompt_guard_path / "config.json").is_file()

        summary = {
            "status": "ok",
            "directories": {
                "models_parent": str(prompt_guard_path.parent),
                "lab_parent": str(database_path.parent),
            },
            "database": {
                "path": str(database_path),
                "exists": database_path.is_file(),
                "enabled": db_status["enabled"],
                "calls": db_status["calls"],
            },
            "prompt_guard": pg2_info,
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))

        if args.verify:
            from scripts import verify_deployment

            verify_argv = [
                "--prompt-guard-path", str(prompt_guard_path),
                "--database", str(database_path),
                "--load-models",
                "--require-db",
            ]
            lab_disabled = (
                not lab_settings.enabled
                and not lab_settings.profile_approved
                and lab_settings.unavailable_reason() is not None
                and not db_status["enabled"]
            )
            if lab_disabled:
                verify_argv.append("--require-lab-disabled")
            return verify_deployment.main(verify_argv)
        return 0
    except Exception as exc:
        print(f"Bootstrap do Railway falhou ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
