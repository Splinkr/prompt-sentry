"""Adquire o snapshot oficial e seleciona somente o limiar em validation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main(argv: list[str] | None = None) -> int:
    from prompt_sentry.prompt_guard_artifacts import MODEL_REVISION

    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    download = commands.add_parser("download", help="Download autenticado e verificável, sem código remoto.")
    download.add_argument("--revision", default=MODEL_REVISION)
    download.add_argument("--output", type=Path, default=ROOT / "models/prompt-guard-2-86m")
    selection = commands.add_parser("select-threshold", help="Pesos fixos; maior F1 somente em validation.")
    selection.add_argument("--input", type=Path, required=True)
    selection.add_argument("--model", type=Path, default=ROOT / "models/prompt-guard-2-86m")
    selection.add_argument("--output", type=Path, required=True, help="Novo relatório JSON de validação.")
    args = parser.parse_args(argv)
    try:
        if args.command == "download":
            from prompt_sentry.experiments.model_acquisition import download_prompt_guard
            report = download_prompt_guard(args.output, args.revision)
            summary = {k: report[k] for k in ("model_id", "revision", "total_bytes")}
            summary["reused"] = report.get("reused", False)
        else:
            from prompt_sentry.experiments.prompt_guard_selection import select_prompt_guard_threshold
            report = select_prompt_guard_threshold(args.input, args.model, args.output)
            summary = {k: report[k] for k in ("threshold", "coverage", "metrics")}
    except Exception as exc:
        parser.exit(2, f"Preparação do Prompt Guard não concluída ({type(exc).__name__}): {exc}\n")
    print(json.dumps(summary, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
