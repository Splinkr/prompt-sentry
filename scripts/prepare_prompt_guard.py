"""Adquire explicitamente o snapshot oficial do Prompt Guard em CPU."""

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
    args = parser.parse_args(argv)
    try:
        from prompt_sentry.experiments.model_acquisition import download_prompt_guard
        report = download_prompt_guard(args.output, args.revision)
        summary = {k: report[k] for k in ("model_id", "revision", "total_bytes")}
        summary["reused"] = report.get("reused", False)
    except Exception as exc:
        parser.exit(2, f"Preparação do Prompt Guard não concluída ({type(exc).__name__}): {exc}\n")
    print(json.dumps(summary, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
