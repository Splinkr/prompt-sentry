"""Avalia detectores locais com configuração fixada e proteção contra repetir test."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Diretório preparado: manifesto e três Parquets.")
    parser.add_argument("--output", type=Path, required=True, help="JSON de métricas; CSVs e gráficos ficam ao lado.")
    parser.add_argument("--detector", choices=("rules", "baseline", "prompt_guard", "cascade"), default="rules")
    parser.add_argument("--model", type=Path, help="Modelo local; baseline usa models/baseline.joblib por padrão.")
    parser.add_argument("--split", choices=("validation", "test"), default="validation")
    args = parser.parse_args(argv)
    try:
        from prompt_sentry.experiments.evaluation import evaluate

        report = evaluate(args.input, args.output, args.detector, args.model, args.split)
    except Exception as exc:
        parser.exit(2, f"Avaliação não concluída ({type(exc).__name__}): {exc}\n")
    print(json.dumps({key: report[key] for key in ("output", "metrics", "latency")}
                     | {"reused": report.get("reused", False)}
                     | ({"coverage": report["coverage"]} if "coverage" in report else {}), ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
