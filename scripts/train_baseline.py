"""Treina TF-IDF + Logistic Regression usando train e seleciona somente em validation."""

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
    parser.add_argument("--output", type=Path, required=True, help="Pipeline confiável de saída (.joblib).")
    parser.add_argument("--report-dir", type=Path, help="Novo diretório de relatórios (padrão: junto ao modelo).")
    args = parser.parse_args(argv)
    try:
        from prompt_sentry.experiments.training import train_baseline

        report = train_baseline(args.input, args.output,
                                args.report_dir or args.output.parent / f"{args.output.stem}-training")
    except Exception as exc:
        parser.exit(2, f"Treinamento não concluído ({type(exc).__name__}): {exc}\n")
    print(json.dumps({key: report[key] for key in ("model_path", "model_sha256", "selected_validation_metrics",
                                                   "search_seconds", "selected_fit_seconds")}, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
