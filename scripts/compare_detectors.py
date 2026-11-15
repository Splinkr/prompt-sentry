"""Compara relatórios por ID sem executar novamente os detectores."""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Diretório preparado com manifesto.")
    parser.add_argument("--baseline-report", type=Path, required=True)
    parser.add_argument("--rules-report", type=Path, required=True)
    parser.add_argument("--prompt-guard-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        from prompt_sentry.experiments.comparison import compare_detectors
        report = compare_detectors(args.input, {"baseline": args.baseline_report, "rules": args.rules_report,
                                               "prompt_guard": args.prompt_guard_report}, args.output)
    except Exception as exc:
        parser.exit(2, f"Comparação não concluída ({type(exc).__name__}): {exc}\n")
    print(json.dumps({k: report[k] for k in ("common_count", "individual", "common", "disagreement_counts")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
