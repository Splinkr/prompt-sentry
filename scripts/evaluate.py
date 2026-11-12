"""Interface reservada para avaliação futura em dados rotulados reais."""

import argparse
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="CSV de avaliação rotulado.")
    parser.add_argument("--output", type=Path, required=True, help="Arquivo JSON de métricas.")
    parser.add_argument("--detector", choices=("rules", "baseline", "prompt_guard"), default="rules")
    args = parser.parse_args()
    if not args.input.is_file():
        parser.error(f"Dataset não encontrado: {args.input}")
    parser.exit(2, "Avaliação ainda não implementada. Nenhuma métrica foi calculada.\n")


if __name__ == "__main__":
    raise SystemExit(main())
