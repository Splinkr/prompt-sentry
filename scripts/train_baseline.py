"""Interface reservada para treinamento futuro de TF-IDF + Logistic Regression."""

import argparse
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="CSV rotulado e preparado.")
    parser.add_argument("--output", type=Path, required=True, help="Pipeline .joblib de saída.")
    args = parser.parse_args()
    if not args.input.is_file():
        parser.error(f"Dataset não encontrado: {args.input}")
    parser.exit(2, "Treinamento ainda não implementado. Nenhum modelo foi treinado ou salvo.\n")


if __name__ == "__main__":
    raise SystemExit(main())
