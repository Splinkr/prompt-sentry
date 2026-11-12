"""Interface reservada para preparação futura de datasets locais."""

import argparse
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Dataset bruto local.")
    parser.add_argument("--output", type=Path, required=True, help="CSV preparado de saída.")
    args = parser.parse_args()
    if not args.input.is_file():
        parser.error(f"Dataset não encontrado: {args.input}")
    parser.exit(2, "Preparação de dados ainda não implementada. Nenhum arquivo foi gerado.\n")


if __name__ == "__main__":
    raise SystemExit(main())
