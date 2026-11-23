"""Backup online consistente do ledger SQLite em modo WAL sem sobrescrita."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, "") and str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from prompt_sentry.lab.config import get_lab_settings
from prompt_sentry.prompt_guard_artifacts import file_sha256


def create_backup(database: Path, output: Path) -> dict[str, object]:
    """Cria cópia consistente via sqlite3.Connection.backup() e valida integridade."""
    src = database.resolve()
    dst = output.resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Banco SQLite de origem não encontrado em {src}.")
    if dst == src:
        raise ValueError("O destino do backup deve ser diferente do banco de origem.")
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        with dst.open("xb"):
            pass
    except FileExistsError:
        raise FileExistsError(f"Destino de backup já existe; sobrescrita recusada: {dst}.") from None

    source: sqlite3.Connection | None = None
    dest: sqlite3.Connection | None = None
    try:
        source = sqlite3.connect(src.as_uri() + "?mode=ro", uri=True, timeout=5)
        if source.execute("PRAGMA user_version").fetchone()[0] != 1:
            raise ValueError("Versão do banco de origem incompatível.")
        dest = sqlite3.connect(dst, timeout=5)
        source.backup(dest)
        if dest.execute("PRAGMA user_version").fetchone()[0] != 1:
            raise ValueError("Versão do banco de backup incompatível.")
        integrity = dest.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise ValueError(f"Falha de integridade no backup: {integrity}.")
    except Exception:
        if dest is not None:
            dest.close()
            dest = None
        if source is not None:
            source.close()
            source = None
        dst.unlink(missing_ok=True)
        raise
    finally:
        if dest is not None:
            dest.close()
        if source is not None:
            source.close()

    return {
        "source": str(src),
        "output": str(dst),
        "bytes": dst.stat().st_size,
        "sha256": file_sha256(dst),
        "integrity": "ok",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, help="Banco SQLite de origem; padrão do servidor.")
    parser.add_argument("--output", type=Path, required=True, help="Novo arquivo .sqlite3 de backup.")
    args = parser.parse_args(argv)
    try:
        database = args.database if args.database is not None else get_lab_settings().database
        report = create_backup(database, args.output)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        print(f"Backup do laboratório falhou ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
