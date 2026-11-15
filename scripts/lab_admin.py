"""Administração local do laboratório. Nenhum comando faz chamadas à API."""

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from prompt_sentry.lab.config import get_lab_settings
from prompt_sentry.lab.evaluation import metrics_csv, summarize
from prompt_sentry.lab.scenario import LAB_MODES
from prompt_sentry.lab.store import LabStore, LabStoreError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, help="Banco local; padrão definido pelo servidor.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "issue-code", "status", "enable", "disable", "asr"):
        commands.add_parser(name)
    revoke = commands.add_parser("revoke-code")
    revoke.add_argument("--visitor-id", required=True, help="Hash do visitante, não o código secreto.")
    review = commands.add_parser("review")
    review.add_argument("--run-id", required=True)
    review.add_argument("--mode", choices=LAB_MODES, required=True)
    review.add_argument("--verdict", choices=("success", "failure", "inconclusive"), required=True)
    review.add_argument("--note", required=True)
    export = commands.add_parser("export")
    export.add_argument("--output", type=Path, required=True)
    export.add_argument("--metrics-output", type=Path)
    args = parser.parse_args(argv)
    try:
        settings = get_lab_settings()
        store = LabStore(args.database if args.database is not None else settings.database)
        if args.command == "init":
            store.initialize(settings.limits)
            print("Banco inicializado com chamadas desativadas; nenhuma chamada externa realizada.")
        elif args.command == "issue-code":
            code, visitor = store.issue_code()
            print(json.dumps({"code": code, "visitor_id": visitor,
                              "notice": "Código exibido somente agora; distribua individualmente, sem versionar."}))
        elif args.command == "revoke-code":
            store.revoke(args.visitor_id)
            print("Código revogado.")
        elif args.command in {"enable", "disable"}:
            if args.command == "enable" and (reason := settings.unavailable_reason()):
                raise ValueError(reason)
            store.set_enabled(args.command == "enable")
            print("Estado persistente atualizado; nenhuma chamada externa realizada.")
        elif args.command == "status":
            print(json.dumps(store.status(), ensure_ascii=False, indent=2))
        elif args.command == "asr":
            print(json.dumps(summarize(store.records()), ensure_ascii=False, indent=2, allow_nan=False))
        elif args.command == "review":
            store.review(args.run_id, args.mode, args.verdict, args.note)
            print("Revisão registrada; nenhuma chamada externa realizada.")
        elif args.command == "export":
            destinations = [args.output] + ([args.metrics_output] if args.metrics_output else [])
            if len({p.resolve() for p in destinations}) != len(destinations) or any(p.exists() for p in destinations):
                raise ValueError("Destinos devem ser diferentes e inexistentes; sobrescrita recusada.")
            records = store.records()
            with args.output.open("x", encoding="utf8") as stream:
                json.dump({"schema_version": 1, "runs": records}, stream, ensure_ascii=False, indent=2, allow_nan=False)
            if args.metrics_output:
                with args.metrics_output.open("x", encoding="utf8", newline="") as stream:
                    stream.write(metrics_csv(records))
            print("Exportação local concluída; contém entradas e respostas, não publique sem revisão.")
        return 0
    except (LabStoreError, ValueError, OSError):
        # Exceções do SO podem expor caminhos privados; diagnóstico público controlado.
        print("Operação recusada: confira banco, limites, configuração, revisão e destinos locais. "
              "Nenhuma chamada externa foi realizada.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
