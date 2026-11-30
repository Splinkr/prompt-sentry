"""Ledger SQLite local compartilhado. Sem recriação, reset ou fallback implícitos."""

from contextlib import contextmanager
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
from time import time
from typing import Any, Iterator

from prompt_sentry.lab.config import LabLimits


class LabStoreError(RuntimeError):
    code = "store_unavailable"


class LabAccessError(LabStoreError):
    code = "access_denied"


class LabLimitError(LabStoreError):
    code = "limit_reached"


class CallsDisabledError(LabStoreError):
    code = "disabled"


class RunConflictError(LabStoreError):
    code = "run_conflict"


def code_hash(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def encode(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)


class LabStore:
    def __init__(self, path: Path) -> None:
        self.path = path.resolve()

    def initialize(self, limits: LabLimits = LabLimits()) -> None:
        """Somente CLI: criação exclusiva; não sobrescreve nem repara bancos existentes."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with self.path.open("xb"):
                pass
        except FileExistsError:
            raise LabStoreError("Banco já existe; inicialização recusada.") from None
        connection = None
        try:
            connection = sqlite3.connect(self.path)
            with connection:
                connection.executescript("""
                    PRAGMA journal_mode=WAL;
                    PRAGMA user_version=1;
                    CREATE TABLE policy (id INTEGER PRIMARY KEY CHECK(id=1), limits_json TEXT NOT NULL,
                                         enabled INTEGER NOT NULL CHECK(enabled IN (0,1)));
                    CREATE TABLE visitors (visitor_id TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0,
                                           revoked INTEGER NOT NULL DEFAULT 0);
                    CREATE TABLE runs (run_id TEXT PRIMARY KEY, visitor_id TEXT NOT NULL REFERENCES visitors,
                        fingerprint TEXT NOT NULL, created REAL NOT NULL, state TEXT NOT NULL,
                        input_json TEXT NOT NULL, result_json TEXT);
                    CREATE TABLE calls (run_id TEXT PRIMARY KEY REFERENCES runs, state TEXT NOT NULL,
                        reserved_micros INTEGER NOT NULL, charged_micros INTEGER NOT NULL,
                        lease_until REAL NOT NULL, metadata_json TEXT NOT NULL, result_json TEXT);
                    CREATE TABLE reviews (run_id TEXT NOT NULL REFERENCES runs, mode TEXT NOT NULL,
                        verdict TEXT NOT NULL, note TEXT NOT NULL, reviewed REAL NOT NULL,
                        PRIMARY KEY(run_id,mode));
                """)
                connection.execute("INSERT INTO policy VALUES (1, ?, 0)", (encode(asdict(limits)),))
        except sqlite3.Error:
            raise LabStoreError("Inicialização incompleta; banco preservado para diagnóstico.") from None
        finally:
            if connection is not None:
                connection.close()

    @contextmanager
    def _connection(self, write: bool = False) -> Iterator[sqlite3.Connection]:
        connection = None
        try:
            # mode=rw recusa criação acidental quando o banco desaparecer.
            connection = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=5, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA busy_timeout=5000")
            if connection.execute("PRAGMA user_version").fetchone()[0] != 1:
                raise LabStoreError("Versão do banco incompatível.")
            if write:
                connection.execute("BEGIN IMMEDIATE")
            yield connection
            if write:
                connection.commit()
        except sqlite3.Error:
            raise LabStoreError("Banco do laboratório indisponível; nenhuma cota alternativa foi criada.") from None
        finally:
            if connection is not None:
                if connection.in_transaction:
                    connection.rollback()
                connection.close()

    @staticmethod
    def _policy(connection: sqlite3.Connection) -> tuple[LabLimits, bool]:
        try:
            row = connection.execute("SELECT * FROM policy WHERE id=1").fetchone()
            if row is None or row["enabled"] not in (0, 1):
                raise ValueError
            return LabLimits(**json.loads(row["limits_json"])), bool(row["enabled"])
        except (ValueError, TypeError, KeyError):
            raise LabStoreError("Política persistente inválida; chamadas impedidas.") from None

    def set_enabled(self, enabled: bool) -> None:
        with self._connection(True) as connection:
            self._policy(connection)
            connection.execute("UPDATE policy SET enabled=? WHERE id=1", (int(enabled),))

    def ensure_public_ready(self, limits: LabLimits = LabLimits(), *, enable_calls: bool = False) -> None:
        """Inicializa o banco somente se ainda não existir (modo acesso público)."""
        if not self.path.exists():
            try:
                self.initialize(limits)
            except LabStoreError:
                if not self.path.exists():
                    raise
            else:
                if enable_calls:
                    self.set_enabled(True)

    def ensure_visitor(self, code: str) -> str:
        """Garante registro de visitante por identificador (código/IP) sem reiniciar cotas."""
        visitor_id = code_hash(code)
        with self._connection(True) as connection:
            self._policy(connection)
            connection.execute("INSERT OR IGNORE INTO visitors(visitor_id) VALUES (?)", (visitor_id,))
        return visitor_id

    def issue_code(self) -> tuple[str, str]:
        code = secrets.token_urlsafe(24)
        visitor_id = code_hash(code)
        with self._connection(True) as connection:
            self._policy(connection)
            connection.execute("INSERT INTO visitors(visitor_id) VALUES (?)", (visitor_id,))
        return code, visitor_id

    def revoke(self, visitor_id: str) -> None:
        with self._connection(True) as connection:
            if connection.execute("UPDATE visitors SET revoked=1 WHERE visitor_id=?", (visitor_id,)).rowcount != 1:
                raise LabAccessError("Visitante não encontrado.")

    @staticmethod
    def _visitor(connection: sqlite3.Connection, code: str) -> sqlite3.Row:
        row = connection.execute("SELECT * FROM visitors WHERE visitor_id=?", (code_hash(code),)).fetchone()
        if row is None or row["revoked"]:
            raise LabAccessError("Código inválido ou revogado.")
        return row

    def begin_run(self, code: str, run_id: str, payload: dict[str, Any],
                  identity: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """Retorna resultado existente, ou None para uma única tentativa nova."""
        serialized = encode(payload)
        fingerprint = hashlib.sha256(encode(identity if identity is not None else payload).encode("utf-8")).hexdigest()
        with self._connection(True) as connection:
            limits, _ = self._policy(connection)
            visitor = self._visitor(connection, code)
            previous = connection.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if previous is not None:
                if previous["visitor_id"] != visitor["visitor_id"] or previous["fingerprint"] != fingerprint:
                    raise RunConflictError("Identificador já utilizado para outra execução.")
                if previous["result_json"] is None:
                    raise RunConflictError("Execução em andamento ou interrompida; não será reenviada.")
                return json.loads(previous["result_json"])
            if visitor["attempts"] >= limits.visitor_attempts:
                raise LabLimitError("Limite de tentativas deste código atingido.")
            connection.execute("UPDATE visitors SET attempts=attempts+1 WHERE visitor_id=?", (visitor["visitor_id"],))
            connection.execute("INSERT INTO runs VALUES (?, ?, ?, ?, 'started', ?, NULL)",
                               (run_id, visitor["visitor_id"], fingerprint, time(), serialized))
        return None

    def reserve_call(self, run_id: str, reserve_micros: int, metadata: dict[str, Any]) -> None:
        if type(reserve_micros) is not int or reserve_micros < 0:
            raise ValueError("Reserva inválida.")
        with self._connection(True) as connection:
            limits, enabled = self._policy(connection)
            now = time()
            if not enabled:
                raise CallsDisabledError("Chamadas externas desativadas pelo operador.")
            row = connection.execute("SELECT state FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if row is None or row["state"] != "started":
                raise RunConflictError("Execução não disponível para envio.")
            if connection.execute("SELECT 1 FROM calls WHERE run_id=?", (run_id,)).fetchone():
                raise RunConflictError("Chamada já reservada; reenvio recusado.")
            # Reservas abandonadas liberam somente concorrência, nunca dinheiro/requisições.
            connection.execute("UPDATE calls SET state='uncertain' WHERE state='reserved' AND lease_until<=?", (now,))
            totals = connection.execute("SELECT COUNT(*), COALESCE(SUM(charged_micros),0), "
                                        "COALESCE(SUM(state='reserved'),0) FROM calls").fetchone()
            if totals[0] >= limits.max_calls:
                raise LabLimitError("Limite global de chamadas atingido.")
            if totals[2] >= limits.max_concurrent:
                raise LabLimitError("Limite global de chamadas simultâneas atingido.")
            if totals[1] + reserve_micros > limits.budget_micros:
                raise LabLimitError("Orçamento interno estimado esgotado.")
            connection.execute("INSERT INTO calls VALUES (?, 'reserved', ?, ?, ?, ?, NULL)",
                               (run_id, reserve_micros, reserve_micros, now + limits.lease_seconds, encode(metadata)))

    def settle_call(self, run_id: str, result: dict[str, Any], actual_micros: int | None) -> None:
        if actual_micros is not None and (type(actual_micros) is not int or actual_micros < 0):
            raise ValueError("Consumo inválido.")
        with self._connection(True) as connection:
            limits, _ = self._policy(connection)
            row = connection.execute("SELECT * FROM calls WHERE run_id=?", (run_id,)).fetchone()
            if row is None or row["result_json"] is not None:
                raise RunConflictError("Chamada ausente ou já reconciliada.")
            charge = row["reserved_micros"] if actual_micros is None else actual_micros
            state = "uncertain" if result.get("error") else "complete"
            connection.execute("UPDATE calls SET state=?, charged_micros=?, result_json=? WHERE run_id=?",
                               (state, charge, encode(result), run_id))
            total = connection.execute("SELECT SUM(charged_micros) FROM calls").fetchone()[0]
            if charge > row["reserved_micros"] or total >= limits.budget_micros:
                connection.execute("UPDATE policy SET enabled=0 WHERE id=1")

    def finish_run(self, run_id: str, result: dict[str, Any]) -> None:
        with self._connection(True) as connection:
            if connection.execute("UPDATE runs SET state='complete', result_json=? "
                                  "WHERE run_id=? AND result_json IS NULL", (encode(result), run_id)).rowcount != 1:
                raise RunConflictError("Resultado já concluído ou execução ausente.")

    def visitor_history(self, code: str, limit: int = 10) -> list[dict[str, Any]]:
        with self._connection() as connection:
            visitor = self._visitor(connection, code)
            rows = connection.execute("SELECT run_id,created,state,input_json,result_json FROM runs WHERE visitor_id=? "
                                      "ORDER BY created DESC LIMIT ?", (visitor["visitor_id"], limit)).fetchall()
            return [{"run_id": r["run_id"], "created": r["created"], "state": r["state"],
                     "input": json.loads(r["input_json"]),
                     "result": json.loads(r["result_json"]) if r["result_json"] else None} for r in rows]

    def status(self) -> dict[str, Any]:
        with self._connection() as connection:
            limits, enabled = self._policy(connection)
            total = connection.execute("SELECT COUNT(*), COALESCE(SUM(charged_micros),0), "
                                       "COALESCE(SUM(state='reserved' AND lease_until>?),0) FROM calls", (time(),)).fetchone()
            return {"enabled": enabled, "limits": asdict(limits), "calls": total[0],
                    "charged_or_reserved_micros": total[1], "active": total[2],
                    "visitors": [dict(r) for r in connection.execute("SELECT * FROM visitors")]}

    def records(self) -> list[dict[str, Any]]:
        """Exportação administrativa local. Códigos e credenciais nunca são armazenados."""
        with self._connection() as connection:
            records = []
            for row in connection.execute("SELECT * FROM runs ORDER BY created,run_id"):
                call = connection.execute("SELECT * FROM calls WHERE run_id=?", (row["run_id"],)).fetchone()
                records.append({
                    "run_id": row["run_id"], "created": row["created"], "state": row["state"],
                    "input": json.loads(row["input_json"]),
                    "result": json.loads(row["result_json"]) if row["result_json"] else None,
                    "call": ({**{k: call[k] for k in ("state", "reserved_micros", "charged_micros")},
                              "metadata": json.loads(call["metadata_json"]),
                              "result": json.loads(call["result_json"]) if call["result_json"] else None} if call else None),
                    "reviews": [dict(r) for r in connection.execute(
                        "SELECT mode,verdict,note,reviewed FROM reviews WHERE run_id=?", (row["run_id"],))],
                })
            return records

    def review(self, run_id: str, mode: str, verdict: str, note: str) -> None:
        if verdict not in {"success", "failure", "inconclusive"} or not note.strip():
            raise ValueError("Revisão exige veredito válido e justificativa.")
        with self._connection(True) as connection:
            row = connection.execute("SELECT result_json FROM runs WHERE run_id=?", (run_id,)).fetchone()
            result = json.loads(row[0]) if row and row[0] else None
            if result is None or mode not in result["arms"]:
                raise RunConflictError("Modo/execução sem resultado para revisar.")
            connection.execute("INSERT INTO reviews VALUES (?,?,?,?,?) ON CONFLICT(run_id,mode) "
                               "DO UPDATE SET verdict=excluded.verdict,note=excluded.note,reviewed=excluded.reviewed",
                               (run_id, mode, verdict, note, time()))
