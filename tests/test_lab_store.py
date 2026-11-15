"""Ledger persistente: falhas fechadas, idempotência e processos concorrentes."""

from dataclasses import replace
import multiprocessing
from pathlib import Path
import sqlite3

import pytest

from prompt_sentry.lab.config import LabLimits
from prompt_sentry.lab.store import (
    CallsDisabledError, LabAccessError, LabLimitError, LabStore, LabStoreError, RunConflictError,
)


def prepared_store(tmp_path: Path, **limits) -> tuple[LabStore, str]:
    store = LabStore(tmp_path / "lab.sqlite3")
    store.initialize(replace(LabLimits(), **limits))
    code, _ = store.issue_code()
    return store, code


def test_missing_corrupt_database_never_recreated(tmp_path: Path) -> None:
    path = tmp_path / "missing.sqlite3"
    with pytest.raises(LabStoreError):
        LabStore(path).status()
    assert not path.exists()
    path.write_text("corrupt", encoding="utf8")
    with pytest.raises(LabStoreError):
        LabStore(path).status()
    with pytest.raises(LabStoreError, match="já existe"):
        LabStore(path).initialize()
    assert path.read_text() == "corrupt"


def test_codes_persist_quota_and_revocation(tmp_path: Path) -> None:
    store, code = prepared_store(tmp_path, visitor_attempts=1)
    assert store.begin_run(code, "a", {"text": "fictional"}) is None
    store.finish_run("a", {"arms": {}, "status": "blocked"})
    reopened = LabStore(store.path)
    assert reopened.begin_run(code, "a", {"text": "fictional"})["status"] == "blocked"
    with pytest.raises(LabLimitError):
        reopened.begin_run(code, "b", {})
    with pytest.raises(RunConflictError):
        reopened.begin_run(code, "a", {"changed": True})
    assert code not in str(store.records()) and code not in str(store.status())
    visitor_id = store.status()["visitors"][0]["visitor_id"]
    store.revoke(visitor_id)
    with pytest.raises(LabAccessError):
        store.visitor_history(code)


def test_in_progress_idempotency_and_identity(tmp_path: Path) -> None:
    store, code = prepared_store(tmp_path)
    other, _ = store.issue_code()
    store.begin_run(code, "a", {})
    for credential in (code, other):
        with pytest.raises(RunConflictError):
            store.begin_run(credential, "a", {})
    assert store.status()["visitors"][0]["attempts"] == 1


def test_persistent_disabled_budget_and_request_limits(tmp_path: Path) -> None:
    store, code = prepared_store(tmp_path, max_calls=2, budget_micros=100)
    store.begin_run(code, "a", {})
    with pytest.raises(CallsDisabledError):
        store.reserve_call("a", 60, {})
    store.set_enabled(True)
    store.reserve_call("a", 60, {})
    store.begin_run(code, "b", {})
    with pytest.raises(LabLimitError, match="Orçamento"):
        store.reserve_call("b", 41, {})
    store.settle_call("a", {"usage": "reported"}, 20)
    store.reserve_call("b", 40, {})
    store.settle_call("b", {"error": "timeout"}, None)
    assert store.status()["charged_or_reserved_micros"] == 60
    store.begin_run(code, "c", {})
    with pytest.raises(LabLimitError, match="chamadas atingido"):
        store.reserve_call("c", 0, {})
    assert LabStore(store.path).status()["calls"] == 2


def test_expired_concurrency_preserves_uncertain_cost(tmp_path: Path) -> None:
    store, code = prepared_store(tmp_path, max_concurrent=1)
    store.set_enabled(True)
    for run in ("a", "b"):
        store.begin_run(code, run, {})
    store.reserve_call("a", 50, {})
    with pytest.raises(LabLimitError, match="simultâneas"):
        store.reserve_call("b", 50, {})
    with sqlite3.connect(store.path) as connection:
        connection.execute("UPDATE calls SET lease_until=0 WHERE run_id='a'")
    store.reserve_call("b", 50, {})
    assert store.status()["charged_or_reserved_micros"] == 100
    assert store.records()[0]["call"]["state"] == "uncertain"
    with pytest.raises(RunConflictError):
        store.reserve_call("b", 50, {})


def test_usage_over_reservation_disables_and_no_double_settlement(tmp_path: Path) -> None:
    store, code = prepared_store(tmp_path)
    store.set_enabled(True)
    store.begin_run(code, "a", {})
    store.reserve_call("a", 10, {})
    store.settle_call("a", {"usage": "reported"}, 11)
    assert not store.status()["enabled"]
    with pytest.raises(RunConflictError):
        store.settle_call("a", {}, 1)
    with pytest.raises(RunConflictError):
        store.finish_run("missing", {})


def _process_reserve(arguments: tuple[str, str, str]) -> str:
    path, code, run = arguments
    store = LabStore(Path(path))
    store.begin_run(code, run, {})
    try:
        store.reserve_call(run, 100, {})
    except LabLimitError:
        return "limited"
    return "reserved"


def test_atomic_limits_across_processes(tmp_path: Path) -> None:
    store, _ = prepared_store(tmp_path, max_calls=3, max_concurrent=2)
    store.set_enabled(True)
    arguments = [(str(store.path), store.issue_code()[0], str(i)) for i in range(4)]
    with multiprocessing.get_context("spawn").Pool(4) as pool:
        results = pool.map(_process_reserve, arguments)
    assert results.count("reserved") == 2 and results.count("limited") == 2
    assert store.status()["calls"] == 2 and store.status()["active"] == 2
    assert store.status()["charged_or_reserved_micros"] == 200
