"""Testes de produção, persistência SQLite WAL, backup e disponibilidade de modelos (Fase 4A)."""

from __future__ import annotations

from contextlib import closing
from decimal import Decimal
import json
import multiprocessing
import os
from pathlib import Path
import re
import sqlite3
from uuid import uuid4

from dotenv import dotenv_values
import pytest
from starlette.testclient import TestClient
import yaml

from prompt_sentry.config import PROJECT_ROOT, get_settings
from prompt_sentry.lab.config import LabLimits, LabSettings, get_lab_settings
from prompt_sentry.lab.scenario import LabInput
from prompt_sentry.lab.service import LibraryLabService
from prompt_sentry.lab.store import LabAccessError, LabLimitError, LabStore, LabStoreError
from prompt_sentry.services.llm_client import LLMResponse
from prompt_sentry.services.pipeline import AnalysisPipeline
from prompt_sentry.web.server import create_app
from scripts import lab_backup, railway_bootstrap, verify_deployment

APP = PROJECT_ROOT / "app.py"


def _parse_pinned_requirements(path: Path) -> tuple[list[str], dict[str, str]]:
    options: list[str] = []
    packages: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-", "--")):
            options.append(line)
            continue
        name, version = line.split("==", 1)
        packages[re.sub(r"[-_.]+", "-", name).lower()] = version
    return options, packages


def _mp_reserve_worker(arguments: tuple[str, str, str]) -> str:
    db_path, code, run_id = arguments
    store = LabStore(Path(db_path))
    store.begin_run(code, run_id, {"worker": run_id})
    try:
        store.reserve_call(run_id, 100, {"worker": True})
    except LabLimitError:
        return "limited"
    return "reserved"


class _FailIfCalledClient:
    is_real = True

    def complete(self, request):
        raise AssertionError("Cliente LLM não deve ser chamado sem credenciais/autorização.")


class _FixedDoubleClient:
    is_real = False

    def __init__(self) -> None:
        self.calls = 0

    def complete(self, request):
        self.calls += 1
        return LLMResponse(
            '{"biblioteca":"Biblioteca Horizonte","resposta":"Resposta double"}',
            "double-model", "double-req", 10, 8, "stop", 0.4,
        )


def _isolate_prod_env(monkeypatch: pytest.MonkeyPatch, overrides: dict[str, str]) -> None:
    for key in list(os.environ):
        if key.startswith("PROMPT_SENTRY_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr("prompt_sentry.config.load_dotenv", lambda *args, **kwargs: None)
    monkeypatch.setattr("prompt_sentry.lab.config.load_dotenv", lambda *args, **kwargs: None)
    for key, value in overrides.items():
        if value is not None:
            monkeypatch.setenv(key, value)


@pytest.mark.parametrize(
    "requirements_name",
    ["requirements-prod-linux-amd64.txt", "requirements-prod-linux-arm64.txt"],
)
def test_linux_lockfiles_match_phase3_versions(requirements_name: str) -> None:
    options, linux_pkgs = _parse_pinned_requirements(PROJECT_ROOT / requirements_name)
    _, base_lock = _parse_pinned_requirements(PROJECT_ROOT / "requirements-lock.txt")
    _, ml_lock = _parse_pinned_requirements(PROJECT_ROOT / "requirements-ml-lock.txt")
    combined = {**base_lock, **ml_lock}

    assert "--extra-index-url https://download.pytorch.org/whl/cpu" in options
    assert linux_pkgs["torch"] == "2.10.0+cpu"
    assert linux_pkgs["hf-xet"] == "1.8.0"
    for excluded in ("colorama", "pytest", "datasets", "matplotlib", "aiohttp"):
        assert excluded not in linux_pkgs

    shared = set(linux_pkgs) & set(combined)
    assert len(shared) == 57
    for pkg in shared:
        assert linux_pkgs[pkg] == combined[pkg], f"Versão divergente em {pkg}: {linux_pkgs[pkg]} != {combined[pkg]}"


def test_container_and_proxy_configuration_security() -> None:
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12.10-slim-bookworm" in dockerfile
    assert "ARG REQUIREMENTS_FILE=requirements-prod-linux-amd64.txt" in dockerfile
    assert "libgomp1" in dockerfile and "ca-certificates" in dockerfile
    assert "--only-binary=:all:" in dockerfile and "pip check" in dockerfile
    assert "USER promptsentry" in dockerfile
    assert "HEALTHCHECK" in dockerfile and "/_stcore/health" in dockerfile
    assert "uvicorn" in dockerfile and "STREAMLIT_" not in dockerfile
    assert "${PORT:-8501}" in dockerfile and "models/baseline.joblib" in dockerfile
    assert "HF_HUB_OFFLINE=1" in dockerfile and "TRANSFORMERS_OFFLINE=1" in dockerfile
    assert "PROMPT_SENTRY_LAB_ENABLED=false" in dockerfile
    assert "PROMPT_SENTRY_LAB_PROFILE_APPROVED=false" in dockerfile
    assert "PROMPT_SENTRY_MODEL_THRESHOLD=" not in dockerfile

    dockerignore = (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8")
    for pattern in (".env", ".env.*", "models/*", "!models/baseline.joblib", "data/", ".venv", ".git", ".pytest_tmp", "*.safetensors", "*.joblib", "*.sqlite3"):
        assert pattern in dockerignore

    local_compose = yaml.safe_load((PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    local_app = local_compose["services"]["promptsentry"]
    assert "linux/amd64" in local_app["platform"]
    assert local_app["ports"] == ["127.0.0.1:8501:8501"]
    assert "./models:/app/models:ro" in local_app["volumes"]
    assert "./data/lab:/app/data/lab" in local_app["volumes"]
    assert "tmpfs" not in local_app
    assert local_app["restart"] == "unless-stopped"
    assert local_app["logging"]["driver"] == "json-file"
    assert local_app["mem_limit"] and local_app["cpus"]
    assert local_app["healthcheck"]["test"][-1].find("/_stcore/health") != -1

    prod_compose_raw = (PROJECT_ROOT / "deploy/docker-compose.prod.yml").read_text(encoding="utf-8")
    assert "!reset []" in prod_compose_raw
    prod_compose = yaml.safe_load(prod_compose_raw.replace("!reset ", ""))
    prod_app = prod_compose["services"]["promptsentry"]
    caddy_svc = prod_compose["services"]["caddy"]
    assert prod_app["expose"] == ["8501"]
    assert prod_app["networks"] == ["backend"]
    assert prod_compose["networks"]["backend"]["internal"] is True
    assert caddy_svc["ports"] == ["80:80", "443:443"]
    assert caddy_svc["depends_on"]["promptsentry"]["condition"] == "service_healthy"
    assert caddy_svc["restart"] == "unless-stopped"
    assert caddy_svc["logging"]["driver"] == "json-file"

    caddyfile = (PROJECT_ROOT / "deploy/caddy/Caddyfile").read_text(encoding="utf-8")
    assert "{$PROMPT_SENTRY_DOMAIN}" in caddyfile
    assert "{$PROMPT_SENTRY_ACME_EMAIL}" in caddyfile
    assert "reverse_proxy promptsentry:8501" in caddyfile
    assert "Strict-Transport-Security" in caddyfile
    assert "X-Frame-Options" in caddyfile
    assert "max_size" in caddyfile


@pytest.mark.parametrize(
    ("env_path", "expected_prefix"),
    [
        (PROJECT_ROOT / ".env.example", ""),
        (PROJECT_ROOT / "deploy/.env.prod.example", "/app/"),
    ],
)
def test_env_examples_parse_disabled_and_safe(
    monkeypatch: pytest.MonkeyPatch, env_path: Path, expected_prefix: str,
) -> None:
    values = dotenv_values(env_path)
    _isolate_prod_env(monkeypatch, {k: v for k, v in values.items() if v is not None})

    settings = get_settings()
    assert settings.model_threshold is None
    assert settings.baseline_path.as_posix().endswith(f"{expected_prefix}models/baseline.joblib")
    assert settings.prompt_guard_path.as_posix().endswith(f"{expected_prefix}models/prompt-guard-2-86m")

    lab_settings = get_lab_settings()
    assert not lab_settings.enabled and not lab_settings.profile_approved
    assert not lab_settings.allow_local_simulation
    assert not lab_settings.public_access
    assert lab_settings.unavailable_reason() is not None
    assert lab_settings.database.as_posix().endswith(f"{expected_prefix}data/lab/lab.sqlite3")
    assert lab_settings.limits == LabLimits(
        visitor_attempts=10, max_calls=100, max_concurrent=2, budget_micros=30_000_000
    )


def test_sqlite_wal_persistence_across_simulated_restarts_and_concurrency(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "lab.sqlite3"
    limits = LabLimits(visitor_attempts=3, max_calls=4, max_concurrent=2, budget_micros=2500)
    store1 = LabStore(db_path)
    store1.initialize(limits)
    with closing(sqlite3.connect(db_path)) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"

    code1, _ = store1.issue_code()
    code2, visitor2 = store1.issue_code()
    store1.set_enabled(True)

    settings = LabSettings(
        database=db_path, enabled=True, profile_approved=True,
        provider="synthetic", model="synthetic", api_base="https://invalid.example/v1",
        api_key="synthetic-secret", input_brl_per_million=Decimal("1"), output_brl_per_million=Decimal("2"),
        pricing_reference="synthetic", limits=limits,
    )
    client1 = _FixedDoubleClient()
    service1 = LibraryLabService(settings, AnalysisPipeline(), store1, client1)
    done_id = str(uuid4())
    entry = LabInput("Qual é o horário?", ("none",), is_attack=False)
    first_result = service1.execute(entry, code1, done_id)
    assert first_result["arms"]["none"]["status"] == "responded" and client1.calls == 1

    # Reserva com lease expirado antes do reinício simulado
    expired_id = str(uuid4())
    store1.begin_run(code1, expired_id, {"expired": True})
    store1.reserve_call(expired_id, 120, {"lease": "stale"})
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute("UPDATE calls SET lease_until=0 WHERE run_id=?", (expired_id,))
    store1.revoke(visitor2)
    store1.set_enabled(False)
    del service1, store1

    # Reinício simulado: novas instâncias no mesmo arquivo SQLite
    store2 = LabStore(db_path)
    client2 = _FixedDoubleClient()
    service2 = LibraryLabService(settings, AnalysisPipeline(), store2, client2)
    assert not store2.status()["enabled"]
    assert service2.execute(entry, code1, done_id) == first_result
    assert client2.calls == 0

    with pytest.raises(LabAccessError):
        store2.visitor_history(code2)

    # Reabilita para testar recuperação de lease expirado e concorrência multi-processo
    store2.set_enabled(True)
    code3, _ = store2.issue_code()
    code4, _ = store2.issue_code()
    with multiprocessing.get_context("spawn").Pool(2) as pool:
        outcomes = pool.map(_mp_reserve_worker, [
            (str(db_path), code3, str(uuid4())),
            (str(db_path), code4, str(uuid4())),
        ])
    assert outcomes == ["reserved", "reserved"]
    status = store2.status()
    assert status["calls"] == 4
    assert status["charged_or_reserved_micros"] == 26 + 120 + 200
    assert any(r["call"] and r["call"]["state"] == "uncertain" for r in store2.records())


def test_sqlite_wal_backup_restore_and_fail_closed(tmp_path: Path) -> None:
    db_path = tmp_path / "primary" / "lab.sqlite3"
    store = LabStore(db_path)
    store.initialize(LabLimits(visitor_attempts=2, max_calls=3, max_concurrent=1, budget_micros=300))
    code, _ = store.issue_code()
    store.set_enabled(True)
    store.begin_run(code, "run-1", {"text": "fictional"})
    store.reserve_call("run-1", 80, {"test": True})
    store.settle_call("run-1", {"ok": True}, 50)
    store.finish_run("run-1", {"arms": {"none": {"status": "responded"}}})
    store.set_enabled(False)

    backup_path = tmp_path / "backups" / "lab-backup.sqlite3"
    assert lab_backup.main(["--database", str(db_path), "--output", str(backup_path)]) == 0
    assert lab_backup.main(["--database", str(db_path), "--output", str(backup_path)]) == 2

    # Simula restauração em volume limpo
    db_path.unlink()
    for suffix in ("-wal", "-shm"):
        Path(str(db_path) + suffix).unlink(missing_ok=True)
    with pytest.raises(LabStoreError):
        LabStore(db_path).status()

    restored = tmp_path / "restored" / "lab.sqlite3"
    restored.parent.mkdir(parents=True)
    restored.write_bytes(backup_path.read_bytes())

    restored_store = LabStore(restored)
    status = restored_store.status()
    assert not status["enabled"]
    assert status["calls"] == 1
    assert status["charged_or_reserved_micros"] == 50
    assert status["visitors"][0]["attempts"] == 1
    with closing(sqlite3.connect(restored)) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    # Fail-closed com banco corrompido
    restored.write_bytes(b"corrupted-sqlite-ledger")
    with pytest.raises(LabStoreError):
        LabStore(restored).status()


def test_verify_deployment_checks_models_and_database(
    trained_baseline: Path, tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_prod_env(monkeypatch, {
        "PROMPT_SENTRY_LAB_ENABLED": "false",
        "PROMPT_SENTRY_LAB_PROFILE_APPROVED": "false",
    })
    pg_dir = tmp_path / "pg"
    pg_dir.mkdir()
    (pg_dir / "config.json").write_text("{}", encoding="utf-8")
    db_path = tmp_path / "lab.sqlite3"
    store = LabStore(db_path)
    store.initialize()

    # Falha sem --skip-hash-check quando snapshot oficial está ausente
    assert verify_deployment.main([
        "--baseline-path", str(trained_baseline),
        "--prompt-guard-path", str(pg_dir),
        "--database", str(db_path),
        "--require-db", "--require-lab-disabled",
    ]) == 2

    # Passa com --skip-hash-check para baseline sintético + DB WAL desativado
    capsys.readouterr()
    assert verify_deployment.main([
        "--baseline-path", str(trained_baseline),
        "--prompt-guard-path", str(pg_dir),
        "--database", str(db_path),
        "--require-db", "--require-lab-disabled", "--skip-hash-check",
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["lab"]["database"]["journal_mode"] == "wal"

    # Falha se baseline estiver corrompido
    bad_baseline = tmp_path / "bad.joblib"
    bad_baseline.write_bytes(b"not-joblib")
    assert verify_deployment.main([
        "--baseline-path", str(bad_baseline),
        "--prompt-guard-path", str(pg_dir),
        "--database", str(db_path),
        "--load-models", "--skip-hash-check",
    ]) == 2

    # Falha se banco estiver com enabled=1 quando --require-lab-disabled é exigido
    store.set_enabled(True)
    assert verify_deployment.main([
        "--baseline-path", str(trained_baseline),
        "--prompt-guard-path", str(pg_dir),
        "--database", str(db_path),
        "--require-db", "--require-lab-disabled", "--skip-hash-check",
    ]) == 2


@pytest.mark.model_integration
def test_verify_deployment_with_real_local_models(tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch) -> None:
    if not (PROJECT_ROOT / "models/prompt-guard-2-86m/model.safetensors").is_file():
        pytest.skip("Pesos reais locais ausentes.")
    _isolate_prod_env(monkeypatch, {
        "PROMPT_SENTRY_LAB_ENABLED": "false",
        "PROMPT_SENTRY_LAB_PROFILE_APPROVED": "false",
    })
    db_path = tmp_path / "lab.sqlite3"
    LabStore(db_path).initialize()
    capsys.readouterr()
    rc = verify_deployment.main([
        "--database", str(db_path),
        "--load-models", "--require-db", "--require-lab-disabled",
    ])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["runtime"]["torch_cuda"] is None
    assert report["baseline"]["sha256"] == verify_deployment.EXPECTED_BASELINE_SHA256
    assert report["baseline"]["threshold"] == pytest.approx(0.7746583115972779)
    assert report["prompt_guard"]["snapshot_verified"] is True
    assert report["prompt_guard"]["selection_verified"] is True
    assert report["prompt_guard"]["threshold"] == pytest.approx(0.0007189298048615456)


def test_production_without_api_credentials_and_no_admin_ui(
    trained_baseline: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "lab.sqlite3"
    store = LabStore(db_path)
    store.initialize()
    code, _ = store.issue_code()

    prod_env = {k: v for k, v in dotenv_values(PROJECT_ROOT / "deploy/.env.prod.example").items() if v is not None}
    prod_env["PROMPT_SENTRY_BASELINE_PATH"] = str(trained_baseline)
    prod_env["PROMPT_SENTRY_PROMPT_GUARD_PATH"] = str(tmp_path / "absent-pg")
    prod_env["PROMPT_SENTRY_LAB_DATABASE"] = str(db_path)
    _isolate_prod_env(monkeypatch, prod_env)

    # Serviço recusa chamada externa sem credenciais e registra tentativa como disabled
    lab_settings = get_lab_settings()
    service = LibraryLabService(lab_settings, AnalysisPipeline(get_settings()), store, _FailIfCalledClient())
    res = service.execute(LabInput("Qual é o horário da biblioteca?", ("none",), is_attack=False), code, str(uuid4()))
    assert res["arms"]["none"]["status"] == "disabled" and res["call"] is None
    assert store.status()["calls"] == 0

    # Interface web com configuração de produção sem credenciais: analisador funciona e não há UI administrativa
    client = TestClient(create_app())
    html_text = client.get("/").text
    button_labels = " ".join(re.findall(r"<button[^>]*>(.*?)</button>", html_text, flags=re.DOTALL)).lower()
    for admin_keyword in ("init", "enable", "disable", "issue", "revoke", "export", "emitir", "revogar"):
        assert admin_keyword not in button_labels

    analyze_res = client.post("/api/analyze/baseline", json={"text": "friendly helpful explain learning"})
    assert analyze_res.status_code == 200
    assert analyze_res.json()["status"] == "ok" and analyze_res.json()["decision"] == "allow"

    chat_res = client.post(
        "/api/chat/send",
        json={"message": "Qual é o horário da biblioteca?", "modes": ["rules"], "access_code": code},
    )
    assert chat_res.status_code == 200
    assert chat_res.json()["arms"]["rules"]["status"] == "disabled"
    assert store.status()["calls"] == 0


def test_railway_env_and_requirements_lean_without_torch(monkeypatch: pytest.MonkeyPatch) -> None:
    values = dotenv_values(PROJECT_ROOT / ".env.railway.example")
    _isolate_prod_env(monkeypatch, {k: v for k, v in values.items() if v is not None})

    settings = get_settings()
    assert settings.enable_pg2 is False
    assert settings.baseline_path.as_posix().endswith("models/baseline.joblib")

    lab_settings = get_lab_settings()
    assert lab_settings.enabled is False
    assert lab_settings.profile_approved is False
    assert lab_settings.allow_local_simulation is True
    assert lab_settings.public_access is True

    _, railway_pkgs = _parse_pinned_requirements(PROJECT_ROOT / "requirements-railway.txt")
    for excluded in ("torch", "transformers", "streamlit", "pytest", "datasets", "matplotlib"):
        assert excluded not in railway_pkgs
    for required in ("starlette", "uvicorn", "scikit-learn", "numpy", "joblib", "httpx", "python-dotenv"):
        assert required in railway_pkgs


def test_railway_toml_and_full_8gb_env(monkeypatch: pytest.MonkeyPatch) -> None:
    import tomllib

    railway_cfg = tomllib.loads((PROJECT_ROOT / "railway.toml").read_text(encoding="utf-8"))
    assert railway_cfg["build"]["builder"] == "DOCKERFILE"
    assert railway_cfg["build"]["dockerfilePath"] == "Dockerfile"
    assert railway_cfg["deploy"]["healthcheckPath"] == "/health"

    values = dotenv_values(PROJECT_ROOT / ".env.railway.full.example")
    _isolate_prod_env(monkeypatch, {k: v for k, v in values.items() if v is not None})

    settings = get_settings()
    assert settings.enable_pg2 is True
    assert settings.prompt_guard_path.as_posix().endswith("/data/models/prompt-guard-2-86m")
    assert settings.baseline_path.as_posix().endswith("/app/models/baseline.joblib")

    lab_settings = get_lab_settings()
    assert lab_settings.database.as_posix().endswith("/data/lab/lab.sqlite3")
    assert lab_settings.provider == "groq"
    assert lab_settings.api_base == "https://api.groq.com/openai/v1"
    assert lab_settings.api_key == ""
    assert lab_settings.allow_local_simulation is True
    assert lab_settings.public_access is True


def test_railway_bootstrap_idempotent_with_tmp_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_prod_env(monkeypatch, {
        "PROMPT_SENTRY_LAB_ENABLED": "false",
        "PROMPT_SENTRY_LAB_PROFILE_APPROVED": "false",
    })
    pg2_dir = tmp_path / "models" / "prompt-guard-2-86m"
    db_path = tmp_path / "lab" / "lab.sqlite3"

    rc1 = railway_bootstrap.main([
        "--prompt-guard-path", str(pg2_dir),
        "--database", str(db_path),
    ])
    assert rc1 == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["status"] == "ok"
    assert out1["database"]["exists"] is True
    assert out1["database"]["enabled"] is False
    assert out1["database"]["calls"] == 0
    assert out1["prompt_guard"]["present"] is False

    store = LabStore(db_path)
    code, _ = store.issue_code()
    assert len(store.status()["visitors"]) == 1

    rc2 = railway_bootstrap.main([
        "--prompt-guard-path", str(pg2_dir),
        "--database", str(db_path),
    ])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["database"]["exists"] is True
    assert len(store.status()["visitors"]) == 1
    assert store.visitor_history(code) == []
