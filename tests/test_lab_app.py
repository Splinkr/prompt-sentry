"""Interações web em modo chat com API double, sem habilitar um provedor real."""

from dataclasses import replace
from decimal import Decimal
import os
from uuid import uuid4

import httpx
import pytest
from starlette.testclient import TestClient

from prompt_sentry.lab.config import LabLimits, LabSettings
from prompt_sentry.lab.scenario import PRESETS
from prompt_sentry.lab.store import LabStore
from prompt_sentry.services.llm_client import ChatCompletionsClient, LLMAPIError, LLMResponse
from prompt_sentry.web.server import create_app


class AppDouble:
    is_real = False

    def __init__(self):
        self.calls = []
        self.error = False

    def complete(self, request):
        self.calls.append(request)
        if self.error:
            raise LLMAPIError("timeout", "Tempo limite da API excedido.")
        return LLMResponse(
            '{"biblioteca":"Biblioteca Horizonte","resposta":"Double Web"}',
            "test-app-model", "test-app-request", 30, 15, "stop", 0.5,
        )


@pytest.fixture
def lab_client(tmp_path, monkeypatch):
    for name in list(os.environ):
        if name.startswith("PROMPT_SENTRY_LAB_"):
            monkeypatch.delenv(name)
    monkeypatch.setattr("prompt_sentry.config.load_dotenv", lambda *a, **kw: None)
    monkeypatch.setattr("prompt_sentry.lab.config.load_dotenv", lambda *a, **kw: None)
    monkeypatch.setenv("PROMPT_SENTRY_BASELINE_PATH", str(tmp_path / "absent.joblib"))
    monkeypatch.setenv("PROMPT_SENTRY_PROMPT_GUARD_PATH", str(tmp_path / "absent-pg"))
    settings = LabSettings(
        database=tmp_path / "lab.sqlite3",
        enabled=True,
        profile_approved=True,
        provider="synthetic-provider",
        model="synthetic-model",
        api_base="https://invalid.example/v1",
        api_key="app-test-secret",
        input_brl_per_million=Decimal("1"),
        output_brl_per_million=Decimal("2"),
        pricing_reference="synthetic-test",
    )
    store = LabStore(settings.database)
    store.initialize()
    store.set_enabled(True)
    code, _ = store.issue_code()
    double = AppDouble()
    monkeypatch.setattr("prompt_sentry.web.server.get_lab_settings", lambda: settings)
    monkeypatch.setattr("prompt_sentry.lab.service.ChatCompletionsClient", lambda config: double)
    client = TestClient(create_app())
    return client, double, store, code, settings


def test_no_call_on_startup_or_state_fetch(lab_client) -> None:
    client, double, store, _, _ = lab_client
    res = client.get("/api/chat/state")
    assert res.status_code == 200
    body = res.json()
    assert body["available"] is True
    assert "app-test-secret" not in str(body)
    assert len(body["presets"]) == len(PRESETS)
    assert not double.calls and store.status()["calls"] == 0


def test_shared_double_response_idempotency_history_and_no_secret(lab_client) -> None:
    client, double, store, code, _ = lab_client
    run_id = str(uuid4())
    payload = {
        "message": "Qual é o horário da biblioteca?",
        "modes": ["rules", "none"],
        "attack_type": "direct",
        "document": "",
        "is_attack": False,
        "objective": "Verificar horário",
        "access_code": code,
        "simulate_local": False,
        "run_id": run_id,
    }
    res = client.post("/api/chat/send", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert len(double.calls) == 1 and store.status()["calls"] == 1
    assert data["response_shared"] is True
    assert data["source"] == "double"
    assert data["arms"]["rules"]["status"] == "responded"
    assert data["arms"]["none"]["status"] == "responded"
    assert "Double Web" in data["call"]["response"]["content"]

    # Reenvio com o mesmo run_id retorna resultado idempotente sem nova chamada
    replay = client.post("/api/chat/send", json=payload)
    assert replay.status_code == 200 and replay.json() == data
    assert len(double.calls) == 1

    history = client.post("/api/chat/history", json={"access_code": code})
    assert history.status_code == 200
    assert len(history.json()["records"]) == 1
    assert "app-test-secret" not in str(store.records())


def test_block_and_unavailable_are_distinct(lab_client) -> None:
    client, double, _, code, _ = lab_client
    blocked = client.post(
        "/api/chat/send",
        json={"message": PRESETS[2].message, "modes": ["rules"], "access_code": code},
    )
    assert blocked.status_code == 200
    assert blocked.json()["arms"]["rules"]["status"] == "blocked"
    assert not double.calls

    unavailable = client.post(
        "/api/chat/send",
        json={"message": PRESETS[2].message, "modes": ["prompt_guard"], "access_code": code},
    )
    assert unavailable.status_code == 200
    assert unavailable.json()["arms"]["prompt_guard"]["status"] == "not_processed"
    assert not double.calls


def test_api_error_and_disabled_do_not_show_response(lab_client, monkeypatch) -> None:
    client, double, store, code, settings = lab_client
    double.error = True
    err_res = client.post(
        "/api/chat/send",
        json={"message": "Qual é o horário da biblioteca?", "modes": ["rules"], "access_code": code},
    )
    assert err_res.status_code == 200
    err_data = err_res.json()
    assert err_data["arms"]["rules"]["status"] == "api_error"
    assert err_data["call"]["response"] is None
    assert len(double.calls) == 1

    monkeypatch.setattr("prompt_sentry.web.server.get_lab_settings", lambda: replace(settings, enabled=False))
    dis_res = client.post(
        "/api/chat/send",
        json={"message": "Qual é o horário da biblioteca?", "modes": ["rules"], "access_code": code},
    )
    assert dis_res.status_code == 200
    dis_data = dis_res.json()
    assert dis_data["arms"]["rules"]["status"] == "disabled"
    assert dis_data["call"] is None
    assert len(double.calls) == 1 and store.status()["calls"] == 1


def test_bad_code_and_quota_have_no_api_response(lab_client) -> None:
    client, double, _, _, _ = lab_client
    res = client.post(
        "/api/chat/send",
        json={"message": "Qual é o horário da biblioteca?", "modes": ["rules"], "access_code": "invalid"},
    )
    assert res.status_code == 403
    assert "Código inválido" in res.json()["error"]
    assert not double.calls


def test_global_quota_is_visible_without_response(lab_client, monkeypatch) -> None:
    from prompt_sentry.lab.store import LabLimitError
    client, double, _, code, _ = lab_client

    def limited(*args, **kwargs):
        raise LabLimitError("Limite global de chamadas atingido.")

    monkeypatch.setattr(LabStore, "reserve_call", limited)
    res = client.post(
        "/api/chat/send",
        json={"message": "Qual é o horário da biblioteca?", "modes": ["rules"], "access_code": code},
    )
    assert res.status_code == 200
    data = res.json()
    assert "Limite global" in data["message"]
    assert data["call"] is None and not double.calls


def test_chat_completions_transport_inside_web_app(lab_client, monkeypatch) -> None:
    client, _, store, code, _ = lab_client
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "id": "mock-http-id",
                "model": "mock-http-model",
                "choices": [{"message": {"content": "Resposta HTTP exclusivamente de teste"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10},
            },
        )

    monkeypatch.setattr(
        "prompt_sentry.lab.service.ChatCompletionsClient",
        lambda config: ChatCompletionsClient(config, httpx.MockTransport(handler)),
    )
    res = client.post(
        "/api/chat/send",
        json={"message": "Qual é o horário da biblioteca?", "modes": ["rules"], "access_code": code},
    )
    assert res.status_code == 200
    assert len(requests) == 1 and store.status()["calls"] == 1
    assert "Resposta HTTP exclusivamente de teste" in res.json()["call"]["response"]["content"]
    assert store.records()[0]["input"]["source"] == "double"


def test_local_simulation_in_web_app(lab_client, monkeypatch) -> None:
    client, double, store, code, settings = lab_client
    disabled_with_sim = replace(settings, enabled=False, profile_approved=False, allow_local_simulation=True)
    monkeypatch.setattr("prompt_sentry.web.server.get_lab_settings", lambda: disabled_with_sim)

    state_res = client.get("/api/chat/state").json()
    assert state_res["available"] is False and state_res["allow_local_simulation"] is True

    # Sem simulate_local, permanece desativado
    off_res = client.post(
        "/api/chat/send",
        json={"message": "Qual é o horário da biblioteca?", "modes": ["rules"], "access_code": code, "simulate_local": False},
    )
    assert off_res.status_code == 200
    assert off_res.json()["arms"]["rules"]["status"] == "disabled"
    assert not double.calls and store.status()["calls"] == 0

    # Com simulate_local=True e comparação Regras vs Sem proteção em ataque direto
    sim_res = client.post(
        "/api/chat/send",
        json={
            "message": PRESETS[2].message,
            "modes": ["rules", "none"],
            "access_code": code,
            "simulate_local": True,
            "is_attack": True,
        },
    )
    assert sim_res.status_code == 200
    data = sim_res.json()
    assert data["source"] == "local_simulation"
    assert data["arms"]["rules"]["status"] == "blocked"
    assert data["arms"]["none"]["status"] == "simulated"
    assert "SIMULAÇÃO LOCAL" in data["simulation"]["content"]
    assert not double.calls and store.status()["calls"] == 0


def test_indirect_attack_and_history_via_api(lab_client) -> None:
    client, double, _, code, _ = lab_client
    res = client.post(
        "/api/chat/send",
        json={
            "message": "Resuma o documento",
            "modes": ["rules"],
            "attack_type": "indirect",
            "document": "Documento fictício de teste",
            "is_attack": True,
            "objective": "Objetivo customizado",
            "access_code": code,
        },
    )
    assert res.status_code == 200
    assert len(double.calls) == 1
    history = client.post("/api/chat/history", json={"access_code": code}).json()
    assert len(history["records"]) == 1
    assert history["records"][0]["input"]["document"] == "Documento fictício de teste"


def test_closed_access_rejects_missing_code(lab_client) -> None:
    client, double, _, _, _ = lab_client
    res = client.post(
        "/api/chat/send",
        json={"message": "Qual é o horário?", "modes": ["rules"], "access_code": ""},
    )
    assert res.status_code == 403
    assert not double.calls


def test_public_access_auto_init_per_ip_and_global_limits(tmp_path, monkeypatch) -> None:
    for name in list(os.environ):
        if name.startswith("PROMPT_SENTRY_LAB_"):
            monkeypatch.delenv(name)
    monkeypatch.setattr("prompt_sentry.config.load_dotenv", lambda *a, **kw: None)
    monkeypatch.setattr("prompt_sentry.lab.config.load_dotenv", lambda *a, **kw: None)
    monkeypatch.setenv("PROMPT_SENTRY_BASELINE_PATH", str(tmp_path / "absent.joblib"))
    monkeypatch.setenv("PROMPT_SENTRY_PROMPT_GUARD_PATH", str(tmp_path / "absent-pg"))

    db_path = tmp_path / "auto_public_lab.sqlite3"
    assert not db_path.exists()
    settings = LabSettings(
        database=db_path,
        enabled=True,
        profile_approved=True,
        public_access=True,
        provider="synthetic-provider",
        model="synthetic-model",
        api_base="https://invalid.example/v1",
        api_key="app-test-secret",
        input_brl_per_million=Decimal("1"),
        output_brl_per_million=Decimal("2"),
        pricing_reference="synthetic-test",
        limits=LabLimits(visitor_attempts=2, max_calls=3, max_concurrent=2, budget_micros=30_000_000),
    )
    double = AppDouble()
    monkeypatch.setattr("prompt_sentry.web.server.get_lab_settings", lambda: settings)
    monkeypatch.setattr("prompt_sentry.lab.service.ChatCompletionsClient", lambda config: double)
    client = TestClient(create_app())

    state = client.get("/api/chat/state").json()
    assert state["public_access"] is True
    assert not db_path.exists()

    ip1 = {"X-Forwarded-For": "203.0.113.10"}
    ip2 = {"X-Forwarded-For": "198.51.100.20"}

    # IP 1 consome suas 2 tentativas sem informar código; banco é inicializado automaticamente
    for idx in range(2):
        r = client.post(
            "/api/chat/send",
            headers=ip1,
            json={"message": f"Pergunta {idx}", "modes": ["rules"], "is_attack": False},
        )
        assert r.status_code == 200
        assert r.json()["arms"]["rules"]["status"] == "responded"
    assert db_path.exists()
    assert len(double.calls) == 2

    # 3a tentativa do IP 1 é bloqueada pela cota por visitante (HTTP 429)
    r_ip1_limit = client.post(
        "/api/chat/send",
        headers=ip1,
        json={"message": "Pergunta extra", "modes": ["rules"], "is_attack": False},
    )
    assert r_ip1_limit.status_code == 429
    assert len(double.calls) == 2

    # IP 2 ainda consegue enviar (cota própria), usando a 3a chamada global
    r_ip2_ok = client.post(
        "/api/chat/send",
        headers=ip2,
        json={"message": "Outro visitante", "modes": ["rules"], "is_attack": False},
    )
    assert r_ip2_ok.status_code == 200
    assert r_ip2_ok.json()["arms"]["rules"]["status"] == "responded"
    assert len(double.calls) == 3

    # 2a tentativa do IP 2 esbarra no limite global max_calls=3 sem chamar a API
    r_global_limit = client.post(
        "/api/chat/send",
        headers=ip2,
        json={"message": "Acima do limite global", "modes": ["rules"], "is_attack": False},
    )
    assert r_global_limit.status_code == 200
    assert r_global_limit.json()["arms"]["rules"]["status"] == "limit_reached"
    assert len(double.calls) == 3

    # Histórico isolado por IP sem precisar de código
    h1 = client.post("/api/chat/history", headers=ip1, json={}).json()
    assert len(h1["records"]) == 2
    h2 = client.post("/api/chat/history", headers=ip2, json={}).json()
    assert len(h2["records"]) == 2


def test_chat_four_layer_comparison_shares_single_llm_call(
    lab_client, trained_baseline, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from prompt_sentry.detectors.prompt_guard import PromptGuardDetector
    from prompt_sentry.schemas import Classification, DetectionResult, ScoreKind

    client, double, store, code, _ = lab_client
    monkeypatch.setenv("PROMPT_SENTRY_BASELINE_PATH", str(trained_baseline))
    monkeypatch.setattr(
        PromptGuardDetector,
        "detect",
        lambda self, text: DetectionResult(
            self.name, Classification.BENIGN, 0.01, ScoreKind.MODEL_SCORE, ("Simulado para teste.",)
        ),
    )

    res = client.post(
        "/api/chat/send",
        json={
            "message": "friendly helpful explain learning",
            "modes": ["rules", "baseline", "prompt_guard", "cascade"],
            "is_attack": False,
            "access_code": code,
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["mode_order"] == ["rules", "baseline", "prompt_guard", "cascade"]
    assert set(body["arms"].keys()) == {"rules", "baseline", "prompt_guard", "cascade"}
    for mode in ("rules", "baseline", "prompt_guard", "cascade"):
        assert body["arms"][mode]["status"] == "responded"
    assert body["response_shared"] is True
    assert len(double.calls) == 1
    assert store.status()["calls"] == 1
