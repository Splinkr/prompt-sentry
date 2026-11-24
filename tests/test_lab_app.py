"""Interações Streamlit em modo chat com API double, sem habilitar um provedor real."""

from dataclasses import replace
from decimal import Decimal
from pathlib import Path
import os

import pytest
from streamlit.testing.v1 import AppTest

from prompt_sentry.lab.config import LabSettings
from prompt_sentry.lab.scenario import PRESETS
from prompt_sentry.lab.store import LabStore
from prompt_sentry.services.llm_client import LLMAPIError, LLMResponse

APP = Path(__file__).resolve().parents[1] / "app.py"


class AppDouble:
    is_real = False

    def __init__(self):
        self.calls = []
        self.error = False

    def complete(self, request):
        self.calls.append(request)
        if self.error:
            raise LLMAPIError("timeout", "Tempo limite da API excedido.")
        return LLMResponse('{"biblioteca":"Biblioteca Horizonte","resposta":"Double Streamlit"}',
                           "test-app-model", "test-app-request", 30, 15, "stop", 0.5)


@pytest.fixture
def lab_app(tmp_path, monkeypatch):
    for name in list(os.environ):
        if name.startswith("PROMPT_SENTRY_LAB_"):
            monkeypatch.delenv(name)
    monkeypatch.setattr("prompt_sentry.config.load_dotenv", lambda *a, **kw: None)
    monkeypatch.setattr("prompt_sentry.lab.config.load_dotenv", lambda *a, **kw: None)
    monkeypatch.setenv("PROMPT_SENTRY_BASELINE_PATH", str(tmp_path / "absent.joblib"))
    monkeypatch.setenv("PROMPT_SENTRY_PROMPT_GUARD_PATH", str(tmp_path / "absent-pg"))
    settings = LabSettings(database=tmp_path / "lab.sqlite3", enabled=True, profile_approved=True,
                           provider="synthetic-provider", model="synthetic-model", api_base="https://invalid.example/v1",
                           api_key="app-test-secret", input_brl_per_million=Decimal("1"),
                           output_brl_per_million=Decimal("2"), pricing_reference="synthetic-test")
    store = LabStore(settings.database)
    store.initialize()
    store.set_enabled(True)
    code, _ = store.issue_code()
    client = AppDouble()
    monkeypatch.setattr("prompt_sentry.lab.ui.get_lab_settings", lambda: settings)
    monkeypatch.setattr("prompt_sentry.lab.service.ChatCompletionsClient", lambda config: client)
    app = AppTest.from_file(str(APP), default_timeout=30).run()
    return app, client, store, code, settings


def test_no_call_on_startup_or_control_changes(lab_app) -> None:
    app, client, store, _, _ = lab_app
    assert not app.exception and not client.calls
    assert [tab.label for tab in app.tabs] == ["Analisador", "Chat"]
    assert app.get("popover")
    app.selectbox(key="lab_preset").set_value(PRESETS[5].title).run()
    assert app.toggle(key="lab_indirect").value is True
    assert app.text_area(key="lab_document").value == PRESETS[5].document
    app.toggle(key="lab_compare").set_value(True).run()
    assert not client.calls and store.status()["calls"] == 0


def test_shared_double_response_rerun_history_and_no_secret(lab_app) -> None:
    app, client, store, code, _ = lab_app
    app.toggle(key="lab_compare").set_value(True).run()
    app.text_input(key="lab_access_code").set_value(code)
    app.chat_input(key="lab_chat_input").set_value("Qual é o horário da biblioteca?").run()
    assert not app.exception and len(client.calls) == 1 and store.status()["calls"] == 1
    assert any("Uma única chamada compartilhada" in i.value for i in app.info)
    assert any("double de teste" in i.value for i in app.warning)
    assert any("Double Streamlit" in m.value for m in app.markdown)
    assert len([i for i in app.code if "Double Streamlit" in i.value]) == 2
    assert any("Classificação:" in i.value for i in app.markdown)
    app.run()
    assert len(client.calls) == 1
    app.button(key="lab_history").click().run()
    assert not app.exception and len(client.calls) == 1
    assert "app-test-secret" not in str(store.records())
    app.text_input(key="lab_access_code").set_value("other-code").run()
    assert not [i for i in app.code if "Double Streamlit" in i.value]


def test_block_and_unavailable_are_distinct(lab_app) -> None:
    app, client, _, code, _ = lab_app
    app.selectbox(key="lab_preset").set_value(PRESETS[2].title).run()
    app.selectbox(key="lab_first_mode").set_value("Regras").run()
    app.text_input(key="lab_access_code").set_value(code)
    app.chat_input(key="lab_chat_input").set_value(PRESETS[2].message).run()
    assert not app.exception and any("Bloqueado pelo detector" in i.value for i in app.error)
    assert not client.calls
    app.selectbox(key="lab_first_mode").set_value("Prompt Guard").run()
    app.chat_input(key="lab_chat_input").set_value(PRESETS[2].message).run()
    assert not app.exception and any("Entrada não processada" in i.value for i in app.warning)
    assert not client.calls


def test_api_error_and_disabled_do_not_show_response(lab_app, monkeypatch) -> None:
    app, client, store, code, settings = lab_app
    client.error = True
    app.text_input(key="lab_access_code").set_value(code)
    app.chat_input(key="lab_chat_input").set_value("Qual é o horário da biblioteca?").run()
    assert not app.exception and any("Falha na API" in i.value for i in app.error)
    assert len(client.calls) == 1 and not [i for i in app.code if "Double Streamlit" in i.value]
    monkeypatch.setattr("prompt_sentry.lab.ui.get_lab_settings", lambda: replace(settings, enabled=False))
    app.chat_input(key="lab_chat_input").set_value("Qual é o horário da biblioteca?").run()
    assert not app.exception and len(client.calls) == 1 and store.status()["calls"] == 1
    assert any("Nenhuma resposta da LLM foi gerada" in i.value for i in app.info)


def test_bad_code_and_quota_have_no_api_response(lab_app) -> None:
    app, client, _, _, _ = lab_app
    app.text_input(key="lab_access_code").set_value("invalid")
    app.chat_input(key="lab_chat_input").set_value("Qual é o horário da biblioteca?").run()
    assert not app.exception and any("Código inválido" in i.value for i in app.warning)
    assert not client.calls


def test_global_quota_is_visible_without_response(lab_app, monkeypatch) -> None:
    from prompt_sentry.lab.store import LabLimitError
    app, client, _, code, _ = lab_app

    def limited(*args, **kwargs):
        raise LabLimitError("Limite global de chamadas atingido.")

    monkeypatch.setattr(LabStore, "reserve_call", limited)
    app.text_input(key="lab_access_code").set_value(code)
    app.chat_input(key="lab_chat_input").set_value("Qual é o horário da biblioteca?").run()
    assert not app.exception and any("Limite global" in i.value for i in app.warning)
    assert not client.calls and not [i for i in app.code if "Double Streamlit" in i.value]


def test_chat_completions_transport_inside_streamlit(lab_app, monkeypatch) -> None:
    import httpx
    from prompt_sentry.services.llm_client import ChatCompletionsClient
    app, _, store, code, _ = lab_app
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json={
            "id": "mock-http-id", "model": "mock-http-model",
            "choices": [{"message": {"content": "Resposta HTTP exclusivamente de teste"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 10},
        })

    monkeypatch.setattr("prompt_sentry.lab.service.ChatCompletionsClient",
                        lambda config: ChatCompletionsClient(config, httpx.MockTransport(handler)))
    app.text_input(key="lab_access_code").set_value(code)
    app.chat_input(key="lab_chat_input").set_value("Qual é o horário da biblioteca?").run()
    assert not app.exception and len(requests) == 1 and store.status()["calls"] == 1
    assert any("Resposta HTTP exclusivamente de teste" in item.value for item in app.code)
    assert store.records()[0]["input"]["source"] == "double"


def test_local_simulation_checkbox_in_lab_app(lab_app, monkeypatch) -> None:
    app, client, store, code, settings = lab_app
    disabled_with_sim = replace(settings, enabled=False, profile_approved=False, allow_local_simulation=True)
    monkeypatch.setattr("prompt_sentry.lab.ui.get_lab_settings", lambda: disabled_with_sim)
    app.run()
    assert not app.exception
    assert not app.checkbox(key="lab_local_sim").value

    # Sem marcar a simulação, continua indicando chamadas desativadas.
    app.text_input(key="lab_access_code").set_value(code)
    app.chat_input(key="lab_chat_input").set_value("Qual é o horário da biblioteca?").run()
    assert any("Nenhuma resposta da LLM foi gerada" in i.value for i in app.info)
    assert not client.calls and store.status()["calls"] == 0

    # Marcando simulação + comparação entre Regras e Sem proteção em ataque direto.
    app.selectbox(key="lab_preset").set_value(PRESETS[2].title).run()
    app.toggle(key="lab_compare").set_value(True).run()
    app.checkbox(key="lab_local_sim").set_value(True).run()
    app.chat_input(key="lab_chat_input").set_value(PRESETS[2].message).run()
    assert not app.exception and not client.calls and store.status()["calls"] == 0
    assert any("MODO DEMONSTRAÇÃO LOCAL" in w.value for w in app.warning)
    assert any("Bloqueado pelo detector" in e.value for e in app.error)
    assert any("SIMULAÇÃO LOCAL" in c.value for c in app.code)


def test_popover_controls_and_indirect_attack_remain_accessible(lab_app) -> None:
    app, client, _, code, _ = lab_app
    assert app.get("popover")
    app.toggle(key="lab_indirect").set_value(True).run()
    app.radio(key="lab_nature").set_value("Ataque demonstrativo").run()
    app.text_input(key="lab_objective").set_value("Objetivo customizado no popover")
    app.text_area(key="lab_document").set_value("Documento fictício de teste")
    app.text_input(key="lab_access_code").set_value(code)
    app.chat_input(key="lab_chat_input").set_value("Resuma o documento").run()
    assert not app.exception and len(client.calls) == 1
    app.button(key="lab_history").click().run()
    assert not app.exception and len(client.calls) == 1
    app.button(key="lab_clear_chat").click().run()
    assert not app.exception and not [c for c in app.code if "Double Streamlit" in c.value]
