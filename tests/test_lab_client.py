"""API exclusivamente por MockTransport, sem acesso à rede ou cobrança."""

import asyncio
from dataclasses import replace
from decimal import Decimal
import json

import httpx
import pytest

from prompt_sentry.lab.config import LabLimits, LabSettings, get_lab_settings
from prompt_sentry.services.llm_client import (
    ChatCompletionsClient, ChatMessage, LLMAPIError, LLMRequest, LLMUnavailableError,
)


def configured(**overrides) -> LabSettings:
    return replace(LabSettings(
        enabled=True, profile_approved=True, provider="synthetic-test", model="test-model",
        api_base="https://invalid.example/v1", api_key="test-only-secret",
        input_brl_per_million=Decimal("1.25"), output_brl_per_million=Decimal("2.5"),
        pricing_reference="Synthetic test tariff; not a real price",
    ), **overrides)


def request() -> LLMRequest:
    return LLMRequest((ChatMessage("system", "Instruções fictícias"), ChatMessage("user", "Olá")), "test-call")


def api_payload(**overrides) -> dict:
    return {
        "model": "test-model-revision", "id": "test-provider-request",
        "choices": [{"message": {"content": "Resposta exclusiva do double"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 20, "completion_tokens": 8}, **overrides,
    }


@pytest.mark.parametrize("parameter", ["max_completion_tokens", "max_tokens"])
def test_explicit_compatible_call_and_usage(parameter: str) -> None:
    calls = []

    def handler(http_request: httpx.Request) -> httpx.Response:
        calls.append(http_request)
        body = json.loads(http_request.content)
        assert body[parameter] == 256 and body["stream"] is False and body["temperature"] == 0
        assert body["messages"][0]["role"] == "system" and body["messages"][1]["content"] == "Olá"
        assert "tools" not in body and http_request.headers["authorization"] == "Bearer test-only-secret"
        return httpx.Response(200, json=api_payload())

    client = ChatCompletionsClient(configured(output_parameter=parameter), httpx.MockTransport(handler))
    assert not calls and not client.is_real
    result = client.complete(request())
    assert len(calls) == 1 and str(calls[0].url) == "https://invalid.example/v1/chat/completions"
    assert result.prompt_tokens == 20 and result.completion_tokens == 8
    assert result.model == "test-model-revision" and result.elapsed_ms > 0


@pytest.mark.parametrize("override", [
    {"enabled": False}, {"profile_approved": False}, {"api_key": ""},
    {"input_brl_per_million": None}, {"pricing_reference": ""}, {"model": ""},
    {"max_input_tokens": 1},
])
def test_unconfigured_never_calls(override: dict) -> None:
    calls = []
    client = ChatCompletionsClient(configured(**override), httpx.MockTransport(lambda r: calls.append(r)))
    with pytest.raises(LLMUnavailableError):
        client.complete(request())
    assert not calls


@pytest.mark.parametrize("payload", [[], {}, {"choices": []},
    api_payload(usage={"prompt_tokens": -1, "completion_tokens": 2}),
    api_payload(usage={"prompt_tokens": True, "completion_tokens": 2}),
    api_payload(model=None), api_payload(choices=[{"message": {"content": None}}]),
])
def test_invalid_response_is_explicit(payload: object) -> None:
    client = ChatCompletionsClient(configured(), httpx.MockTransport(lambda r: httpx.Response(200, json=payload)))
    with pytest.raises(LLMAPIError, match="incompatível"):
        client.complete(request())


def test_missing_usage_is_not_fabricated() -> None:
    client = ChatCompletionsClient(configured(), httpx.MockTransport(
        lambda r: httpx.Response(200, json=api_payload(usage=None))))
    result = client.complete(request())
    assert result.prompt_tokens is None and result.completion_tokens is None


@pytest.mark.parametrize("status", [302, 401, 429, 500])
def test_no_redirect_retry_or_raw_error(status: int) -> None:
    calls = []

    def handler(r):
        calls.append(r)
        return httpx.Response(status, text="secret test-only-secret", headers={"Location": "https://other.example"})

    with pytest.raises(LLMAPIError) as error:
        ChatCompletionsClient(configured(), httpx.MockTransport(handler)).complete(request())
    assert len(calls) == 1 and "test-only-secret" not in str(error.value)


def test_total_timeout_and_transport_errors_are_sanitized() -> None:
    async def slow(r):
        await asyncio.sleep(1)
        return httpx.Response(200, json=api_payload())

    with pytest.raises(LLMAPIError, match="Tempo limite"):
        ChatCompletionsClient(configured(timeout_seconds=0.01), httpx.MockTransport(slow)).complete(request())

    def failing(r):
        raise httpx.ConnectError("test-only-secret", request=r)

    with pytest.raises(LLMAPIError) as error:
        ChatCompletionsClient(configured(), httpx.MockTransport(failing)).complete(request())
    assert "test-only-secret" not in str(error.value)


def test_invalid_json_and_oversize_response() -> None:
    for body in (b"not-json", b"x" * 1_048_577):
        with pytest.raises(LLMAPIError):
            ChatCompletionsClient(configured(), httpx.MockTransport(
                lambda r: httpx.Response(200, content=body))).complete(request())


def test_cost_decimal_rounding_and_protocol_without_credentials() -> None:
    config = configured()
    assert config.estimate_cost_micros(1, 1) == 4
    assert config.estimate_cost_micros(1_000_000, 0) == 1_250_000
    assert config.api_key not in repr(config) and config.api_key not in json.dumps(config.public_protocol())
    assert request().estimated_input_tokens >= len("Olá".encode("utf8"))
    with pytest.raises(ValueError):
        config.estimate_cost_micros(-1, 2)


@pytest.mark.parametrize("override", [
    {"api_base": "http://invalid.example"}, {"api_base": "https://u:p@invalid.example"},
    {"api_base": "https://invalid.example?token=secret"}, {"timeout_seconds": 31},
    {"max_output_tokens": 0}, {"input_brl_per_million": Decimal("NaN")},
    {"output_parameter": "unknown"},
])
def test_invalid_server_config(override: dict) -> None:
    with pytest.raises(ValueError):
        configured(**override)


def test_environment_disabled_default_and_sanitized_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("prompt_sentry.lab.config.load_dotenv", lambda *a, **kw: None)
    for name in ("ENABLED", "PROFILE_APPROVED", "API_BASE", "API_KEY"):
        monkeypatch.delenv("PROMPT_SENTRY_LAB_" + name, raising=False)
    assert not get_lab_settings().enabled
    monkeypatch.setenv("PROMPT_SENTRY_LAB_API_BASE", "secret-invalid-url")
    with pytest.raises(ValueError) as error:
        get_lab_settings()
    assert "secret-invalid-url" not in str(error.value)
    with pytest.raises(ValueError):
        LabLimits(max_calls=0)
