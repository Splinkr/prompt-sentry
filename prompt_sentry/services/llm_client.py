"""Cliente compatível com Chat Completions; rede somente em complete explícito."""

import asyncio
from dataclasses import dataclass
import json
import ssl
from time import perf_counter
from typing import Literal, Protocol

import httpx
import truststore

from prompt_sentry.lab.config import LabSettings


class LLMUnavailableError(RuntimeError):
    """A integração real ainda não foi implementada/configurada."""


class LLMClient(Protocol):
    is_real: bool

    def complete(self, request: "LLMRequest") -> "LLMResponse": ...


class UnconfiguredLLMClient:
    is_real = False

    def generate(self, text: str) -> str:
        raise LLMUnavailableError("Integração com LLM ainda não implementada; nenhum texto foi enviado.")

    def complete(self, request: "LLMRequest") -> "LLMResponse":
        raise LLMUnavailableError("Integração com LLM não configurada; nenhum texto foi enviado.")


@dataclass(frozen=True)
class ChatMessage:
    role: Literal["system", "user"]
    content: str


@dataclass(frozen=True)
class LLMRequest:
    messages: tuple[ChatMessage, ...]
    call_id: str

    @property
    def estimated_input_tokens(self) -> int:
        """Estimativa conservadora, não contagem universal do tokenizer do provedor."""
        return 64 + sum(len(m.content.encode("utf-8")) + 16 for m in self.messages)


@dataclass(frozen=True)
class LLMResponse:
    content: str
    model: str
    provider_request_id: str | None
    prompt_tokens: int | None
    completion_tokens: int | None
    finish_reason: str | None
    elapsed_ms: float


class LLMAPIError(RuntimeError):
    """Mensagem sanitizada; uma falha não comprova ausência de cobrança."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class ChatCompletionsClient:
    def __init__(self, settings: LabSettings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.settings = settings
        self._transport = transport
        # Transportes injetados nunca são classificados como experimentos reais.
        self.is_real = transport is None

    def complete(self, request: LLMRequest) -> LLMResponse:
        reason = self.settings.unavailable_reason()
        if reason:
            raise LLMUnavailableError(reason)
        if (len(request.messages) != 2 or request.messages[0].role != "system"
                or request.messages[1].role != "user"
                or any(not m.content.strip() for m in request.messages)
                or request.estimated_input_tokens > self.settings.max_input_tokens):
            raise LLMUnavailableError("Entrada incompatível ou orçamento estimado de tokens excedido; nada enviado.")
        started = perf_counter()
        try:
            payload = asyncio.run(self._send(request))
            return self._parse(payload, (perf_counter() - started) * 1000)
        except LLMAPIError:
            raise
        except (TimeoutError, httpx.TimeoutException):
            raise LLMAPIError("timeout", "Tempo limite da API excedido; consumo pode ser incerto.") from None
        except Exception:
            # Nunca propagar corpo, URL, headers ou texto de exceções do transporte.
            raise LLMAPIError("transport_error", "Falha na comunicação com a API; consumo pode ser incerto.") from None

    async def _send(self, request: LLMRequest) -> object:
        config = self.settings
        body = {
            "model": config.model, "messages": [vars(m) for m in request.messages],
            config.output_parameter: config.max_output_tokens, "temperature": 0, "stream": False,
        }
        async with asyncio.timeout(config.timeout_seconds):
            async with httpx.AsyncClient(
                transport=self._transport, verify=truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
                timeout=config.timeout_seconds, follow_redirects=False,
            ) as client:
                async with client.stream(
                    "POST", config.api_base.rstrip("/") + "/chat/completions",
                    headers={"Authorization": "Bearer " + config.api_key}, json=body,
                ) as response:
                    if not 200 <= response.status_code < 300:
                        raise LLMAPIError("http_error", f"API recusou a requisição (HTTP {response.status_code}).")
                    data = bytearray()
                    async for chunk in response.aiter_bytes():
                        data.extend(chunk)
                        if len(data) > 1_048_576:
                            raise LLMAPIError("invalid_response", "Resposta da API excedeu o limite de leitura.")
                    try:
                        return json.loads(data)
                    except (ValueError, UnicodeError):
                        raise LLMAPIError("invalid_response", "Resposta da API não contém JSON válido.") from None

    @staticmethod
    def _parse(payload: object, elapsed_ms: float) -> LLMResponse:
        try:
            if not isinstance(payload, dict):
                raise ValueError
            choices = payload["choices"]
            if not isinstance(choices, list) or len(choices) != 1:
                raise ValueError
            choice = choices[0]
            content = choice["message"]["content"]
            model, request_id, finish = payload["model"], payload.get("id"), choice.get("finish_reason")
            if (not isinstance(content, str) or not content.strip() or not isinstance(model, str)
                    or not model.strip() or (request_id is not None and not isinstance(request_id, str))
                    or (finish is not None and not isinstance(finish, str))):
                raise ValueError
            usage = payload.get("usage")
            prompt = completion = None
            if usage is not None:
                prompt, completion = usage["prompt_tokens"], usage["completion_tokens"]
                if any(type(n) is not int or n < 0 for n in (prompt, completion)):
                    raise ValueError
            return LLMResponse(content, model, request_id, prompt, completion, finish, elapsed_ms)
        except (KeyError, TypeError, ValueError, IndexError):
            raise LLMAPIError("invalid_response", "Estrutura da resposta da API incompatível.") from None
