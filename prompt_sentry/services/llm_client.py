"""Contrato futuro: não existe implementação de API ou chamada de rede nesta etapa."""

from typing import Protocol


class LLMUnavailableError(RuntimeError):
    """A integração real ainda não foi implementada/configurada."""


class LLMClient(Protocol):
    def generate(self, text: str) -> str:
        ...


class UnconfiguredLLMClient:
    def generate(self, text: str) -> str:
        raise LLMUnavailableError("Integração com LLM ainda não implementada; nenhum texto foi enviado.")
