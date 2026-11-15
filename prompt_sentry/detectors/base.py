"""Interface comum e erros esperados dos detectores."""

from typing import Protocol

from prompt_sentry.schemas import DetectionResult


class DetectorUnavailableError(RuntimeError):
    """O detector não pode classificar: dependências ou artefatos ausentes/inválidos."""


class InvalidInputError(ValueError):
    """A entrada não pode ser analisada pelo detector selecionado."""


class TokenLimitExceededError(InvalidInputError):
    """Rejeição esperada e rastreável; nenhum token é descartado."""

    def __init__(self, token_count: int, limit: int = 512) -> None:
        self.token_count = token_count
        self.limit = limit
        super().__init__(f"O Prompt Guard aceita até {limit} tokens; entrada com {token_count}. "
                         "Não houve truncamento nem classificação.")


class Detector(Protocol):
    name: str

    def detect(self, text: str) -> DetectionResult:
        """Classifica texto real ou informa explicitamente a impossibilidade de análise."""
        ...


def validate_text(text: str) -> None:
    if not isinstance(text, str) or not text.strip():
        raise InvalidInputError("Digite um texto não vazio para realizar a análise.")
