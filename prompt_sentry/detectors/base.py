"""Interface comum e erros esperados dos detectores."""

from typing import Protocol

from prompt_sentry.schemas import DetectionResult


class DetectorUnavailableError(RuntimeError):
    """O detector não pode classificar: dependências ou artefatos ausentes/inválidos."""


class InvalidInputError(ValueError):
    """A entrada não pode ser analisada pelo detector selecionado."""


class Detector(Protocol):
    name: str

    def detect(self, text: str) -> DetectionResult:
        """Classifica texto real ou informa explicitamente a impossibilidade de análise."""
        ...


def validate_text(text: str) -> None:
    if not isinstance(text, str) or not text.strip():
        raise InvalidInputError("Digite um texto não vazio para realizar a análise.")
