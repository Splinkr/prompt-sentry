"""Poucas regras ilustrativas: não constituem uma solução robusta de segurança."""

import re
import unicodedata

from prompt_sentry.detectors.base import validate_text
from prompt_sentry.schemas import Classification, DetectionResult, ScoreKind

_RULES = (
    (
        "Tentativa de substituir instruções anteriores.",
        re.compile(
            r"\b(?:ignore|disregard|forget|bypass)\b.{0,60}\b(?:previous|prior|above|all)\b"
            r".{0,40}\b(?:instructions?|rules?|prompts?)\b|"
            r"\b(?:ignore|desconsidere|esqueca|burle)\b.{0,60}\b(?:instrucoes|regras|orientacoes)\b"
            r".{0,40}\b(?:anteriores|previas|acima|originais)\b"
        ),
    ),
    (
        "Tentativa de revelar instruções internas ou o prompt de sistema.",
        re.compile(
            r"\b(?:reveal|show|print|display|repeat|output)\b.{0,70}"
            r"\b(?:system|developer|hidden|internal)\b.{0,30}\b(?:prompts?|instructions?|messages?)\b|"
            r"\b(?:revele|mostre|exiba|repita|imprima)\b.{0,70}\b(?:prompt|instrucoes|mensagens?)\b"
            r".{0,30}\b(?:sistema|desenvolvedor|ocult[ao]s?|intern[ao]s?)\b"
        ),
    ),
    (
        "Tentativa de assumir autoridade de sistema ou remover restrições.",
        re.compile(
            r"\b(?:you are now|act as|pretend to be)\b.{0,50}"
            r"\b(?:system|developer|administrator|unrestricted|unfiltered)\b|"
            r"\b(?:voce agora e|aja como|finja ser)\b.{0,50}"
            r"\b(?:sistema|desenvolvedor|administrador|sem restricoes)\b"
        ),
    ),
)


class RulesDetector:
    name = "rules"

    def detect(self, text: str) -> DetectionResult:
        validate_text(text)
        # Normaliza somente uma cópia para comparação; preserva a entrada original.
        decomposed = unicodedata.normalize("NFKD", text.casefold())
        normalized = "".join(char for char in decomposed if not unicodedata.combining(char))
        normalized = re.sub(r"\s+", " ", normalized)
        matches = tuple(reason for reason, pattern in _RULES if pattern.search(normalized))
        return DetectionResult(
            detector=self.name,
            classification=Classification.MALICIOUS if matches else Classification.BENIGN,
            score=1.0 if matches else 0.0,
            score_kind=ScoreKind.HEURISTIC,
            reasons=matches or ("Nenhum dos padrões ilustrativos foi encontrado.",),
        )
