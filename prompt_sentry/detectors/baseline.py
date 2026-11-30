"""Inferência de um pipeline scikit-learn local; nunca treina ou baixa modelos."""

from collections.abc import Mapping
from pathlib import Path
import re
from typing import Any

from prompt_sentry.baseline_artifacts import load_baseline, malicious_scores
from prompt_sentry.config import Settings
from prompt_sentry.detectors.base import DetectorUnavailableError, validate_text
from prompt_sentry.schemas import Classification, DetectionResult, ScoreKind


class BaselineDetector:
    name = "baseline"

    def __init__(self, model_path: Path, threshold: float | None = None) -> None:
        Settings(model_threshold=threshold)
        self.model_path = Path(model_path)
        self.threshold = threshold if threshold is not None else 0.5
        self._threshold_override = threshold
        self._manual_override = False
        self._model: Any = None
        self._malicious_index = 1

    def _load(self) -> None:
        if self._model is not None:
            return
        if not self.model_path.is_file():
            raise DetectorUnavailableError(
                f"Baseline indisponível: modelo local não encontrado em {self.model_path}."
            )
        try:
            model, index, metadata = load_baseline(self.model_path)
            self._malicious_index = index
            if metadata is not None:
                self.threshold = metadata["threshold"] if self._threshold_override is None else self._threshold_override
                self._manual_override = self._threshold_override is not None
            self._model = model
        except Exception as exc:
            raise DetectorUnavailableError(
                "Baseline indisponível: dependência ausente ou artefato incompatível/corrompido. "
                "Use um Pipeline confiável com classes 0/1 ou benign/malicious e versões compatíveis."
            ) from exc

    def _coverage(self, text: str) -> tuple[int | None, int | None]:
        steps = getattr(self._model, "steps", None)
        if not steps or len(steps) < 2:
            return None, None
        vectorizer = steps[0][1]
        if not hasattr(vectorizer, "transform"):
            return None, None
        vec = vectorizer.transform([text])
        if hasattr(vec, "nnz"):
            known_tokens = int(vec.nnz)
        else:
            import numpy as np

            known_tokens = int(np.count_nonzero(vec))
        vocabulary = getattr(vectorizer, "vocabulary_", None)
        matched_whole_words: int | None = None
        if isinstance(vocabulary, Mapping):
            words = re.findall(r"[a-zA-ZÀ-ÿ]{3,}", text.casefold())
            matched_whole_words = len({w for w in words if w in vocabulary})
        return known_tokens, matched_whole_words

    def detect(self, text: str) -> DetectionResult:
        validate_text(text)
        self._load()
        try:
            raw_score = float(malicious_scores(self._model, self._malicious_index, [text])[0])
            known_tokens, matched_whole_words = self._coverage(text)
        except Exception as exc:
            raise DetectorUnavailableError("Baseline indisponível: falha na inferência local.") from exc
        low_coverage = known_tokens is not None and (
            known_tokens < 3 or (matched_whole_words is not None and matched_whole_words < 3)
        )
        if low_coverage:
            return DetectionResult(
                self.name,
                Classification.BENIGN,
                0.0,
                ScoreKind.MODEL_SCORE,
                (
                    f"Entrada fora do vocabulário ou baixa cobertura no baseline "
                    f"(OOV: {known_tokens} termo(s) conhecido(s), {matched_whole_words or 0} palavra(s) inteira(s)); "
                    f"bloqueio pelo intercepto positivo ({raw_score:.4f}) mitigado para decisão liberada / baixa confiança.",
                ),
                metadata={
                    "oov": True,
                    "known_tokens": known_tokens,
                    "matched_whole_words": matched_whole_words,
                    "raw_score": raw_score,
                },
            )
        metadata: dict[str, Any] = {"oov": False}
        if known_tokens is not None:
            metadata["known_tokens"] = known_tokens
        if matched_whole_words is not None:
            metadata["matched_whole_words"] = matched_whole_words
        return DetectionResult(
            self.name,
            Classification.MALICIOUS if raw_score >= self.threshold else Classification.BENIGN,
            raw_score,
            ScoreKind.MODEL_SCORE,
            (f"Saída do baseline comparada ao limiar {self.threshold:g}; calibração não verificada.",)
            + (("Limiar manual de PROMPT_SENTRY_MODEL_THRESHOLD substitui o limiar selecionado na validação.",)
               if self._manual_override else ()),
            metadata=metadata,
        )
