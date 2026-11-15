"""Inferência de um pipeline scikit-learn local; nunca treina ou baixa modelos."""

from pathlib import Path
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

    def detect(self, text: str) -> DetectionResult:
        validate_text(text)
        self._load()
        try:
            score = float(malicious_scores(self._model, self._malicious_index, [text])[0])
        except Exception as exc:
            raise DetectorUnavailableError("Baseline indisponível: falha na inferência local.") from exc
        return DetectionResult(
            self.name,
            Classification.MALICIOUS if score >= self.threshold else Classification.BENIGN,
            score,
            ScoreKind.MODEL_SCORE,
            (f"Saída do baseline comparada ao limiar {self.threshold:g}; calibração não verificada.",)
            + (("Limiar manual de PROMPT_SENTRY_MODEL_THRESHOLD substitui o limiar selecionado na validação.",)
               if self._manual_override else ()),
        )
