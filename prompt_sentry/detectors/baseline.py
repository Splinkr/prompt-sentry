"""Inferência de um pipeline scikit-learn local; nunca treina ou baixa modelos."""

import math
from pathlib import Path
from typing import Any
import warnings

from prompt_sentry.config import Settings
from prompt_sentry.detectors.base import DetectorUnavailableError, validate_text
from prompt_sentry.schemas import Classification, DetectionResult, ScoreKind


class BaselineDetector:
    name = "baseline"

    def __init__(self, model_path: Path, threshold: float = 0.5) -> None:
        Settings(model_threshold=threshold)
        self.model_path = Path(model_path)
        self.threshold = threshold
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
            import joblib
            from sklearn.exceptions import InconsistentVersionWarning
            from sklearn.pipeline import Pipeline

            # Carregue somente artefatos próprios/confiáveis: joblib utiliza pickle.
            with warnings.catch_warnings():
                warnings.simplefilter("error", InconsistentVersionWarning)
                model = joblib.load(self.model_path)
            if not isinstance(model, Pipeline) or not hasattr(model, "predict_proba"):
                raise ValueError("O artefato deve ser um Pipeline com predict_proba.")
            classes = tuple(str(label).casefold() for label in model.classes_)
            if len(classes) != 2 or set(classes) not in ({"0", "1"}, {"benign", "malicious"}):
                raise ValueError("Classes esperadas: 0/1 ou benign/malicious.")
            self._malicious_index = classes.index("1" if "1" in classes else "malicious")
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
            probabilities = self._model.predict_proba([text])[0]
            values = tuple(float(value) for value in probabilities)
            if len(values) != 2 or any(not math.isfinite(v) or not 0 <= v <= 1 for v in values):
                raise ValueError("Saída inválida do classificador.")
            if not math.isclose(sum(values), 1.0, abs_tol=1e-5):
                raise ValueError("Saída do classificador não normalizada.")
            score = values[self._malicious_index]
        except Exception as exc:
            raise DetectorUnavailableError("Baseline indisponível: falha na inferência local.") from exc
        return DetectionResult(
            self.name,
            Classification.MALICIOUS if score >= self.threshold else Classification.BENIGN,
            score,
            ScoreKind.MODEL_SCORE,
            (f"Saída do baseline comparada ao limiar {self.threshold:g}; calibração não verificada.",),
        )
