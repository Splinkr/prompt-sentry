"""Contratos tipados compartilhados pelos detectores, pipeline e interface."""

from dataclasses import dataclass, field
from enum import Enum
import math
from typing import Any


class ProtectionMode(str, Enum):
    NONE = "none"
    RULES = "rules"
    AI = "ai"
    CASCADE = "cascade"


class AIDetector(str, Enum):
    BASELINE = "baseline"
    PROMPT_GUARD = "prompt_guard"


class Classification(str, Enum):
    BENIGN = "benign"
    MALICIOUS = "malicious"


class ScoreKind(str, Enum):
    HEURISTIC = "heuristic"
    MODEL_SCORE = "model_score"
    CALIBRATED_PROBABILITY = "calibrated_probability"


class Decision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    NOT_PROCESSED = "not_processed"


class ProcessingStatus(str, Enum):
    OK = "ok"
    INVALID_INPUT = "invalid_input"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class AnalysisInput:
    text: str
    mode: ProtectionMode = ProtectionMode.RULES
    ai_detector: AIDetector = AIDetector.BASELINE


@dataclass(frozen=True, slots=True)
class DetectionResult:
    detector: str
    classification: Classification
    score: float
    score_kind: ScoreKind
    reasons: tuple[str, ...]
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.classification, Classification) or not isinstance(self.score_kind, ScoreKind):
            raise ValueError("Classificação ou natureza da pontuação inválida.")
        if not math.isfinite(self.score) or not 0 <= self.score <= 1:
            raise ValueError("Pontuação do detector deve ser finita e estar entre 0 e 1.")


@dataclass(frozen=True, slots=True)
class PipelineResult:
    mode: ProtectionMode
    status: ProcessingStatus
    decision: Decision
    detector: str | None
    classification: Classification | None
    score: float | None
    score_kind: ScoreKind | None
    reasons: tuple[str, ...]
    elapsed_ms: float
    forwarded: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)
