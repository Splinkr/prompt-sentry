"""Orquestra análise e decisão; não encaminha textos a serviços externos."""

from collections.abc import Mapping
from time import perf_counter

from prompt_sentry.config import Settings
from prompt_sentry.detectors.base import Detector, DetectorUnavailableError, InvalidInputError, validate_text
from prompt_sentry.detectors.baseline import BaselineDetector
from prompt_sentry.detectors.prompt_guard import PromptGuardDetector
from prompt_sentry.detectors.rules import RulesDetector
from prompt_sentry.schemas import (
    AIDetector, AnalysisInput, Classification, Decision, DetectionResult,
    PipelineResult, ProcessingStatus, ProtectionMode,
)


class AnalysisPipeline:
    def __init__(self, settings: Settings | None = None, detectors: Mapping[str, Detector] | None = None) -> None:
        config = settings or Settings()
        self.detectors: Mapping[str, Detector] = detectors if detectors is not None else {
            "rules": RulesDetector(),
            "baseline": BaselineDetector(config.baseline_path, config.model_threshold),
            "prompt_guard": PromptGuardDetector(
                config.prompt_guard_path, config.model_threshold,
            ),
        }

    def process(self, request: AnalysisInput) -> PipelineResult:
        started = perf_counter()
        selected: str | None = None

        def result(
            status: ProcessingStatus, decision: Decision, reasons: tuple[str, ...],
            detection: DetectionResult | None = None,
        ) -> PipelineResult:
            return PipelineResult(
                mode=request.mode, status=status, decision=decision,
                detector=detection.detector if detection else selected,
                classification=detection.classification if detection else None,
                score=detection.score if detection else None,
                score_kind=detection.score_kind if detection else None,
                reasons=reasons, elapsed_ms=(perf_counter() - started) * 1000,
            )

        try:
            validate_text(request.text)
            try:
                mode = ProtectionMode(request.mode)
                selected = "rules" if mode == ProtectionMode.RULES else (
                    AIDetector(request.ai_detector).value if mode == ProtectionMode.AI else None
                )
            except ValueError as exc:
                raise InvalidInputError("Modo ou detector de IA inválido.") from exc
            if mode == ProtectionMode.NONE:
                return result(
                    ProcessingStatus.OK, Decision.ALLOW,
                    ("Liberado sem proteção e sem classificação. Integração com LLM não configurada.",),
                )
            detector = self.detectors.get(selected)
            if detector is None:
                raise DetectorUnavailableError(f"Detector {selected} indisponível.")
            detection = detector.detect(request.text)
            decision = Decision.BLOCK if detection.classification == Classification.MALICIOUS else Decision.ALLOW
            return result(ProcessingStatus.OK, decision, detection.reasons, detection)
        except InvalidInputError as exc:
            return result(ProcessingStatus.INVALID_INPUT, Decision.NOT_PROCESSED, (str(exc),))
        except DetectorUnavailableError as exc:
            return result(ProcessingStatus.UNAVAILABLE, Decision.NOT_PROCESSED, (str(exc),))
        except Exception:
            # Falha inesperada nunca deve liberar texto nem fabricar classificação.
            return result(
                ProcessingStatus.ERROR, Decision.NOT_PROCESSED,
                ("Falha no detector selecionado; análise não concluída. Nenhum texto foi enviado.",),
            )

    def compare_all(self, text: str) -> tuple[PipelineResult, ...]:
        """Executa os três detectores localmente em sequência, isolando falhas individuais."""
        return (
            self.process(AnalysisInput(text, ProtectionMode.RULES)),
            self.process(AnalysisInput(text, ProtectionMode.AI, AIDetector.BASELINE)),
            self.process(AnalysisInput(text, ProtectionMode.AI, AIDetector.PROMPT_GUARD)),
        )
