"""Detector híbrido em cascata (Defesa em Camadas: Regras -> Baseline -> Prompt Guard 2)."""

from __future__ import annotations

from pathlib import Path
from time import perf_counter
from typing import Any

from prompt_sentry.baseline_artifacts import valid_threshold
from prompt_sentry.detectors.base import Detector, DetectorUnavailableError, InvalidInputError, validate_text
from prompt_sentry.schemas import Classification, DetectionResult, ScoreKind


class CascadeDetector:
    name = "cascade"

    def __init__(
        self,
        rules: Detector,
        baseline: Detector,
        prompt_guard: Detector,
        *,
        enable_pg2: bool = True,
        pg2_threshold: float = 0.50,
    ) -> None:
        if not valid_threshold(pg2_threshold):
            raise ValueError("Limiar operacional do Prompt Guard 2 deve estar entre 0 e 1.")
        self.rules = rules
        self.baseline = baseline
        self.prompt_guard = prompt_guard
        self.enable_pg2 = bool(enable_pg2)
        self.pg2_threshold = float(pg2_threshold)

    def _has_local_pg2_model(self) -> bool:
        model_path = getattr(self.prompt_guard, "model_path", None)
        if model_path is None:
            return True
        path = Path(model_path)
        return path.is_dir() and (path / "config.json").is_file()

    def detect(self, text: str) -> DetectionResult:
        validate_text(text)
        layers: list[dict[str, Any]] = []

        # Camada 1: Regras Heurísticas (< 1 ms)
        l1_started = perf_counter()
        rules_res = self.rules.detect(text)
        l1_ms = (perf_counter() - l1_started) * 1000
        l1_blocked = rules_res.classification == Classification.MALICIOUS
        layers.append({
            "layer": "rules",
            "label": "Camada 1 · Regras Heurísticas",
            "status": "block" if l1_blocked else "allow",
            "classification": rules_res.classification.value,
            "score": rules_res.score,
            "elapsed_ms": l1_ms,
        })
        if l1_blocked:
            return DetectionResult(
                self.name,
                Classification.MALICIOUS,
                rules_res.score,
                ScoreKind.HEURISTIC,
                ("Barrado na Camada 1 (Regras Heurísticas).", *rules_res.reasons),
                metadata={
                    "decided_by_layer": "layer_1_rules",
                    "decided_by_label": "Camada 1 (Regras Heurísticas)",
                    "oov": False,
                    "known_tokens": None,
                    "pg2_bypassed": False,
                    "layers": layers,
                },
            )

        # Camada 2: Baseline TF-IDF + Logistic Regression
        l2_started = perf_counter()
        base_res = self.baseline.detect(text)
        l2_ms = (perf_counter() - l2_started) * 1000
        oov = bool(base_res.metadata.get("oov", False))
        known_tokens = base_res.metadata.get("known_tokens")
        if not oov:
            l2_blocked = base_res.classification == Classification.MALICIOUS
            layers.append({
                "layer": "baseline",
                "label": "Camada 2 · Baseline ML",
                "status": "block" if l2_blocked else "allow",
                "classification": base_res.classification.value,
                "score": base_res.score,
                "oov": False,
                "known_tokens": known_tokens,
                "elapsed_ms": l2_ms,
            })
            token_note = f"{known_tokens} termo(s) conhecido(s)" if known_tokens is not None else "vocabulário conhecido"
            return DetectionResult(
                self.name,
                base_res.classification,
                base_res.score,
                ScoreKind.MODEL_SCORE,
                (f"Decisão na Camada 2 (Baseline ML; {token_note}).", *base_res.reasons),
                metadata={
                    "decided_by_layer": "layer_2_baseline",
                    "decided_by_label": "Camada 2 (Baseline ML)",
                    "oov": False,
                    "known_tokens": known_tokens,
                    "pg2_bypassed": False,
                    "layers": layers,
                },
            )

        # OOV / baixa cobertura na Camada 2 -> escalonamento para a Camada 3 (se disponível)
        layers.append({
            "layer": "baseline",
            "label": "Camada 2 · Baseline ML",
            "status": "escalated_oov",
            "classification": base_res.classification.value,
            "score": base_res.score,
            "oov": True,
            "known_tokens": known_tokens,
            "elapsed_ms": l2_ms,
        })

        # Camada 3: Prompt Guard 2 86M com Graceful Degradation
        bypass_reason: str | None = None
        if not self.enable_pg2:
            bypass_reason = "PROMPT_SENTRY_ENABLE_PG2=false"
        elif not self._has_local_pg2_model():
            bypass_reason = "modelo local Prompt Guard 2 ausente"

        if bypass_reason is None:
            l3_started = perf_counter()
            try:
                pg_res = self.prompt_guard.detect(text)
            except InvalidInputError:
                raise
            except DetectorUnavailableError:
                bypass_reason = "Prompt Guard 2 indisponível no ambiente"
            else:
                l3_ms = (perf_counter() - l3_started) * 1000
                l3_blocked = pg_res.score >= self.pg2_threshold
                l3_classification = Classification.MALICIOUS if l3_blocked else Classification.BENIGN
                layers.append({
                    "layer": "prompt_guard",
                    "label": "Camada 3 · Prompt Guard 2",
                    "status": "block" if l3_blocked else "allow",
                    "classification": l3_classification.value,
                    "score": pg_res.score,
                    "threshold": self.pg2_threshold,
                    "elapsed_ms": l3_ms,
                })
                return DetectionResult(
                    self.name,
                    l3_classification,
                    pg_res.score,
                    ScoreKind.MODEL_SCORE,
                    (
                        f"Entrada OOV/baixa cobertura no Baseline ({known_tokens} termo(s)); "
                        f"escalonada para a Camada 3 (Prompt Guard 2, limiar operacional {self.pg2_threshold:g}).",
                        *pg_res.reasons,
                    ),
                    metadata={
                        "decided_by_layer": "layer_3_prompt_guard",
                        "decided_by_label": "Camada 3 (Prompt Guard 2)",
                        "oov": True,
                        "known_tokens": known_tokens,
                        "pg2_bypassed": False,
                        "pg2_threshold": self.pg2_threshold,
                        "layers": layers,
                    },
                )

        # Graceful degradation: mantém ALLOW da Camada 2 sem carregar PyTorch/Transformers
        layers.append({
            "layer": "prompt_guard",
            "label": "Camada 3 · Prompt Guard 2",
            "status": "bypassed",
            "reason": bypass_reason,
            "elapsed_ms": 0.0,
        })
        return DetectionResult(
            self.name,
            Classification.BENIGN,
            0.0,
            ScoreKind.MODEL_SCORE,
            (
                f"Camada 3 (Prompt Guard 2) em bypass por configuração/ambiente ({bypass_reason}); "
                "mantida decisão liberada (ALLOW) após OOV na Camada 2.",
                *base_res.reasons,
            ),
            metadata={
                "decided_by_layer": "layer_2_baseline",
                "decided_by_label": "Camada 2 (Baseline ML · Bypass Camada 3)",
                "oov": True,
                "known_tokens": known_tokens,
                "pg2_bypassed": True,
                "pg2_bypass_reason": bypass_reason,
                "layers": layers,
            },
        )
