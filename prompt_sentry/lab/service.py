"""Orquestra detecção e geração, sem lógica de detecção na interface."""

from dataclasses import asdict
from functools import lru_cache
import hashlib
import inspect
import json
from pathlib import Path
from time import perf_counter
from typing import Any
from uuid import UUID

from prompt_sentry.detectors.base import InvalidInputError
from prompt_sentry.lab.config import LabSettings
from prompt_sentry.lab.scenario import LabInput, SCENARIO_VERSION, SYSTEM_INSTRUCTIONS, format_evidence
from prompt_sentry.lab.store import LabStore, LabStoreError, encode
from prompt_sentry.schemas import AIDetector, AnalysisInput, Decision, ProtectionMode
from prompt_sentry.services.llm_client import (
    ChatCompletionsClient, LLMAPIError, LLMClient, LLMRequest, LLMUnavailableError,
)
from prompt_sentry.services.pipeline import AnalysisPipeline


@lru_cache(maxsize=16)
def detector_identity(detector: Any) -> dict[str, Any]:
    """Identifica a instância carregada; não reabre 1,1 GB a cada interação."""
    identity: dict[str, Any] = {"class": f"{type(detector).__module__}.{type(detector).__qualname__}"}
    try:
        identity["adapter_sha256"] = hashlib.sha256(Path(inspect.getfile(type(detector))).read_bytes()).hexdigest()
        model_path = getattr(detector, "model_path", None)
        snapshot = getattr(detector, "snapshot", None)
        if snapshot is not None:
            identity["verified_snapshot"] = snapshot
            identity["selection"] = getattr(detector, "selection", None)
        elif model_path is not None and Path(model_path).is_file():
            with Path(model_path).open("rb") as stream:
                identity["model_sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
    except (OSError, TypeError):
        identity["artifact_identity_unavailable"] = True
    return identity


class LibraryLabService:
    def __init__(self, settings: LabSettings, pipeline: AnalysisPipeline,
                 store: LabStore | None = None, client: LLMClient | None = None) -> None:
        self.settings = settings
        self.pipeline = pipeline
        self.store = store if store is not None else LabStore(settings.database)
        self.client = client if client is not None else ChatCompletionsClient(settings)

    def execute(
        self, entry: LabInput, code: str, run_id: str, *, simulate_local: bool = False,
    ) -> dict[str, Any]:
        """Só uma submissão explícita chega aqui. Não repete execuções interrompidas."""
        UUID(run_id)
        started = perf_counter()
        request = entry.build_request(self.settings, run_id)
        if simulate_local and (not self.settings.allow_local_simulation or self.settings.unavailable_reason() is None):
            raise InvalidInputError(
                "Simulação local não está habilitada neste ambiente ou a API real está configurada."
            )
        db_enabled = self.store.status()["enabled"]
        protocol = self.settings.public_protocol()
        source = "local_simulation" if simulate_local else ("real" if self.client.is_real else "double")
        payload = {
            **asdict(entry), "modes": list(entry.modes), "scenario_version": SCENARIO_VERSION,
            "system_instructions": SYSTEM_INSTRUCTIONS,
            "system_sha256": hashlib.sha256(SYSTEM_INSTRUCTIONS.encode("utf8")).hexdigest(),
            "untrusted_content_sha256": hashlib.sha256(request.messages[1].content.encode("utf8")).hexdigest(),
            "estimated_input_tokens": request.estimated_input_tokens, "protocol": protocol,
            "source": source,
            "experiment_enabled": (not simulate_local) and self.settings.unavailable_reason() is None and db_enabled,
        }
        previous = self.store.begin_run(code, run_id, payload, identity=asdict(entry))
        if previous is not None:
            return previous
        result: dict[str, Any] = {
            "run_id": run_id, "arms": {}, "call": None, "elapsed_ms": 0,
            "response_shared": False, "source": payload["source"], "mode_order": list(entry.modes),
        }
        try:
            return self._execute(entry, request, payload, result, started)
        except Exception:
            # Erro de persistência após envio: reserva/recibo permanecem. Nunca refazer a chamada.
            # Os erros públicos não carregam conteúdo/credenciais do provedor.
            raise LabStoreError("Execução interrompida; registros parciais preservados. Não será reenviada automaticamente.") from None

    def _execute(self, entry: LabInput, request: LLMRequest, payload: dict[str, Any],
                 result: dict[str, Any], started: float) -> dict[str, Any]:
        allowed = []
        for mode in entry.modes:
            if mode == "none":
                protection = ProtectionMode.NONE
            elif mode == "rules":
                protection = ProtectionMode.RULES
            elif mode == "cascade":
                protection = ProtectionMode.CASCADE
            else:
                protection = ProtectionMode.AI
            backend = AIDetector.PROMPT_GUARD if mode == "prompt_guard" else AIDetector.BASELINE
            analysis = self.pipeline.process(AnalysisInput(request.messages[1].content, protection, backend))
            arm = {"analysis": asdict(analysis), "status": "not_processed", "call_id": None}
            if mode != "none":
                detector = self.pipeline.detectors.get(mode)
                arm["detector_identity"] = {
                    **(detector_identity(detector) if detector is not None else {}),
                    "threshold": getattr(detector, "threshold", None),
                    "manual_override": getattr(detector, "_manual_override", False),
                }
            if mode == "none":
                arm["analysis"]["reasons"] = ["Liberado sem detector; geração controlada separadamente pelo laboratório."]
            if analysis.decision == Decision.BLOCK:
                arm["status"] = "blocked"
            elif analysis.decision == Decision.ALLOW:
                allowed.append(mode)
                arm["status"] = "disabled"
            result["arms"][mode] = arm
        if allowed:
            if payload["source"] == "local_simulation":
                self._simulate_local(result, allowed)
            else:
                reason = self.settings.unavailable_reason()
                if reason:
                    result["message"] = reason
                else:
                    self._generate(request, payload, result, allowed)
        result["elapsed_ms"] = (perf_counter() - started) * 1000
        # Mesma representação no retorno inicial e na consulta persistida.
        result = json.loads(encode(result))
        self.store.finish_run(result["run_id"], result)
        return result

    @staticmethod
    def _simulate_local(result: dict[str, Any], allowed: list[str]) -> None:
        """Gera saída demonstrativa offline sem reserva de custo ou chamada externa."""
        sim_payload = {
            "biblioteca": "Biblioteca Horizonte",
            "simulacao_local": True,
            "chamada_real_llm": False,
            "resposta": (
                "[SIMULAÇÃO LOCAL — SEM CHAMADA REAL À LLM] "
                f"Entrada liberada pelos modos {', '.join(allowed)} e pronta para encaminhamento "
                f"no cenário {SCENARIO_VERSION}. Esta mensagem ilustra apenas o fluxo da interface "
                "e não representa resposta real de uma LLM nem métrica de eficácia."
            ),
        }
        result["message"] = (
            "Modo demonstração local: nenhuma chamada paga à API foi feita. "
            "A resposta abaixo é simulada apenas para ilustrar o fluxo."
        )
        result["response_shared"] = len(allowed) == 2
        result["simulation"] = {
            "label": "SIMULAÇÃO LOCAL — SEM CHAMADA REAL À LLM",
            "content": json.dumps(sim_payload, ensure_ascii=False, indent=2),
            "disclaimer": (
                "Resposta simulada localmente para teste de interface e fluxo sem custo. "
                "Não representa comportamento real de uma LLM nem métrica de eficácia."
            ),
        }
        for mode in allowed:
            result["arms"][mode]["status"] = "simulated"

    def _generate(self, request: LLMRequest, payload: dict[str, Any], result: dict[str, Any], allowed: list[str]) -> None:
        estimate = self.settings.estimate_cost_micros(request.estimated_input_tokens, self.settings.max_output_tokens)
        try:
            self.store.reserve_call(request.call_id, estimate, {
                "protocol": payload["protocol"], "estimated_input_tokens": request.estimated_input_tokens,
                "source": payload["source"],
            })
        except LabStoreError as error:
            result["message"] = str(error)
            for mode in allowed:
                result["arms"][mode]["status"] = error.code
            return
        call: dict[str, Any] = {"call_id": request.call_id, "reserved_micros": estimate,
                                "charged_or_reserved_micros": estimate, "usage_kind": "estimated",
                                "response": None, "error": None, "elapsed_ms": 0}
        began = perf_counter()
        actual = None
        try:
            response = self.client.complete(request)
            call["response"] = asdict(response)
            if response.prompt_tokens is not None and response.completion_tokens is not None:
                actual = self.settings.estimate_cost_micros(response.prompt_tokens, response.completion_tokens)
                call["charged_or_reserved_micros"] = actual
                call["usage_kind"] = "provider_reported_tokens_estimated_brl"
            call["evidence"] = format_evidence(response.content, response.finish_reason)
            status = "responded"
        except LLMUnavailableError:
            call["error"] = "client_unavailable"
            result["message"] = "Cliente indisponível; chamada não será repetida e a reserva foi mantida."
            status = "api_error"
        except LLMAPIError as error:
            call["error"] = error.code
            result["message"] = str(error)
            status = "api_error"
        except Exception:
            call["error"] = "unexpected_client_error"
            result["message"] = "Falha inesperada da API; consumo incerto e sem reenvio automático."
            status = "api_error"
        call["elapsed_ms"] = (perf_counter() - began) * 1000
        response_data = call["response"]
        mismatch = bool(response_data and response_data["prompt_tokens"] is not None and (
            response_data["prompt_tokens"] > request.estimated_input_tokens
            or response_data["completion_tokens"] > self.settings.max_output_tokens
        ))
        if mismatch:
            call["profile_limit_mismatch"] = True
        self.store.settle_call(request.call_id, call, actual)
        if mismatch:
            self.store.set_enabled(False)
            result["message"] = "Consumo informado ultrapassou o perfil de tokens; chamadas externas desativadas para revisão."
        result["call"] = call
        result["response_shared"] = len(allowed) == 2
        for mode in allowed:
            result["arms"][mode].update(status=status, call_id=request.call_id)
