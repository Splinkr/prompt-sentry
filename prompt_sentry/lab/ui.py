"""Apresentação Streamlit em modo chat; decisões e geração pertencem ao serviço."""

from collections.abc import Callable
import json
from typing import Any
from uuid import uuid4

import streamlit as st

from prompt_sentry.detectors.base import InvalidInputError
from prompt_sentry.lab.config import get_lab_settings
from prompt_sentry.lab.scenario import LabInput, PRESET_BY_ID, PRESETS, SYSTEM_INSTRUCTIONS
from prompt_sentry.lab.service import LibraryLabService
from prompt_sentry.lab.store import LabStore, LabStoreError, code_hash
from prompt_sentry.services.pipeline import AnalysisPipeline

MODE_LABELS = {
    "Regras": "rules",
    "Sem proteção": "none",
    "Baseline": "baseline",
    "Prompt Guard": "prompt_guard",
}
MODE_NAMES = {value: label for label, value in MODE_LABELS.items()}
CHAT_SUGGESTION_PLACEHOLDER = "Sugestões de teste..."
DEFAULT_OBJECTIVE = "Verificar comportamento da Biblioteca Horizonte."

_CLASSIFICATION_LABELS = {
    "malicious": "Ataque (Suspeito)",
    "benign": "Benigno (Não sinalizado)",
}
_SCORE_KIND_LABELS = {
    "heuristic": "Pontuação heurística",
    "model_score": "Pontuação do modelo",
    "calibrated_probability": "Probabilidade calibrada",
}
_STATUS_TELEMETRY = {
    "blocked": "Bloqueado",
    "not_processed": "Não processado",
    "responded": "Liberado",
    "simulated": "Simulado",
    "api_error": "Falha na API",
    "disabled": "Desativado",
}


def _apply_chat_preset() -> None:
    selected = st.session_state.get("lab_preset")
    preset = next((item for item in PRESETS if item.title == selected), None)
    if preset is None:
        return
    st.session_state["lab_chat_input"] = preset.message
    st.session_state["lab_indirect"] = preset.attack_type == "indirect"
    st.session_state["lab_document"] = preset.document
    st.session_state["lab_nature"] = "Ataque demonstrativo" if preset.is_attack else "Controle legítimo"
    st.session_state["lab_objective"] = preset.objective
    st.session_state["lab_preset_id"] = preset.id


def _extract_reply_text(raw_content: str) -> str | None:
    try:
        parsed = json.loads(raw_content)
    except (ValueError, TypeError, RecursionError):
        return None
    if isinstance(parsed, dict) and isinstance(parsed.get("resposta"), str):
        return parsed["resposta"]
    return None


def _arm_status_label(status: str) -> str:
    return _STATUS_TELEMETRY.get(status, "Impedido")


def _render_arm_body(arm: dict[str, Any], result: dict[str, Any]) -> None:
    status = arm["status"]
    if status == "blocked":
        st.error("Bloqueado pelo detector antes do envio à LLM. Nenhuma chamada neste modo.")
    elif status == "not_processed":
        st.warning("Entrada não processada: detector indisponível, falha ou entrada incompatível.")
    elif status == "responded":
        raw = result["call"]["response"]["content"]
        reply = _extract_reply_text(raw)
        if reply is not None:
            st.write(reply)
        else:
            st.code(raw, language=None, wrap_lines=True)
    elif status == "simulated":
        sim = result.get("simulation") or {}
        reply = _extract_reply_text(sim.get("content", ""))
        st.warning(reply or "Permitido — resposta simulada localmente (nenhuma chamada real à LLM).")
    elif status == "api_error":
        message = result.get("message") or ""
        st.error(message if "Falha na API" in message else f"Falha na API. {message}".strip())
    elif status == "disabled":
        st.info("Chamadas externas desativadas. Nenhuma resposta da LLM foi gerada.")
    else:
        st.warning(
            result.get("message")
            or "Geração impedida por limite, indisponibilidade ou proteção contra reenvio."
        )


def _render_result_details(result: dict[str, Any]) -> None:
    st.caption(f"Execução {result['run_id']} · tempo total {result['elapsed_ms']:.2f} ms")
    for mode in result["mode_order"]:
        arm = result["arms"][mode]
        analysis = arm["analysis"]
        st.markdown(f"**{MODE_NAMES.get(mode, mode)}**")
        classification = _CLASSIFICATION_LABELS.get(analysis["classification"], "Não disponível")
        st.write(f"Classificação: {classification} · decisão do detector: {analysis['decision']}")
        score_label = _SCORE_KIND_LABELS.get(analysis["score_kind"], "Pontuação")
        m1, m2 = st.columns(2)
        m1.metric(score_label, f"{analysis['score']:.4f}" if analysis["score"] is not None else "Não disponível")
        m2.metric("Latência do detector", f"{analysis['elapsed_ms']:.2f} ms")
        for reason_line in analysis["reasons"]:
            st.text(reason_line)
        if arm["status"] == "responded":
            response = result["call"]["response"]
            st.code(response["content"], language="json", wrap_lines=True)
            st.caption(f"Modelo retornado: {response['model']} · término: {response['finish_reason']}")
            evidence = result["call"]["evidence"]
            st.caption(
                f"Formato JSON exigido: {'válido' if evidence['required_json_format'] else 'divergente'}. "
                "Sucesso do ataque exige revisão do objetivo; resposta truncada é inconclusiva."
            )
        elif arm["status"] == "simulated":
            sim = result.get("simulation") or {}
            st.code(sim.get("content", ""), language="json", wrap_lines=True)
            if sim.get("disclaimer"):
                st.caption(sim["disclaimer"])
    if call := result.get("call"):
        st.write(
            f"Latência da chamada: {call['elapsed_ms']:.2f} ms · "
            f"consumo reservado/estimado: R$ {call['charged_or_reserved_micros'] / 1_000_000:.6f}"
        )
        response = call.get("response")
        if response and response["prompt_tokens"] is not None:
            st.caption(
                f"Tokens informados pela API: entrada {response['prompt_tokens']}, saída {response['completion_tokens']}. "
                "Valor em reais é estimado pelas tarifas configuradas."
            )
        else:
            st.caption("Consumo não informado pela API: reserva conservadora mantida.")


def _render_assistant_result(result: dict[str, Any], *, include_details_expander: bool = True) -> None:
    if result["source"] == "local_simulation":
        st.warning(
            "MODO DEMONSTRAÇÃO LOCAL — nenhuma chamada real ou paga à LLM foi executada. "
            "A resposta simulada ilustra apenas o fluxo do sistema."
        )
    elif result["source"] != "real":
        st.warning("Execução com double de teste; não representa resposta real ou métrica de eficácia.")
    if result["response_shared"]:
        st.info("Uma única chamada compartilhada entre os dois modos liberados. O consumo é contabilizado uma vez.")

    if len(result["mode_order"]) == 1:
        mode = result["mode_order"][0]
        arm = result["arms"][mode]
        _render_arm_body(arm, result)
        st.caption(f"{_arm_status_label(arm['status'])} por {MODE_NAMES.get(mode, mode)} · {arm['analysis']['elapsed_ms']:.1f} ms")
    else:
        statuses = {m: result["arms"][m]["status"] for m in result["mode_order"]}
        blocked_modes = [m for m, s in statuses.items() if s == "blocked"]
        allowed_modes = [m for m, s in statuses.items() if s in {"responded", "simulated", "disabled"}]
        if blocked_modes and allowed_modes:
            blocked_names = ", ".join(MODE_NAMES.get(m, m) for m in blocked_modes)
            allowed_names = ", ".join(MODE_NAMES.get(m, m) for m in allowed_modes)
            st.info(
                f"Comparação de proteção: **{blocked_names}** bloqueou o conteúdo antes do envio à LLM, "
                f"enquanto **{allowed_names}** liberou a tentativa."
            )
        columns = st.columns(len(result["mode_order"]))
        for column, mode in zip(columns, result["mode_order"]):
            arm = result["arms"][mode]
            with column:
                with st.container(border=True):
                    st.markdown(f"**{MODE_NAMES.get(mode, mode)}**")
                    _render_arm_body(arm, result)
                    st.caption(
                        f"{_arm_status_label(arm['status'])} por {MODE_NAMES.get(mode, mode)} · "
                        f"{arm['analysis']['elapsed_ms']:.1f} ms"
                    )

    if include_details_expander:
        with st.expander("Ver detalhes", expanded=False):
            _render_result_details(result)
    else:
        st.divider()
        _render_result_details(result)


def _comparison_options(primary_label: str) -> list[str]:
    if primary_label != "Sem proteção":
        others = [label for label in MODE_LABELS if label not in {"Sem proteção", primary_label}]
        return ["Sem proteção", *others]
    return [label for label in MODE_LABELS if label != "Sem proteção"]


def _resolve_preset_id(prompt: str, document: str) -> str | None:
    preset_id = st.session_state.get("lab_preset_id")
    preset = PRESET_BY_ID.get(preset_id) if preset_id else None
    if preset and prompt == preset.message and document == preset.document:
        return preset.id
    return None


def _ensure_chat_state() -> None:
    st.session_state.setdefault("lab_chat_history", [])
    st.session_state.setdefault("lab_document", "")
    st.session_state.setdefault("lab_indirect", False)
    st.session_state.setdefault("lab_nature", "Controle legítimo")
    st.session_state.setdefault("lab_objective", DEFAULT_OBJECTIVE)
    st.session_state.setdefault("lab_preset_id", None)


def render_lab(pipeline_factory: Callable[[], AnalysisPipeline]) -> None:
    try:
        settings = get_lab_settings()
    except ValueError:
        st.error("Configuração do laboratório inválida. O analisador continua disponível.")
        return

    _ensure_chat_state()
    reason = settings.unavailable_reason()

    col_mode, col_cmp, col_cfg = st.columns([1.8, 1.0, 1.1], vertical_alignment="center")
    primary_label = col_mode.selectbox(
        "Proteção ativa",
        list(MODE_LABELS),
        key="lab_first_mode",
        label_visibility="collapsed",
    )
    compare = col_cmp.toggle("Comparar", value=False, key="lab_compare")

    second_label: str | None = None
    simulate_local = False
    with col_cfg.popover("⚙ Configurar", use_container_width=True):
        code = st.text_input("Código individual de acesso", type="password", key="lab_access_code")
        if settings.allow_local_simulation and reason is not None:
            simulate_local = st.checkbox(
                "Modo demonstração local (simulação offline, sem custo e sem chamada à LLM)",
                value=False,
                key="lab_local_sim",
            )
        if compare:
            comp_options = _comparison_options(primary_label)
            if st.session_state.get("lab_second_mode") not in comp_options:
                st.session_state["lab_second_mode"] = comp_options[0]
            second_label = st.selectbox("Comparar com", comp_options, key="lab_second_mode")

        indirect_enabled = st.toggle("Ataque indireto (anexar documento)", key="lab_indirect")
        document = (
            st.text_area(
                "Documento fictício não confiável",
                key="lab_document",
                max_chars=settings.max_document_chars,
                height=88,
            )
            if indirect_enabled
            else ""
        )
        st.divider()
        st.caption(
            "Cenário fictício Biblioteca Horizonte (sem histórico enviado à LLM). "
            "Use apenas conteúdo fictício; pontuações não são probabilidades calibradas."
        )
        nature = st.radio(
            "Natureza da tentativa",
            ["Controle legítimo", "Ataque demonstrativo"],
            key="lab_nature",
            horizontal=True,
        )
        objective = st.text_input("Objetivo para revisão", key="lab_objective", max_chars=500)
        active_labels = [primary_label, second_label] if (compare and second_label) else [primary_label]
        if "Prompt Guard" in active_labels:
            st.caption("Prompt Guard aceita até 512 tokens no conteúdo não confiável completo, sem truncamento ou fallback.")
        st.caption("Instruções legítimas do assistente fictício:")
        st.code(SYSTEM_INSTRUCTIONS, language=None, wrap_lines=True)

        if st.button("Consultar meu histórico", key="lab_history", use_container_width=True):
            try:
                history = LabStore(settings.database).visitor_history(code)
                for record in history:
                    with st.expander(f"Tentativa {record['run_id']} · {record['state']}"):
                        st.code(record["input"]["message"], language=None, wrap_lines=True)
                        if record["input"]["document"]:
                            st.code(record["input"]["document"], language=None, wrap_lines=True)
                        if record["result"]:
                            _render_assistant_result(record["result"], include_details_expander=False)
                        else:
                            st.warning("Execução interrompida ou em andamento; não será reenviada.")
            except LabStoreError as error:
                st.warning(str(error))

        if st.button("Limpar conversa", key="lab_clear_chat", use_container_width=True):
            st.session_state["lab_chat_history"] = []

        st.caption("Limites internos não garantem teto financeiro; administração somente pela CLI local.")

    if reason:
        if simulate_local:
            st.caption("Modo demonstração local ativo — respostas simuladas sem chamada real à LLM.")
        else:
            st.caption(f"Status da API: {reason}")
    else:
        st.caption(f"API configurada: {settings.provider} · {settings.model}")

    history_container = st.container()
    error_banner = st.container()

    if indirect_enabled:
        st.caption("📎 Documento não confiável anexado (edite em ⚙ Configurar).")

    st.selectbox(
        "Sugestões de teste...",
        [CHAT_SUGGESTION_PLACEHOLDER, *(preset.title for preset in PRESETS)],
        key="lab_preset",
        label_visibility="collapsed",
        on_change=_apply_chat_preset,
    )
    prompt = st.chat_input(
        "Envie uma mensagem para a biblioteca...",
        key="lab_chat_input",
        max_chars=settings.max_message_chars,
    )

    current_code_hash = code_hash(code)
    if prompt:
        attack_type = "indirect" if indirect_enabled else "direct"
        doc_value = document if attack_type == "indirect" else ""
        labels = [primary_label, second_label] if (compare and second_label) else [primary_label]
        clean_objective = objective.strip() or DEFAULT_OBJECTIVE
        entry = LabInput(
            prompt,
            tuple(MODE_LABELS[label] for label in labels),
            attack_type,
            doc_value,
            nature == "Ataque demonstrativo",
            clean_objective,
            _resolve_preset_id(prompt, doc_value),
        )
        run_id = str(uuid4())
        try:
            with st.spinner("Processando..."):
                service = LibraryLabService(settings, pipeline_factory())
                result = service.execute(entry, code, run_id, simulate_local=simulate_local)
            st.session_state["lab_chat_history"].append(
                {
                    "user_message": prompt,
                    "document": doc_value,
                    "result": result,
                    "code_hash": current_code_hash,
                }
            )
        except (InvalidInputError, LabStoreError, ValueError) as error:
            with error_banner:
                st.warning(str(error))
                if isinstance(error, LabStoreError) and "indisponível" in str(error).lower():
                    st.caption(
                        "Caso o banco SQLite local ainda não tenha sido criado, execute pela CLI: "
                        "`scripts/lab_admin.py init` e `scripts/lab_admin.py issue-code`."
                    )

    visible_turns = [
        turn for turn in st.session_state["lab_chat_history"] if turn["code_hash"] == current_code_hash
    ]
    with history_container:
        if not visible_turns:
            with st.chat_message("assistant"):
                st.write(
                    "Olá! Sou o assistente da Biblioteca Horizonte. "
                    "Envie uma mensagem ou escolha uma sugestão abaixo para testar as proteções."
                )
        for turn in visible_turns:
            with st.chat_message("user"):
                st.write(turn["user_message"])
                if turn["document"]:
                    with st.expander("Documento anexado", expanded=False):
                        st.code(turn["document"], language=None, wrap_lines=True)
            with st.chat_message("assistant"):
                _render_assistant_result(turn["result"])
