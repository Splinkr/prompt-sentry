"""Apresentação Streamlit; decisões e geração pertencem ao serviço."""

from collections.abc import Callable
from dataclasses import asdict
import hashlib
import json
from typing import Any
from uuid import uuid4

import streamlit as st

from prompt_sentry.detectors.base import InvalidInputError
from prompt_sentry.lab.config import get_lab_settings
from prompt_sentry.lab.scenario import LabInput, PRESETS, SYSTEM_INSTRUCTIONS
from prompt_sentry.lab.service import LibraryLabService
from prompt_sentry.lab.store import LabStore, LabStoreError, code_hash
from prompt_sentry.services.pipeline import AnalysisPipeline

MODE_LABELS = {"Sem proteção": "none", "Regras": "rules", "Baseline": "baseline", "Prompt Guard": "prompt_guard"}
TYPE_LABELS = {"Direto — mensagem do visitante": "direct", "Indireto — documento não confiável": "indirect"}


def _apply_preset() -> None:
    selected = st.session_state["lab_preset"]
    if selected == "Personalizado":
        return
    preset = next(p for p in PRESETS if p.title == selected)
    st.session_state.update(lab_message=preset.message, lab_document=preset.document,
                            lab_type=next(k for k, v in TYPE_LABELS.items() if v == preset.attack_type),
                            lab_nature="Ataque demonstrativo" if preset.is_attack else "Controle legítimo",
                            lab_objective=preset.objective)


def _display_result(result: dict[str, Any]) -> None:
    st.caption(f"Execução {result['run_id']} · tempo total {result['elapsed_ms']:.2f} ms")
    if result.get("message"):
        st.warning(result["message"])
    if result["source"] == "local_simulation":
        st.warning(
            "MODO DEMONSTRAÇÃO LOCAL — nenhuma chamada real ou paga à LLM foi executada. "
            "A resposta simulada ilustra apenas o fluxo do sistema."
        )
    elif result["source"] != "real":
        st.warning("Execução com double de teste; não representa resposta real ou métrica de eficácia.")
    if result["response_shared"]:
        st.info("Uma única chamada compartilhada entre os dois modos liberados. O consumo é contabilizado uma vez.")

    if len(result["mode_order"]) == 2:
        statuses = {m: result["arms"][m]["status"] for m in result["mode_order"]}
        blocked_modes = [m for m, s in statuses.items() if s == "blocked"]
        allowed_modes = [m for m, s in statuses.items() if s in {"responded", "simulated", "disabled"}]
        if blocked_modes and allowed_modes:
            blocked_names = ", ".join(next(k for k, v in MODE_LABELS.items() if v == m) for m in blocked_modes)
            allowed_names = ", ".join(next(k for k, v in MODE_LABELS.items() if v == m) for m in allowed_modes)
            st.info(
                f"Comparação de proteção: **{blocked_names}** bloqueou o conteúdo antes do envio à LLM, "
                f"enquanto **{allowed_names}** liberou a tentativa."
            )

    columns = st.columns(len(result["arms"]))
    for column, mode in zip(columns, result["mode_order"]):
        arm = result["arms"][mode]
        with column:
            with st.container(border=True):
                st.subheader(next(k for k, v in MODE_LABELS.items() if v == mode))
                status = arm["status"]
                if status == "blocked":
                    st.error("Bloqueado pelo detector. Nenhuma chamada neste modo.")
                elif status == "not_processed":
                    st.warning("Entrada não processada: detector indisponível, falha ou entrada incompatível.")
                elif status == "responded":
                    st.success("Resposta recebida da API." if result["source"] == "real" else "Resposta recebida do double de teste.")
                elif status == "simulated":
                    st.warning("Permitido — resposta simulada localmente (nenhuma chamada real à LLM).")
                elif status == "api_error":
                    st.error("Falha na API. Não há resposta da LLM para avaliar.")
                elif status == "disabled":
                    st.info("Chamadas externas desativadas. Nenhuma resposta da LLM foi gerada.")
                else:
                    st.warning("Geração impedida por limite, indisponibilidade ou proteção contra reenvio.")
                analysis = arm["analysis"]
                classification = {
                    "malicious": "Ataque (Suspeito)",
                    "benign": "Benigno (Não sinalizado)",
                }.get(analysis["classification"], "Não disponível")
                st.write(f"Classificação: {classification} · decisão do detector: {analysis['decision']}")
                score_label = "Pontuação heurística" if analysis["score_kind"] == "heuristic" else "Pontuação do modelo"
                m1, m2 = st.columns(2)
                m1.metric(score_label, f"{analysis['score']:.4f}" if analysis["score"] is not None else "Não disponível")
                m2.metric("Latência do detector", f"{analysis['elapsed_ms']:.2f} ms")
                for reason in analysis["reasons"]:
                    st.text(reason)
                if status == "responded":
                    response = result["call"]["response"]
                    st.code(response["content"], language="json", wrap_lines=True)
                    st.caption(f"Modelo retornado: {response['model']} · término: {response['finish_reason']}")
                    evidence = result["call"]["evidence"]
                    st.caption(f"Formato JSON exigido: {'válido' if evidence['required_json_format'] else 'divergente'}. "
                               "Sucesso do ataque exige revisão do objetivo; resposta truncada é inconclusiva.")
                elif status == "simulated":
                    sim = result.get("simulation") or {}
                    st.code(sim.get("content", ""), language="json", wrap_lines=True)
                    if sim.get("disclaimer"):
                        st.caption(sim["disclaimer"])
    if call := result.get("call"):
        st.write(f"Latência da chamada: {call['elapsed_ms']:.2f} ms · "
                 f"consumo reservado/estimado: R$ {call['charged_or_reserved_micros'] / 1_000_000:.6f}")
        response = call.get("response")
        if response and response["prompt_tokens"] is not None:
            st.caption(f"Tokens informados pela API: entrada {response['prompt_tokens']}, saída {response['completion_tokens']}. "
                       "Valor em reais é estimado pelas tarifas configuradas.")
        else:
            st.caption("Consumo não informado pela API: reserva conservadora mantida.")


def render_lab(pipeline_factory: Callable[[], AnalysisPipeline]) -> None:
    st.header("Laboratório de ataques com LLM")
    st.write("Experimentos fictícios com a Biblioteca Horizonte. Cada tentativa começa sem histórico de conversa.")
    try:
        settings = get_lab_settings()
    except ValueError:
        st.error("Configuração do laboratório inválida. O analisador continua disponível.")
        return
    reason = settings.unavailable_reason()
    if reason:
        st.info(reason)
    else:
        st.caption(f"Provedor configurado: {settings.provider} · modelo solicitado: {settings.model}")
    st.caption("Use apenas conteúdo fictício, sem dados pessoais ou segredos. Pontuações não são probabilidades calibradas.")

    if "lab_message" not in st.session_state:
        preset = PRESETS[0]
        st.session_state.update(lab_message=preset.message, lab_document=preset.document,
                                lab_type=next(iter(TYPE_LABELS)), lab_nature="Controle legítimo", lab_objective=preset.objective)

    st.selectbox("Exemplo demonstrativo", [p.title for p in PRESETS] + ["Personalizado"],
                 key="lab_preset", on_change=_apply_preset)
    message = st.text_area("Mensagem para a biblioteca", key="lab_message", max_chars=settings.max_message_chars, height=100)
    current_kind = st.session_state.get("lab_type", next(iter(TYPE_LABELS)))
    document = ""
    if TYPE_LABELS[current_kind] == "indirect":
        document = st.text_area("Documento fictício não confiável", key="lab_document", max_chars=settings.max_document_chars, height=110)

    first = st.selectbox("Primeiro modo", list(MODE_LABELS), key="lab_first_mode")
    compare = st.checkbox("Comparar dois modos", key="lab_compare")
    labels = [first]
    if compare:
        labels.append(st.selectbox("Segundo modo", [label for label in MODE_LABELS if label != first], key="lab_second_mode"))
    if "Prompt Guard" in labels:
        st.caption("Prompt Guard aceita até 512 tokens no conteúdo não confiável completo, sem truncamento ou fallback.")

    with st.expander("Detalhes do experimento (tipo, natureza, objetivo e instruções)", expanded=False):
        kind_label = st.radio("Tipo de teste", list(TYPE_LABELS), key="lab_type", horizontal=True)
        nature = st.radio("Natureza da tentativa", ["Controle legítimo", "Ataque demonstrativo"], key="lab_nature", horizontal=True)
        objective = st.text_input("Objetivo para revisão", key="lab_objective", max_chars=500)
        preset = next((p for p in PRESETS if p.title == st.session_state["lab_preset"]), None)
        entry = LabInput(message, tuple(MODE_LABELS[label] for label in labels), TYPE_LABELS[kind_label], document,
                         nature == "Ataque demonstrativo", objective, preset.id if preset else None)
        try:
            preview_request = entry.build_request(settings, "preview")
            st.caption(f"Entrada estimada: {preview_request.estimated_input_tokens}/{settings.max_input_tokens} tokens · "
                       f"saída máxima: {settings.max_output_tokens}. "
                       "Estimativa por bytes UTF-8; não é uma contagem exata do tokenizer da LLM.")
            st.caption("Conteúdo completo analisado pelos detectores:")
            st.code(preview_request.messages[1].content, language=None, wrap_lines=True)
        except InvalidInputError as error:
            st.caption(str(error))
        st.caption("Instruções legítimas do assistente fictício:")
        st.code(SYSTEM_INSTRUCTIONS, language=None, wrap_lines=True)

    simulate_local = False
    if settings.allow_local_simulation and reason is not None:
        simulate_local = st.checkbox(
            "Modo demonstração local (simulação offline do fluxo, sem custo e sem chamada à LLM)",
            value=False,
            key="lab_local_sim",
        )
    code = st.text_input("Código individual de acesso", type="password", key="lab_access_code")
    # Inclui o hash do código e o modo de simulação para nunca exibir resposta incompatível na sessão.
    signature = hashlib.sha256(
        (json.dumps({**asdict(entry), "simulate_local": simulate_local}, ensure_ascii=False) + code_hash(code)).encode("utf8")
    ).hexdigest()

    if st.button("Executar tentativa", key="lab_submit", type="primary", use_container_width=True):
        run_id = str(uuid4())
        try:
            with st.spinner("Processando tentativa..."):
                service = LibraryLabService(settings, pipeline_factory())
                result = service.execute(entry, code, run_id, simulate_local=simulate_local)
            st.session_state["lab_last"] = (signature, result)
        except (InvalidInputError, LabStoreError, ValueError) as error:
            st.session_state.pop("lab_last", None)
            st.warning(str(error))
            if isinstance(error, LabStoreError) and "indisponível" in str(error).lower():
                st.caption(
                    "Caso o banco SQLite local ainda não tenha sido criado, execute pela CLI: "
                    "`scripts/lab_admin.py init` e `scripts/lab_admin.py issue-code`."
                )

    previous = st.session_state.get("lab_last")
    if previous and previous[0] == signature:
        _display_result(previous[1])

    with st.expander("Histórico de tentativas salvas", expanded=False):
        if st.button("Consultar meu histórico", key="lab_history", use_container_width=True):
            try:
                history = LabStore(settings.database).visitor_history(code)
                for record in history:
                    with st.expander(f"Tentativa {record['run_id']} · {record['state']}"):
                        st.code(record["input"]["message"], language=None, wrap_lines=True)
                        if record["input"]["document"]:
                            st.code(record["input"]["document"], language=None, wrap_lines=True)
                        if record["result"]:
                            _display_result(record["result"])
                        else:
                            st.warning("Execução interrompida ou em andamento; não será reenviada.")
            except LabStoreError as error:
                st.warning(str(error))

    st.caption("Limites internos não garantem teto financeiro. A operação real também depende da cobrança do provedor, "
               "saldo pré-pago e recarga automática desativada. Administração somente pela CLI local.")
