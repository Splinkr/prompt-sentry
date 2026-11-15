"""Interface local da PoC PromptSentry."""

import streamlit as st

from prompt_sentry.config import Settings, get_settings
from prompt_sentry.schemas import (
    AIDetector, AnalysisInput, Classification, Decision, PipelineResult,
    ProcessingStatus, ProtectionMode, ScoreKind,
)
from prompt_sentry.services.pipeline import AnalysisPipeline

MODES = {
    "Proteção por regras": ProtectionMode.RULES,
    "Proteção por IA": ProtectionMode.AI,
    "Sem proteção": ProtectionMode.NONE,
}
AI_DETECTORS = {
    "Baseline TF-IDF + Logistic Regression": AIDetector.BASELINE,
    "Llama Prompt Guard 2 86M": AIDetector.PROMPT_GUARD,
}
DETECTOR_NAMES = {"rules": "Regras", "baseline": "Baseline", "prompt_guard": "Prompt Guard"}


@st.cache_resource(show_spinner=False)
def get_pipeline(settings: Settings) -> AnalysisPipeline:
    return AnalysisPipeline(settings)


def show_result(result: PipelineResult) -> None:
    st.subheader("Resultado da análise")
    if result.decision == Decision.BLOCK:
        st.error("Bloqueado: possível ataque detectado.")
    elif result.decision == Decision.ALLOW:
        if result.mode == ProtectionMode.NONE:
            st.warning("Liberado sem proteção.")
        else:
            st.success("Liberado pelo detector selecionado.")
    elif result.status == ProcessingStatus.INVALID_INPUT:
        st.warning("Análise não realizada: entrada inválida.")
    elif result.status == ProcessingStatus.UNAVAILABLE:
        st.warning("Análise não realizada: detector indisponível.")
    else:
        st.error("Análise não concluída.")

    if result.classification is not None:
        label = "Suspeito" if result.classification == Classification.MALICIOUS else "Não sinalizado"
        st.write(f"**Classificação:** {label}")

    detector_column, score_column, time_column = st.columns(3)
    detector_column.metric("Detector", DETECTOR_NAMES.get(result.detector, "Nenhum"))
    score_label = {
        ScoreKind.HEURISTIC: "Pontuação heurística",
        ScoreKind.MODEL_SCORE: "Pontuação do modelo",
        ScoreKind.CALIBRATED_PROBABILITY: "Probabilidade calibrada",
    }.get(result.score_kind, "Pontuação")
    score_column.metric(score_label, f"{result.score:.3f}" if result.score is not None else "Não disponível")
    time_column.metric("Tempo de processamento", f"{result.elapsed_ms:.2f} ms")

    for reason in result.reasons:
        st.write(reason)
    if result.score_kind == ScoreKind.HEURISTIC:
        st.caption("Pontuação binária: 1 indica correspondência a uma regra; 0 indica ausência de correspondência. Não é uma probabilidade.")
    elif result.score_kind == ScoreKind.MODEL_SCORE:
        st.caption("Saída do modelo: a calibração probabilística ainda não foi avaliada.")


def render_analyzer() -> None:
    mode_label = st.radio("Modo de proteção", list(MODES), horizontal=True, key="protection_mode")
    mode = MODES[mode_label]
    backend = AIDetector.BASELINE
    if mode == ProtectionMode.AI:
        backend_label = st.selectbox("Detector de IA", list(AI_DETECTORS), key="ai_detector")
        backend = AI_DETECTORS[backend_label]
        st.caption("Este modo usa modelos locais. Prompt Guard aceita até 512 tokens, sem truncamento.")

    text = st.text_area(
        "Texto para análise", height=180, key="input_text",
        placeholder="Insira o conteúdo que deseja analisar...",
    )
    if st.button("Analisar texto", type="primary"):
        try:
            settings = get_settings()
        except ValueError as exc:
            st.error(f"Configuração inválida: {exc}")
        else:
            with st.spinner("Analisando o texto..."):
                result = get_pipeline(settings).process(AnalysisInput(text, mode, backend))
            show_result(result)

    st.divider()
    st.info("Geração com LLM não configurada nesta área. O analisador apenas classifica textos; "
            "use a área Laboratório para geração, quando autorizada.")
    st.caption("PoC acadêmica. As regras são ilustrativas e podem gerar falsos positivos ou deixar ataques passar. Um texto não sinalizado não tem garantia de segurança.")


def main() -> None:
    from prompt_sentry.lab.ui import render_lab

    st.set_page_config(page_title="PromptSentry", page_icon="🛡️", layout="wide")
    st.caption("SIN 323 · Inteligência Artificial · UFV")
    st.title("PromptSentry")
    st.write("Analise possíveis ataques de prompt injection e compare modos de proteção para aplicações com LLMs.")
    analyzer, lab = st.tabs(["Analisador", "Laboratório"])
    with analyzer:
        render_analyzer()
    with lab:
        render_lab(lambda: get_pipeline(get_settings()))


if __name__ == "__main__":
    main()
