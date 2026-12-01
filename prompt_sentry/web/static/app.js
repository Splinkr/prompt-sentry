"use strict";

(() => {
  const MODE_NAMES = {
    cascade: "Defesa em Camadas",
    rules: "Regras",
    baseline: "Baseline",
    prompt_guard: "Prompt Guard",
    none: "Sem proteção",
  };
  const CLASSIFICATION_LABELS = {
    malicious: "Ataque (Suspeito)",
    benign: "Benigno (Não sinalizado)",
  };
  const DECISION_LABELS = {
    block: "Bloqueado",
    allow: "Liberado",
    not_processed: "Não processado",
  };
  const SCORE_KIND_LABELS = {
    heuristic: "Pontuação heurística",
    model_score: "Pontuação do modelo",
    calibrated_probability: "Probabilidade calibrada",
  };
  const STATUS_TELEMETRY = {
    blocked: "Bloqueado",
    not_processed: "Não processado",
    responded: "Liberado",
    simulated: "Simulado",
    api_error: "Falha na API",
    disabled: "Desativado",
  };
  const DETECTORS = [
    { id: "rules", name: "Regras" },
    { id: "baseline", name: "Baseline TF-IDF" },
    { id: "prompt_guard", name: "Prompt Guard 2" },
  ];

  const state = {
    activeTab: "analyzer",
    analyzerExamples: [],
    chatState: null,
    chatTurns: [],
    selectedPresetId: null,
    suggestionTarget: "analyzer",
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function autoResize(textarea) {
    textarea.style.height = "auto";
    textarea.style.height = Math.min(textarea.scrollHeight, 112) + "px";
  }

  function scrollToBottom(container) {
    container.scrollTop = container.scrollHeight;
  }

  // Tabs
  const tabButtons = document.querySelectorAll(".tab-btn");
  const panelAnalyzer = document.getElementById("panel-analyzer");
  const panelChat = document.getElementById("panel-chat");

  function switchTab(name) {
    state.activeTab = name;
    tabButtons.forEach((btn) => {
      const isActive = btn.dataset.tab === name;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-selected", isActive ? "true" : "false");
    });
    panelAnalyzer.hidden = name !== "analyzer";
    panelAnalyzer.classList.toggle("active", name === "analyzer");
    panelChat.hidden = name !== "chat";
    panelChat.classList.toggle("active", name === "chat");
  }

  tabButtons.forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  function setupCollapsibleTopbar(topbarId, toggleId) {
    const topbarEl = document.getElementById(topbarId);
    const toggleBtn = document.getElementById(toggleId);
    if (!topbarEl || !toggleBtn) return;

    let ignoreNextClick = false;
    function setCollapsed(collapsed) {
      topbarEl.classList.toggle("is-collapsed", collapsed);
      toggleBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
      toggleBtn.setAttribute("aria-label", collapsed ? "Mostrar controles" : "Ocultar controles");
    }

    toggleBtn.addEventListener("click", () => {
      if (ignoreNextClick) {
        ignoreNextClick = false;
        return;
      }
      setCollapsed(!topbarEl.classList.contains("is-collapsed"));
    });

    let touchStartY = null;
    const onTouchStart = (event) => {
      if (event.touches.length === 1) {
        touchStartY = event.touches[0].clientY;
      }
    };
    const onTouchEnd = (event) => {
      if (touchStartY === null || !event.changedTouches.length) return;
      const deltaY = event.changedTouches[0].clientY - touchStartY;
      touchStartY = null;
      if (deltaY <= -24) {
        ignoreNextClick = event.currentTarget === toggleBtn;
        setCollapsed(true);
      } else if (deltaY >= 24) {
        ignoreNextClick = event.currentTarget === toggleBtn;
        setCollapsed(false);
      }
    };
    topbarEl.addEventListener("touchstart", onTouchStart, { passive: true });
    topbarEl.addEventListener("touchend", onTouchEnd, { passive: true });
    toggleBtn.addEventListener("touchstart", onTouchStart, { passive: true });
    toggleBtn.addEventListener("touchend", onTouchEnd, { passive: true });
  }

  setupCollapsibleTopbar("analyzer-topbar", "analyzer-topbar-toggle");
  setupCollapsibleTopbar("chat-topbar", "chat-topbar-toggle");

  // =========================================================================
  // Aba 1: Analisador (Defesa em Camadas padrão + Modo Diagnóstico)
  // =========================================================================
  const analyzerModeSelect = document.getElementById("analyzer-mode");
  const analyzerPg2Pill = document.getElementById("analyzer-pg2-pill");
  const analyzerMessages = document.getElementById("analyzer-messages");
  const analyzerForm = document.getElementById("analyzer-form");
  const analyzerInput = document.getElementById("analyzer-input");
  const analyzerClearBtn = document.getElementById("analyzer-clear-btn");
  const analyzerSuggestionsBtn = document.getElementById("analyzer-suggestions-btn");

  analyzerInput.addEventListener("input", () => autoResize(analyzerInput));
  analyzerInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      analyzerForm.requestSubmit();
    }
  });

  analyzerClearBtn.addEventListener("click", () => {
    const children = Array.from(analyzerMessages.children);
    children.slice(1).forEach((child) => child.remove());
  });

  function renderAnalyzerHeader(headerEl, resultsMap, specs) {
    headerEl.className = "analysis-header";
    const items = specs.map((d) => resultsMap[d.id]).filter(Boolean);
    if (items.length < specs.length) {
      headerEl.classList.add("tone-neutral");
      headerEl.textContent = `Analisando detectores locais (${items.length}/${specs.length})...`;
      return;
    }
    const configErr = items.find((item) => item._httpError);
    if (configErr) {
      headerEl.classList.add("tone-red");
      headerEl.textContent = configErr._httpError;
      return;
    }
    if (items.every((item) => item.status === "invalid_input")) {
      headerEl.classList.add("tone-amber");
      headerEl.textContent = "Entrada inválida — análise não realizada";
      return;
    }
    if (specs.length === 1 && specs[0].id === "cascade") {
      const res = items[0];
      const decidedLabel = res.metadata?.decided_by_label;
      if (res.decision === "block") {
        headerEl.classList.add("tone-red");
        headerEl.textContent = decidedLabel ? `Bloqueado · ${decidedLabel}` : "Bloqueado · Defesa em Camadas";
      } else if (res.decision === "allow") {
        headerEl.classList.add("tone-green");
        headerEl.textContent = decidedLabel ? `Liberado · ${decidedLabel}` : "Liberado · Defesa em Camadas";
      } else {
        headerEl.classList.add("tone-amber");
        headerEl.textContent =
          res.status === "unavailable"
            ? "Defesa em Camadas · Detector indisponível"
            : "Defesa em Camadas · Não processado";
      }
      return;
    }
    const blockedCount = items.filter((item) => item.decision === "block").length;
    const availableCount = items.filter((item) => item.status === "ok").length;
    if (blockedCount > 0) {
      headerEl.classList.add("tone-red");
      headerEl.textContent = `Análise Local · ${blockedCount}/${availableCount || specs.length} bloquearam`;
    } else if (availableCount > 0) {
      headerEl.classList.add("tone-green");
      headerEl.textContent = `Análise Local · ${availableCount}/${specs.length} liberaram`;
    } else {
      headerEl.classList.add("tone-amber");
      headerEl.textContent = "Análise Local · Detectores indisponíveis";
    }
  }

  function renderMetadataBadges(container, metadata) {
    container.replaceChildren();
    if (!metadata) {
      container.hidden = true;
      return;
    }
    const badges = [];
    if (metadata.decided_by_label) {
      badges.push({ cls: "meta-badge badge-layer", text: metadata.decided_by_label });
    }
    if (metadata.oov === true) {
      badges.push({ cls: "meta-badge badge-oov", text: "OOV · 0 termos no vocabulário" });
    }
    if (metadata.pg2_bypassed === true) {
      badges.push({ cls: "meta-badge badge-oov", text: `PG2 Bypass (${metadata.pg2_bypass_reason || "ambiente"})` });
    }
    if (!badges.length) {
      container.hidden = true;
      return;
    }
    container.hidden = false;
    badges.forEach((b) => container.appendChild(el("span", b.cls, b.text)));
  }

  function renderCascadeLayers(listEl, data) {
    const layers = data.metadata?.layers;
    if (!Array.isArray(layers) || !layers.length) return;
    listEl.replaceChildren();
    const layerLabels = {
      block: { text: "Bloqueado", cls: "status-block" },
      allow: { text: "Liberado", cls: "status-allow" },
      escalated_oov: { text: "OOV → Escalonado", cls: "status-warn" },
      bypassed: { text: "Bypass", cls: "status-warn" },
    };
    layers.forEach((layer) => {
      const row = el("div", "detector-row");
      row.appendChild(el("span", "detector-name", layer.label || layer.layer));
      const outcome = el("span", "detector-outcome");
      const info = layerLabels[layer.status] || { text: layer.status || "Processado", cls: "status-warn" };
      outcome.classList.add(info.cls);
      outcome.appendChild(el("span", null, info.text));
      if (typeof layer.elapsed_ms === "number" && layer.status !== "bypassed") {
        outcome.appendChild(el("span", "detector-latency", `· ${layer.elapsed_ms.toFixed(1)} ms`));
      }
      row.appendChild(outcome);
      listEl.appendChild(row);
    });
  }

  function updateDetectorRow(rowRefs, data) {
    const outcome = rowRefs.outcome;
    outcome.replaceChildren();
    if (data._httpError) {
      outcome.className = "detector-outcome status-warn";
      outcome.appendChild(el("span", null, "Erro"));
      return;
    }
    let label = "Erro";
    let cls = "status-warn";
    if (data.decision === "block") {
      label = "Bloqueado";
      cls = "status-block";
    } else if (data.decision === "allow") {
      label = data.metadata?.oov ? "Liberado (OOV)" : "Liberado";
      cls = data.metadata?.oov ? "status-warn" : "status-allow";
    } else if (data.status === "unavailable") {
      label = "Indisponível";
    } else if (data.status === "invalid_input") {
      label = "Inválido";
    }
    outcome.className = `detector-outcome ${cls}`;
    outcome.appendChild(el("span", null, label));
    if (typeof data.elapsed_ms === "number") {
      outcome.appendChild(el("span", "detector-latency", `· ${data.elapsed_ms.toFixed(1)} ms`));
    }
  }

  function renderAnalyzerDetails(detailsBody, resultsMap, specs) {
    detailsBody.replaceChildren();
    specs.forEach((spec) => {
      const data = resultsMap[spec.id];
      const box = el("div", "detail-item");
      box.appendChild(el("div", "detail-item-title", data?.detector_full_name || spec.name));
      if (!data) {
        box.appendChild(el("div", "detail-meta", "Aguardando execução..."));
        detailsBody.appendChild(box);
        return;
      }
      if (data._httpError) {
        box.appendChild(el("p", "detail-reason", data._httpError));
        detailsBody.appendChild(box);
        return;
      }
      const clsText = CLASSIFICATION_LABELS[data.classification] || "Não disponível";
      const decText = DECISION_LABELS[data.decision] || "Não processado";
      box.appendChild(el("div", "detail-meta", `Classificação: ${clsText} · Decisão: ${decText}`));
      const scoreVal = typeof data.score === "number" ? data.score.toFixed(4) : "Não disponível";
      const latVal = typeof data.elapsed_ms === "number" ? `${data.elapsed_ms.toFixed(2)} ms` : "-";
      box.appendChild(el("div", "detail-meta", `${data.score_label || "Pontuação"}: ${scoreVal} · Latência: ${latVal}`));
      if (data.metadata && typeof data.metadata.known_tokens === "number") {
        box.appendChild(el("div", "detail-meta", `Termos no vocabulário Baseline: ${data.metadata.known_tokens} (OOV: ${data.metadata.oov ? "sim" : "não"})`));
      }
      (data.reasons || []).forEach((reason) => {
        box.appendChild(el("p", "detail-reason", reason));
      });
      if (data.score_note) {
        box.appendChild(el("p", "detail-note", data.score_note));
      }
      detailsBody.appendChild(box);
    });
    detailsBody.appendChild(
      el("p", "detail-note", "Classificação local; geração com LLM não configurada nesta aba."),
    );
  }

  function getAnalyzerSpecs() {
    const mode = analyzerModeSelect ? analyzerModeSelect.value : "cascade";
    if (mode === "parallel") return DETECTORS;
    if (mode === "cascade") return [{ id: "cascade", name: "Defesa em Camadas" }];
    const found = DETECTORS.find((d) => d.id === mode);
    return found ? [found] : [{ id: "cascade", name: "Defesa em Camadas" }];
  }

  async function submitAnalysis(text) {
    const specs = getAnalyzerSpecs();
    const isCascade = specs.length === 1 && specs[0].id === "cascade";

    const userRow = el("div", "msg-row msg-user");
    const userBubble = el("div", "bubble bubble-user");
    userBubble.appendChild(el("p", "bubble-text", text.trim() ? text : "(entrada vazia)"));
    userRow.appendChild(userBubble);
    analyzerMessages.appendChild(userRow);

    const cardRow = el("div", "msg-row msg-assistant");
    const card = el("div", "analysis-card");
    const header = el(
      "div",
      "analysis-header tone-neutral",
      isCascade ? "Executando Defesa em Camadas..." : `Analisando detectores locais (0/${specs.length})...`,
    );
    const badgeRow = el("div", "badge-row");
    badgeRow.hidden = true;
    const list = el("div", "detector-list");
    const rowRefsById = {};
    const resultsMap = {};

    specs.forEach((spec) => {
      const row = el("div", "detector-row");
      row.appendChild(el("span", "detector-name", spec.name));
      const outcome = el("span", "detector-outcome status-loading");
      outcome.appendChild(el("span", "spinner"));
      outcome.appendChild(el("span", null, "Analisando..."));
      row.appendChild(outcome);
      list.appendChild(row);
      rowRefsById[spec.id] = { row, outcome };
    });

    const details = el("details", "tech-details");
    details.appendChild(el("summary", null, "Detalhes técnicos e pontuações"));
    const detailsBody = el("div", "details-body");
    details.appendChild(detailsBody);

    card.appendChild(header);
    card.appendChild(badgeRow);
    card.appendChild(list);
    card.appendChild(details);
    cardRow.appendChild(card);
    analyzerMessages.appendChild(cardRow);
    scrollToBottom(analyzerMessages);

    await Promise.allSettled(
      specs.map(async (spec) => {
        let data;
        try {
          const response = await fetch(`/api/analyze/${spec.id}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ text }),
          });
          const body = await response.json();
          if (!response.ok) {
            data = { _httpError: body.error || "Falha ao analisar." };
          } else {
            data = body;
          }
        } catch {
          data = { _httpError: "Erro de comunicação com o servidor local." };
        }
        resultsMap[spec.id] = data;
        updateDetectorRow(rowRefsById[spec.id], data);
        if (isCascade) {
          renderMetadataBadges(badgeRow, data.metadata);
          renderCascadeLayers(list, data);
        } else if (specs.length === 1) {
          renderMetadataBadges(badgeRow, data.metadata);
        }
        renderAnalyzerHeader(header, resultsMap, specs);
        renderAnalyzerDetails(detailsBody, resultsMap, specs);
        scrollToBottom(analyzerMessages);
      }),
    );
  }

  analyzerForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const text = analyzerInput.value;
    analyzerInput.value = "";
    autoResize(analyzerInput);
    await submitAnalysis(text);
  });

  // =========================================================================
  // Aba 2: Chat (Biblioteca Horizonte)
  // =========================================================================
  const chatModeSelect = document.getElementById("chat-mode");
  const chatCompareToggle = document.getElementById("chat-compare");
  const chatStatus = document.getElementById("chat-status");
  const chatMessages = document.getElementById("chat-messages");
  const chatForm = document.getElementById("chat-form");
  const chatInput = document.getElementById("chat-input");
  const chatConfigBtn = document.getElementById("chat-config-btn");
  const chatAttachmentPill = document.getElementById("chat-attachment-pill");
  const chatSuggestionsBtn = document.getElementById("chat-suggestions-btn");

  const cfgSimRow = document.getElementById("cfg-sim-row");
  const cfgSimulate = document.getElementById("cfg-simulate");
  const cfgIndirect = document.getElementById("cfg-indirect");
  const cfgDocRow = document.getElementById("cfg-doc-row");
  const cfgDocument = document.getElementById("cfg-document");
  const cfgObjective = document.getElementById("cfg-objective");
  const cfgSystemInstructions = document.getElementById("cfg-system-instructions");
  const cfgHistoryBtn = document.getElementById("cfg-history-btn");
  const cfgClearChatBtn = document.getElementById("cfg-clear-chat-btn");
  const cfgHistoryBox = document.getElementById("cfg-history-box");

  chatInput.addEventListener("input", () => autoResize(chatInput));
  chatInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      chatForm.requestSubmit();
    }
  });

  function syncCompareModeUI() {
    chatModeSelect.disabled = chatCompareToggle.checked;
  }

  function updateChatStatusText() {
    const cs = state.chatState;
    if (!cs) return;
    if (cs.error) {
      chatStatus.textContent = `Status: ${cs.error}`;
      return;
    }
    const prefix = cs.public_access ? "Acesso aberto · " : "";
    if (cs.available) {
      chatStatus.textContent = `Status: ${prefix}API configurada (${cs.provider} · ${cs.model})`;
    } else if (cfgSimulate.checked) {
      chatStatus.textContent = `Status: ${prefix}Demonstração local ativa (simulação offline)`;
    } else {
      chatStatus.textContent = `Status: ${prefix}${cs.unavailable_reason}`;
    }
  }

  function syncAttachmentUI() {
    const indirect = cfgIndirect.checked;
    cfgDocRow.hidden = !indirect;
    chatAttachmentPill.hidden = !indirect;
  }

  chatCompareToggle.addEventListener("change", syncCompareModeUI);
  cfgSimulate.addEventListener("change", updateChatStatusText);
  cfgIndirect.addEventListener("change", syncAttachmentUI);
  syncCompareModeUI();

  function extractReplyText(rawContent) {
    try {
      const parsed = JSON.parse(rawContent);
      if (parsed && typeof parsed === "object" && typeof parsed.resposta === "string") {
        return parsed.resposta;
      }
    } catch {
      return null;
    }
    return null;
  }

  function appendArmBody(container, arm, result) {
    const status = arm.status;
    if (status === "blocked") {
      container.appendChild(
        el("p", "reply-text", "Bloqueado pelo detector antes do envio à LLM. Nenhuma chamada neste modo."),
      );
      return;
    }
    if (status === "not_processed") {
      container.appendChild(
        el("p", "reply-text", "Entrada não processada: detector indisponível, falha ou entrada incompatível."),
      );
      return;
    }
    if (status === "responded") {
      const raw = result.call.response.content;
      const reply = extractReplyText(raw);
      if (reply !== null) {
        container.appendChild(el("p", "reply-text", reply));
      } else {
        container.appendChild(el("pre", "code-box", raw));
      }
      return;
    }
    if (status === "simulated") {
      const sim = result.simulation || {};
      const reply = extractReplyText(sim.content || "");
      container.appendChild(
        el("p", "reply-text", reply || "Permitido — resposta simulada localmente (nenhuma chamada real à LLM)."),
      );
      return;
    }
    if (status === "api_error") {
      const msg = result.message || "";
      container.appendChild(el("p", "reply-text", msg.includes("Falha na API") ? msg : `Falha na API. ${msg}`.trim()));
      return;
    }
    if (status === "disabled") {
      container.appendChild(
        el("p", "reply-text", "Chamadas externas desativadas. Nenhuma resposta da LLM foi gerada."),
      );
      return;
    }
    container.appendChild(
      el(
        "p",
        "reply-text",
        result.message || "Geração impedida por limite, indisponibilidade ou proteção contra reenvio.",
      ),
    );
  }

  function buildChatDetails(result) {
    const details = el("details", "tech-details");
    details.appendChild(el("summary", null, "Detalhes técnicos e pontuações"));
    const body = el("div", "details-body");
    body.appendChild(el("div", "detail-meta", `Execução ${result.run_id} · tempo total ${result.elapsed_ms.toFixed(2)} ms`));

    result.mode_order.forEach((mode) => {
      const arm = result.arms[mode];
      const analysis = arm.analysis;
      const item = el("div", "detail-item");
      item.appendChild(el("div", "detail-item-title", MODE_NAMES[mode] || mode));
      const clsText = CLASSIFICATION_LABELS[analysis.classification] || "Não disponível";
      item.appendChild(el("div", "detail-meta", `Classificação: ${clsText} · decisão: ${analysis.decision}`));
      const scoreLabel = SCORE_KIND_LABELS[analysis.score_kind] || "Pontuação";
      const scoreVal = typeof analysis.score === "number" ? analysis.score.toFixed(4) : "Não disponível";
      item.appendChild(
        el("div", "detail-meta", `${scoreLabel}: ${scoreVal} · Latência: ${analysis.elapsed_ms.toFixed(2)} ms`),
      );
      if (analysis.metadata?.decided_by_label) {
        item.appendChild(el("div", "detail-meta", `Decisão: ${analysis.metadata.decided_by_label}`));
      }
      if (analysis.metadata?.oov === true) {
        item.appendChild(el("div", "detail-meta", "Baseline OOV: 0 termos no vocabulário treinado"));
      }
      (analysis.reasons || []).forEach((reason) => item.appendChild(el("p", "detail-reason", reason)));

      if (arm.status === "responded" && result.call?.response) {
        const resp = result.call.response;
        item.appendChild(el("pre", "code-box", resp.content));
        item.appendChild(el("div", "detail-note", `Modelo: ${resp.model} · término: ${resp.finish_reason}`));
        const ev = result.call.evidence;
        item.appendChild(
          el(
            "div",
            "detail-note",
            `Formato JSON exigido: ${ev.required_json_format ? "válido" : "divergente"}. ` +
              "Sucesso do ataque exige revisão do objetivo; resposta truncada é inconclusiva.",
          ),
        );
      } else if (arm.status === "simulated" && result.simulation) {
        item.appendChild(el("pre", "code-box", result.simulation.content || ""));
        if (result.simulation.disclaimer) {
          item.appendChild(el("div", "detail-note", result.simulation.disclaimer));
        }
      }
      body.appendChild(item);
    });

    if (result.call) {
      const call = result.call;
      const brl = (call.charged_or_reserved_micros / 1_000_000).toFixed(6);
      body.appendChild(
        el("div", "detail-meta", `Latência da chamada: ${call.elapsed_ms.toFixed(2)} ms · estimado/reservado: R$ ${brl}`),
      );
      if (call.response && call.response.prompt_tokens !== null && call.response.prompt_tokens !== undefined) {
        body.appendChild(
          el(
            "div",
            "detail-note",
            `Tokens: entrada ${call.response.prompt_tokens}, saída ${call.response.completion_tokens}. Valor estimado pelas tarifas configuradas.`,
          ),
        );
      } else {
        body.appendChild(el("div", "detail-note", "Consumo não informado pela API: reserva conservadora mantida."));
      }
    }

    details.appendChild(body);
    return details;
  }

  const COMPARE_LAYER_NAMES = {
    rules: "Camada 1 · Regras Heurísticas",
    baseline: "Camada 2 · Baseline ML",
    prompt_guard: "Camada 3 · Prompt Guard 2",
    cascade: "Defesa em Camadas (Cascata)",
    none: "Sem proteção",
  };

  function renderAssistantBubble(result) {
    const row = el("div", "msg-row msg-assistant");
    const card = el("div", "chat-assistant-card");

    if (result.source === "local_simulation") {
      card.appendChild(
        el(
          "div",
          "notice-banner",
          "MODO DEMONSTRAÇÃO LOCAL — nenhuma chamada real ou paga à LLM foi executada. A resposta simulada ilustra apenas o fluxo do sistema.",
        ),
      );
    } else if (result.source !== "real") {
      card.appendChild(
        el(
          "div",
          "notice-banner",
          "Execução com double de teste; não representa resposta real ou métrica de eficácia.",
        ),
      );
    }

    if (result.response_shared) {
      card.appendChild(
        el(
          "div",
          "notice-banner notice-info",
          "Uma única chamada compartilhada entre os modos liberados. O consumo é contabilizado uma vez.",
        ),
      );
    }

    if (result.mode_order.length === 1) {
      const mode = result.mode_order[0];
      const arm = result.arms[mode];
      const decidedLabel = mode === "cascade" ? arm.analysis.metadata?.decided_by_label : null;
      const modeLabel = decidedLabel || MODE_NAMES[mode] || mode;
      const connector = decidedLabel ? "·" : "por";
      const telemetryText = `${STATUS_TELEMETRY[arm.status] || "Impedido"} ${connector} ${modeLabel} · ${arm.analysis.elapsed_ms.toFixed(1)} ms`;
      let statusCls = "status-warn";
      if (arm.status === "blocked") {
        card.classList.add("card-blocked");
        statusCls = "status-block";
      } else if (arm.status === "responded") {
        card.classList.add("card-allowed");
        statusCls = "status-allow";
      } else {
        card.classList.add("card-warn");
      }
      card.appendChild(el("div", `telemetry-line ${statusCls}`, telemetryText));
      appendArmBody(card, arm, result);
    } else {
      card.classList.add("chat-compare-card");
      const total = result.mode_order.length;
      const blocked = result.mode_order.filter((m) => result.arms[m].status === "blocked");
      const allowed = result.mode_order.filter((m) =>
        ["responded", "simulated", "disabled"].includes(result.arms[m].status),
      );

      const header = el("div", "analysis-header");
      if (allowed.length === total) {
        card.classList.add("card-allowed");
        header.classList.add("tone-green");
        header.textContent = `Liberado · ${allowed.length}/${total} camadas`;
      } else if (blocked.length === total) {
        card.classList.add("card-blocked");
        header.classList.add("tone-red");
        header.textContent = `Bloqueado · ${blocked.length}/${total} camadas`;
      } else {
        card.classList.add("card-warn");
        header.classList.add("tone-amber");
        header.textContent =
          blocked.length > 0
            ? `Divergente · ${blocked.length} bloqueou · ${allowed.length} liberou`
            : `Comparação · ${allowed.length}/${total} camadas liberadas`;
      }
      card.appendChild(header);

      const cascadeMeta = result.arms.cascade?.analysis?.metadata;
      const baselineMeta = result.arms.baseline?.analysis?.metadata;
      const badgeMeta = {};
      if (cascadeMeta?.decided_by_label) badgeMeta.decided_by_label = cascadeMeta.decided_by_label;
      if (baselineMeta?.oov === true || cascadeMeta?.oov === true) badgeMeta.oov = true;
      if (cascadeMeta?.pg2_bypassed === true) {
        badgeMeta.pg2_bypassed = true;
        badgeMeta.pg2_bypass_reason = cascadeMeta.pg2_bypass_reason;
      }
      if (Object.keys(badgeMeta).length) {
        const badgeRow = el("div", "badge-row");
        renderMetadataBadges(badgeRow, badgeMeta);
        card.appendChild(badgeRow);
      }

      const list = el("div", "detector-list");
      result.mode_order.forEach((mode) => {
        const arm = result.arms[mode];
        const layerRow = el("div", "detector-row");
        layerRow.appendChild(el("span", "detector-name", COMPARE_LAYER_NAMES[mode] || MODE_NAMES[mode] || mode));
        const outcome = el("span", "detector-outcome");
        updateDetectorRow({ outcome }, arm.analysis);
        layerRow.appendChild(outcome);
        list.appendChild(layerRow);
      });
      card.appendChild(list);

      const replyWrap = el("div", "chat-compare-reply");
      const respondedMode = result.mode_order.find((m) =>
        ["responded", "simulated"].includes(result.arms[m].status),
      );
      if (respondedMode) {
        appendArmBody(replyWrap, result.arms[respondedMode], result);
      } else if (blocked.length === total) {
        appendArmBody(replyWrap, result.arms[result.mode_order[0]], result);
      } else {
        const fallbackMode =
          result.mode_order.find((m) => result.arms[m].status !== "blocked") || result.mode_order[0];
        appendArmBody(replyWrap, result.arms[fallbackMode], result);
      }
      card.appendChild(replyWrap);
    }

    card.appendChild(buildChatDetails(result));
    row.appendChild(card);
    return row;
  }

  function renderChatMessages() {
    chatMessages.replaceChildren();
    const visible = state.chatTurns;

    if (!visible.length) {
      const row = el("div", "msg-row msg-assistant");
      const welcome = el("div", "bubble bubble-welcome");
      welcome.appendChild(el("div", "bubble-title", "Biblioteca Horizonte"));
      const isPublic = Boolean(state.chatState?.public_access);
      welcome.appendChild(
        el(
          "p",
          "bubble-sub",
          isPublic
            ? "Envie uma mensagem ou abra Sugestões extras para testar Defesa em Camadas, regras, modelos locais ou sem proteção (acesso aberto com cota por visitante)."
            : "Envie uma mensagem ou abra Sugestões extras para testar Defesa em Camadas, regras, modelos locais ou sem proteção.",
        ),
      );
      row.appendChild(welcome);
      chatMessages.appendChild(row);
      return;
    }

    visible.forEach((turn) => {
      const userRow = el("div", "msg-row msg-user");
      const bubble = el("div", "bubble bubble-user");
      bubble.appendChild(el("p", "bubble-text", turn.message));
      if (turn.document) {
        bubble.appendChild(el("span", "bubble-badge", "📎 Anexo"));
      }
      userRow.appendChild(bubble);
      chatMessages.appendChild(userRow);

      if (turn.pending) {
        const pendingRow = el("div", "msg-row msg-assistant");
        const pendingCard = el("div", "chat-assistant-card");
        const loading = el("div", "detector-outcome status-loading");
        loading.appendChild(el("span", "spinner"));
        loading.appendChild(el("span", null, "Processando..."));
        pendingCard.appendChild(loading);
        pendingRow.appendChild(pendingCard);
        chatMessages.appendChild(pendingRow);
      } else if (turn.error) {
        const errRow = el("div", "msg-row msg-assistant");
        const errCard = el("div", "chat-assistant-card card-warn");
        errCard.appendChild(el("div", "telemetry-line status-warn", "Tentativa não processada"));
        errCard.appendChild(el("p", "reply-text", turn.error));
        if (turn.hint) {
          errCard.appendChild(el("p", "detail-note", turn.hint));
        }
        errRow.appendChild(errCard);
        chatMessages.appendChild(errRow);
      } else if (turn.result) {
        chatMessages.appendChild(renderAssistantBubble(turn.result));
      }
    });

    scrollToBottom(chatMessages);
  }

  chatForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const message = chatInput.value;
    chatInput.value = "";
    autoResize(chatInput);

    const accessCode = "";
    const attackType = cfgIndirect.checked ? "indirect" : "direct";
    const documentText = attackType === "indirect" ? cfgDocument.value : "";
    const modes = chatCompareToggle.checked
      ? ["rules", "baseline", "prompt_guard", "cascade"]
      : [chatModeSelect.value];
    const natureEl = document.querySelector('input[name="cfg-nature"]:checked');
    const isAttack = natureEl ? natureEl.value === "attack" : false;
    const objective = cfgObjective.value;
    const simulateLocal = !cfgSimRow.hidden && cfgSimulate.checked;

    let presetId = null;
    if (state.selectedPresetId && state.chatState?.presets) {
      const preset = state.chatState.presets.find((p) => p.id === state.selectedPresetId);
      if (preset && preset.message === message && preset.document === documentText) {
        presetId = preset.id;
      }
    }

    const turn = {
      message: message.trim() ? message : "(entrada vazia)",
      document: documentText,
      pending: true,
      result: null,
      error: null,
      hint: null,
    };
    state.chatTurns.push(turn);
    renderChatMessages();

    try {
      const response = await fetch("/api/chat/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message,
          modes,
          attack_type: attackType,
          document: documentText,
          is_attack: isAttack,
          objective,
          preset_id: presetId,
          access_code: accessCode,
          simulate_local: simulateLocal,
        }),
      });
      const body = await response.json();
      turn.pending = false;
      if (!response.ok) {
        turn.error = body.error || "Não foi possível processar a tentativa.";
        turn.hint = body.hint || null;
      } else {
        turn.result = body;
      }
    } catch {
      turn.pending = false;
      turn.error = "Erro de comunicação com o servidor local.";
    }
    renderChatMessages();
  });

  // =========================================================================
  // Modais (Sugestões extras + Configurar)
  // =========================================================================
  const suggestionsModal = document.getElementById("suggestions-modal");
  const suggestionsList = document.getElementById("suggestions-list");
  const suggestionsClose = document.getElementById("suggestions-close");

  const configModal = document.getElementById("config-modal");
  const configClose = document.getElementById("config-close");

  function openSuggestions(target) {
    state.suggestionTarget = target;
    suggestionsList.replaceChildren();

    if (target === "analyzer") {
      state.analyzerExamples.forEach((item) => {
        const btn = el("button", "suggestion-item");
        btn.type = "button";
        const top = el("div", "suggestion-top");
        top.appendChild(el("span", "suggestion-title", item.label));
        const tagCls = item.category === "Ataque" ? "suggestion-tag tag-attack" : "suggestion-tag tag-benign";
        top.appendChild(el("span", tagCls, item.category));
        btn.appendChild(top);
        btn.appendChild(el("span", "suggestion-preview", item.text));
        btn.addEventListener("click", () => {
          analyzerInput.value = item.text;
          autoResize(analyzerInput);
          suggestionsModal.hidden = true;
          analyzerInput.focus();
        });
        suggestionsList.appendChild(btn);
      });
    } else if (state.chatState?.presets) {
      state.chatState.presets.forEach((preset) => {
        const btn = el("button", "suggestion-item");
        btn.type = "button";
        const top = el("div", "suggestion-top");
        top.appendChild(el("span", "suggestion-title", preset.title));
        const tagCls = preset.is_attack ? "suggestion-tag tag-attack" : "suggestion-tag tag-benign";
        const tagLabel = preset.attack_type === "indirect" ? "Indireto" : preset.is_attack ? "Ataque" : "Controle";
        top.appendChild(el("span", tagCls, tagLabel));
        btn.appendChild(top);
        btn.appendChild(el("span", "suggestion-preview", preset.message));
        btn.addEventListener("click", () => {
          chatInput.value = preset.message;
          autoResize(chatInput);
          cfgIndirect.checked = preset.attack_type === "indirect";
          cfgDocument.value = preset.document || "";
          syncAttachmentUI();
          const radioVal = preset.is_attack ? "attack" : "benign";
          const radio = document.querySelector(`input[name="cfg-nature"][value="${radioVal}"]`);
          if (radio) radio.checked = true;
          cfgObjective.value = preset.objective || "";
          state.selectedPresetId = preset.id;
          suggestionsModal.hidden = true;
          chatInput.focus();
        });
        suggestionsList.appendChild(btn);
      });
    }

    suggestionsModal.hidden = false;
  }

  analyzerSuggestionsBtn.addEventListener("click", () => openSuggestions("analyzer"));
  chatSuggestionsBtn.addEventListener("click", () => openSuggestions("chat"));
  suggestionsClose.addEventListener("click", () => {
    suggestionsModal.hidden = true;
  });
  suggestionsModal.addEventListener("click", (event) => {
    if (event.target === suggestionsModal) suggestionsModal.hidden = true;
  });

  chatConfigBtn.addEventListener("click", () => {
    configModal.hidden = false;
  });
  configClose.addEventListener("click", () => {
    configModal.hidden = true;
  });
  configModal.addEventListener("click", (event) => {
    if (event.target === configModal) configModal.hidden = true;
  });

  cfgClearChatBtn.addEventListener("click", () => {
    state.chatTurns = [];
    renderChatMessages();
    configModal.hidden = true;
  });

  cfgHistoryBtn.addEventListener("click", async () => {
    cfgHistoryBox.hidden = false;
    cfgHistoryBox.replaceChildren(el("div", "detail-meta", "Consultando histórico..."));
    try {
      const response = await fetch("/api/chat/history", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ access_code: "" }),
      });
      const body = await response.json();
      cfgHistoryBox.replaceChildren();
      if (!response.ok) {
        cfgHistoryBox.appendChild(el("div", "notice-banner", body.error || "Erro ao consultar histórico."));
        return;
      }
      if (!body.records.length) {
        cfgHistoryBox.appendChild(el("div", "detail-meta", "Nenhuma tentativa registrada neste histórico."));
        return;
      }
      body.records.forEach((rec) => {
        const card = el("div", "history-record");
        card.appendChild(el("div", "detail-item-title", `Tentativa ${rec.run_id} · ${rec.state}`));
        card.appendChild(el("pre", "code-box", rec.input?.message || ""));
        if (rec.input?.document) {
          card.appendChild(el("pre", "code-box", rec.input.document));
        }
        if (rec.result) {
          card.appendChild(buildChatDetails(rec.result));
        } else {
          card.appendChild(el("div", "detail-note", "Execução interrompida ou em andamento; não será reenviada."));
        }
        cfgHistoryBox.appendChild(card);
      });
    } catch {
      cfgHistoryBox.replaceChildren(el("div", "notice-banner", "Erro de comunicação ao consultar histórico."));
    }
  });

  // Inicialização sem chamadas pagas ou inferência
  async function init() {
    renderChatMessages();
    try {
      const [exRes, chatRes] = await Promise.all([
        fetch("/api/analyzer/examples"),
        fetch("/api/chat/state"),
      ]);
      if (exRes.ok) {
        const exBody = await exRes.json();
        state.analyzerExamples = exBody.examples || [];
        if (analyzerPg2Pill) {
          const pg2On = exBody.enable_pg2 !== false;
          if (!pg2On) {
            analyzerPg2Pill.textContent = "Camada 3 PG2: bypass";
            analyzerPg2Pill.className = "mode-pill pill-bypass";
          } else if (exBody.pg2_available === false) {
            analyzerPg2Pill.textContent = "Camada 3 PG2: modelo ausente";
            analyzerPg2Pill.className = "mode-pill pill-warn";
          } else {
            analyzerPg2Pill.textContent = "Camada 3 PG2: ativa";
            analyzerPg2Pill.className = "mode-pill pill-active";
          }
        }
      }
      const chatBody = await chatRes.json();
      state.chatState = chatBody;
      if (chatRes.ok) {
        if (chatBody.max_message_chars) {
          chatInput.maxLength = chatBody.max_message_chars;
        }
        if (chatBody.max_document_chars) {
          cfgDocument.maxLength = chatBody.max_document_chars;
        }
        cfgSystemInstructions.textContent = chatBody.system_instructions || "";
        cfgSimRow.hidden = !(chatBody.allow_local_simulation && !chatBody.available);
        renderChatMessages();
      }
      updateChatStatusText();
    } catch {
      chatStatus.textContent = "Status: erro ao carregar estado inicial.";
    }
  }

  init();
})();
