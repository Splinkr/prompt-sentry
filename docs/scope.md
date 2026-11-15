# Escopo da PoC

## Contexto e objetivo

Projeto da disciplina SIN 323 — Inteligência Artificial, UFV, com apresentação
prevista para 04/12/2026. Comparar alternativas de identificação de possíveis
ataques de prompt injection antes do encaminhamento de conteúdo a uma LLM.

O público principal é composto por estudantes, docentes e avaliadores. O ambiente
de referência é Windows, Ryzen 7 2700X e 16 GB de RAM, com execução em CPU.
A RX 580 não é necessária. Priorizar simplicidade e reprodutibilidade.

## Primeira entrega

- Ambiente isolado, estrutura modular e dependências básicas fixadas.
- Interface Streamlit local com três modos e explicações de indisponibilidade.
- Regras reais ilustrativas em português e inglês e decisão centralizada.
- Contratos tipados para pontuações, classificação, decisão, estado e latência.
- Adaptadores locais de baseline/Prompt Guard, contrato de LLM e CLIs preparadas.
- Testes automatizados, documentação em português e Git exclusivamente local.

Critérios de conclusão: testes de regras/pipeline/interface aprovados, ambiente
consistente e servidor iniciando em localhost. Componentes ausentes devem ser
explícitos, sem resultados fictícios. Revisão visual manual permanece recomendada
quando a automação de navegador não estiver disponível.

## Fases 2A e 2B

A Fase 2A implementou aquisição explícita pela CLI, auditoria e exportação de
NeurAlchemy/core com SHA, preservação literal e quarentena rastreável. A Fase 2B
reutilizou 6.274 registros preparados, verificou integridade e treinou seis
Pipelines TF-IDF + Logistic Regression exclusivamente em train. Validation
selecionou configuração e limiar; test recebeu uma única avaliação final.
O baseline real funciona na interface com seu limiar persistido. Os resultados
e limitações estão em [evaluation_plan.md](evaluation_plan.md).

## Fase 3A

A Fase 3A adiciona aquisição oficial e inferência real de Prompt Guard 2 86M,
com pesos fixos em CPU e somente seleção de limiar em validation. Registra limites
de contexto, cobertura e comparação de regras/baseline/Prompt Guard nos IDs comuns,
reutilizando as previsões do baseline. Não inclui fine-tuning ou integração com LLM.

## Evolução prevista e exclusões

Etapas futuras incluem generalização para português e fontes independentes e
possível fine-tuning. Uma integração com LLM poderá permitir
experimentos de sucesso de ataques, com protocolo definido e chamadas autorizadas.

A Fase 2B não inclui fine-tuning, instalação de Transformers, download de pesos
Prompt Guard, chamadas reais a LLMs, publicação no GitHub, hospedagem pública,
autenticação, banco de dados ou infraestrutura distribuída. Dataset, modelo e
relatórios completos permanecem locais, fora do Git; somente código, testes,
documentação e um resumo pequeno dos resultados são versionados.

## Limitações

As regras cobrem poucos padrões, podem falhar diante de reformulação/ofuscação e
podem sinalizar citações benignas. Classificação de texto isolado não reproduz
todo o contexto de uma aplicação com documentos, ferramentas e hierarquia de
instruções. A PoC não fornece garantias de segurança de produção.

Pontuações heurísticas não são probabilidades. Saídas de modelos exigem avaliação
de eficácia e calibração próprias. Casos sintéticos de testes de software não
substituem experimentos representativos e não constituem métricas de detecção.
