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
- Interface web local (Starlette + Uvicorn) com modos de proteção e explicações de indisponibilidade.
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

## Fase 3B

Laboratório local integrado na aba **Chat** para a Biblioteca Horizonte fictícia, com cinco
ataques demonstrativos e dois controles, entradas diretas e documentos indiretos.
Compara dois filtros sobre o mesmo conteúdo; quando ambos liberam, compartilha
uma resposta real. A camada de API Chat Completions é configurável, permanece
desativada e não fixa provedor/modelo. Nesta entrega a API foi validada somente
com doubles, sem chamada real ou paga, contratação, fine-tuning ou deploy.

Inclui códigos individuais, cotas em SQLite compartilhado no mesmo host,
concorrência, orçamento estimado, registros locais, revisão e estrutura futura de
ASR. Não representa solução de identidade ou segurança para exposição pública.
Ativação futura requer autorização, perfil compatível e condições de cobrança
adequadas; os limites internos não garantem teto financeiro.

## Fase 4 — Defesa em Camadas, Interface Mobile-First e Deploy Railway

Consolida a arquitetura **Defesa em Camadas (`CascadeDetector`)** (Regras →
Baseline TF-IDF com mitigação OOV → Prompt Guard 2 86M com *graceful
degradation*), migra a interface para **Starlette + Uvicorn** com layout
mobile-first (`Analisador` e `Chat`), adiciona simulação local offline e modo
público por IP com cotas SQLite WAL, e empacota o serviço em **Docker Linux
AMD64 CPU-only** (`requirements-prod-linux-amd64.txt`) pronto para execução local
e publicação no **Railway** ([deployment_railway.md](deployment_railway.md)).

## Evolução prevista e exclusões

Etapas futuras incluem generalização para português e fontes independentes e
possível fine-tuning. Experimentos reais contra LLM poderão usar o laboratório
preparado, após escolha/autorização de provedor e chamadas, sem reutilizar test
dos detectores para novos ajustes.

Historicamente, a Fase 2B não incluiu fine-tuning, instalação de Transformers, download de pesos
Prompt Guard, chamadas reais a LLMs, publicação no GitHub, hospedagem pública,
autenticação, banco de dados ou infraestrutura distribuída. A Fase 3B acrescenta
códigos de acesso e SQLite local, sem infraestrutura distribuída. Dataset, modelo e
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
