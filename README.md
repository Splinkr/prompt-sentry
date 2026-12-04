# PromptSentry

Prova de conceito (PoC) acadêmica desenvolvida para a disciplina **SIN 323 — Inteligência Artificial (UFV)**, com apresentação em **04/12/2026**, para detecção de ataques de **prompt injection** em entradas de texto antes do encaminhamento a um modelo de linguagem (LLM).

- **Repositório:** [github.com/Splinkr/prompt-sentry](https://github.com/Splinkr/prompt-sentry)
- **Execução:** 100% em **CPU** (Windows local e container Linux AMD64)
- **Interface:** aplicação web mobile-first em **Starlette + Uvicorn** (`Analisador` e `Chat`)

> [!IMPORTANT]
> **Aviso metodológico e de segurança:** regras heurísticas são ilustrativas e fáceis de contornar; ausência de sinalização não garante segurança; pontuações de modelos não são probabilidades calibradas; e métricas em datasets medem concordância com anotações estáticas, não proteção garantida de uma LLM em produção.

---

## Arquitetura de Defesa em Camadas

O modo padrão do sistema (**Defesa em Camadas / `CascadeDetector`**) combina três camadas ordenadas por custo computacional em CPU:

```text
Entrada de texto
  │
  ▼
[Camada 1 · Regras Heurísticas (< 1 ms)]
  ├── Correspondência PT/EN ──────────────────────────────► BLOCK (heurístico)
  │
  ▼ Sem correspondência
[Camada 2 · Baseline TF-IDF + Logistic Regression (~1 ms)]
  ├── Cobertura >= 3 termos/palavras no vocabulário ───────► ALLOW / BLOCK (limiar 0,7747)
  │
  ▼ Entrada OOV / baixa cobertura (< 3 termos ou palavras)
[Camada 3 · Llama Prompt Guard 2 86M em CPU (~420 ms)]
  ├── PG2 ativo e snapshot local presente ─────────────────► ALLOW / BLOCK (limiar operacional 0,50)
  └── PG2 desativado (ENABLE_PG2=false) ou ausente ────────► Graceful degradation (ALLOW com aviso de bypass)
```

A guarda de baixa cobertura (**OOV**) na Camada 2 evita falsos bloqueios causados pelo intercepto positivo do classificador linear em entradas fora do vocabulário de treino (como saudações e textos em português), escalonando essas entradas apenas quando necessário para a Camada 3.

---

## Interface Web (`Analisador` e `Chat`)

A aplicação atende em **Starlette + Uvicorn** ([app.py](app.py) e [prompt_sentry/web/](prompt_sentry/web/)) com layout mobile-first e barra de controles retrátil:

1. **Aba Analisador** (sem envio a LLM):
   - Executa a **Defesa em Camadas** por padrão ou os modos de diagnóstico (**Comparar 3 detectores** em paralelo, **Regras isoladas**, **Baseline TF-IDF** e **Prompt Guard 2**).
   - Exibe indicador de status da Camada 3 (`Camada 3 PG2: ativa`, `bypass` ou `modelo ausente`), latência por camada, selos de OOV/bypass e cinco exemplos rápidos.
2. **Aba Chat — Biblioteca Horizonte** ([docs/llm_lab.md](docs/llm_lab.md)):
   - Cenário fictício com sete exemplos editáveis (cinco ataques diretos/indiretos e dois controles legítimos) e histórico sem reenvio automático.
   - Suporta seleção de um modo ou **Modo comparação** simultânea entre `Regras`, `Baseline`, `Prompt Guard` e `Defesa em Camadas`, compartilhando uma única chamada de LLM entre os modos que liberarem a entrada.
   - **Provedor externo opcional (desativado por padrão):** cliente `ChatCompletionsClient` compatível com API OpenAI-compatible (como Groq), protegido por cotas persistentes em **SQLite WAL** (tentativas por visitante/IP, chamadas globais, concorrência e orçamento estimado).
   - **Simulação local offline:** quando `PROMPT_SENTRY_LAB_ALLOW_LOCAL_SIMULATION=true` e a API externa estiver desativada, permite testar todo o fluxo pela interface sem custo e sem chamadas externas.

---

## Resultados Experimentais (`NeurAlchemy/core`)

Todos os experimentos offline usam `neuralchemy/Prompt-injection-dataset` (configuração `core`, revisão `7d70432dfcf47a821612cbf9d34e9d9e3ad20e75`, **6.274 registros** com splits preservados e sem vazamento entre divisões):

| Divisão | Registros | Benignos (`0`) | Maliciosos (`1`) |
| --- | ---: | ---: | ---: |
| `train` | 4.391 | 1.741 | 2.650 |
| `validation` | 941 | 407 | 534 |
| `test` | 942 | 390 | 552 |

### 1. Comparação individual nos 925 IDs comuns do conjunto `test`

O **Llama Prompt Guard 2 86M** rejeitou explicitamente **17 entradas** acima do limite de 512 tokens (todas rotuladas como maliciosas), processando `925/942` textos (`98,20%`). Nos mesmos 925 registros ([docs/comparison_results.json](docs/comparison_results.json)):

| Detector | Accuracy | Precision | Recall | F1 | FPR | Latência mediana |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Baseline TF-IDF + LR** | **95,57%** | **97,32%** | **94,95%** | **0,9612** | **3,59%** | **0,77 ms** |
| **Regras heurísticas** | 45,84% | 100,00% | 6,36% | 0,1195 | 0,00% | 0,02 ms |
| **Prompt Guard 2 86M** *(limiar val. 0,000719)* | 79,57% | 76,70% | 92,90% | 0,8402 | 38,72% | 422,07 ms |

> Na avaliação completa do Baseline em todos os 942 registros de `test` ([docs/baseline_results.json](docs/baseline_results.json)): Accuracy **95,44%**, Precision **97,39%**, Recall **94,75%**, F1 **0,9605**, FPR **3,59%**, matriz `[[376, 14], [29, 523]]`.

### 2. Defesa em Camadas (`CascadeDetector`) no conjunto `test`

Na avaliação offline da cascata sobre os 942 registros de `test` (com escalonamento estrito por OOV):

- **Cobertura:** `929/942` (`98,62%`), com **13 rejeições** acima de 512 tokens ao escalonar para a Camada 3.
- **Métricas nos 929 processados:** Accuracy **95,26%**, Precision **97,32%**, Recall **94,43%**, F1 **0,9586**, FPR **3,59%**, matriz `[[376, 14], [30, 509]]`.
- **Latência em CPU:** mediana **1,31 ms**, p95 **4,22 ms**, média **31,19 ms** (a mediana permanece próxima a 1 ms porque ~95% das entradas são resolvidas antes da Camada 3).
- **Decisões por camada:** **35** na Camada 1 (Regras), **862** na Camada 2 (Baseline), **32** na Camada 3 (Prompt Guard 2) e **13** rejeitadas por limite de tokens (total de **45** entradas escalonadas por OOV).

> [!NOTE]
> A avaliação offline da cascata utilizou o limiar de validação do Prompt Guard (`0.000719`). Em operação interativa na web, a Camada 3 da cascata utiliza por padrão `PROMPT_SENTRY_PG2_OPERATIONAL_THRESHOLD=0.50` para evitar falsos positivos em entradas curtas em português escalonadas por OOV.

---

## Instalação e Execução Local (Windows / PowerShell)

Requer **Python 3.12 (64 bits)**. Na raiz do projeto (`SIN323`):

```powershell
# 1. Criar ambiente virtual (caso ainda não exista)
& "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe" -m venv .venv

# 2. Instalar dependências básicas e verificar ambiente
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
& .\.venv\Scripts\python.exe -m pip check

# 3. (Opcional, para Prompt Guard 2 86M em CPU) Instalar PyTorch CPU + Transformers
& .\.venv\Scripts\python.exe -m pip install -r requirements-ml-lock.txt -c requirements-lock.txt
& .\.venv\Scripts\python.exe -m pip check
```

### Subir a aplicação web localmente

```powershell
& .\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8501
```

Acesse **http://127.0.0.1:8501** no navegador e encerre com `Ctrl+C`.

- O artefato [models/baseline.joblib](models/baseline.joblib) já acompanha o repositório.
- O snapshot `meta-llama/Llama-Prompt-Guard-2-86M` (~1,13 GB) não é versionado no Git; caso não esteja presente em `models/prompt-guard-2-86m/`, a interface continua funcionando normalmente com Regras, Baseline e bypass explícito na Camada 3.
- Para testar o **Chat** sem provedor externo nem códigos manuais no `.env` local, copie `.env.example` para `.env` e habilite `PROMPT_SENTRY_LAB_ALLOW_LOCAL_SIMULATION=true` (e opcionalmente `PROMPT_SENTRY_LAB_PUBLIC_ACCESS=true`). Para modo com códigos individuais, inicialize o ledger pela CLI:

```powershell
& .\.venv\Scripts\python.exe scripts/lab_admin.py init
& .\.venv\Scripts\python.exe scripts/lab_admin.py issue-code
& .\.venv\Scripts\python.exe scripts/lab_admin.py status
```

---

## Execução com Docker e Deploy no Railway

### Docker local (Linux AMD64 CPU-only)

```powershell
docker compose up --build
```

Sobe o serviço em **http://127.0.0.1:8501** com [Dockerfile](Dockerfile), [docker-compose.yml](docker-compose.yml) e [requirements-prod-linux-amd64.txt](requirements-prod-linux-amd64.txt), usuário não root (`promptsentry`), modo offline do Hugging Face (`HF_HUB_OFFLINE=1`) e simulação local habilitada por padrão sem chamadas pagas.

### Publicação completa no Railway (até 8 GB RAM)

O repositório está configurado para deploy via [railway.toml](railway.toml) e [Dockerfile](Dockerfile), usando o template [.env.railway.full.example](.env.railway.full.example) e o script [scripts/railway_bootstrap.py](scripts/railway_bootstrap.py).

Consulte o passo a passo completo em [docs/deployment_railway.md](docs/deployment_railway.md).

---

## Variáveis de Ambiente

Copie `.env.example` para `.env` para ajustes locais (`.env` é ignorado pelo Git; nunca versione chaves de API).

| Variável | Padrão | Finalidade |
| --- | --- | --- |
| `PROMPT_SENTRY_BASELINE_PATH` | `models/baseline.joblib` | Caminho do pipeline scikit-learn |
| `PROMPT_SENTRY_PROMPT_GUARD_PATH` | `models/prompt-guard-2-86m` | Diretório local do Prompt Guard 2 86M |
| `PROMPT_SENTRY_ENABLE_PG2` | `true` | Ativa ou coloca em bypass a Camada 3 da cascata |
| `PROMPT_SENTRY_PG2_OPERATIONAL_THRESHOLD` | `0.50` | Limiar operacional da Camada 3 na cascata |
| `PROMPT_SENTRY_MODEL_THRESHOLD` | *(ausente)* | Override opcional de limiar para ambos os modelos |
| `PROMPT_SENTRY_LAB_ENABLED` | `false` | Habilita chamadas externas no Chat |
| `PROMPT_SENTRY_LAB_PROFILE_APPROVED` | `false` | Confirma validação do perfil de tokens/tarifas |
| `PROMPT_SENTRY_LAB_ALLOW_LOCAL_SIMULATION` | `false` | Libera simulação local offline na aba Chat |
| `PROMPT_SENTRY_LAB_PUBLIC_ACCESS` | `false` | Permite acesso aberto com cota por IP no Chat |
| `PROMPT_SENTRY_LAB_DATABASE` | `data/lab/lab.sqlite3` | Caminho do ledger SQLite WAL |

---

## Estrutura do Projeto

```text
app.py                          Ponto de entrada ASGI (Starlette + Uvicorn)
Dockerfile                      Imagem Linux AMD64 CPU-only (usuário não root)
docker-compose.yml              Execução local em container
railway.toml                    Configuração de build e healthcheck (/health) no Railway
requirements*.txt               Dependências diretas, locks Windows e runtime Linux AMD64
prompt_sentry/
  config.py                     Configuração dos detectores e leitura de .env
  schemas.py                    Contratos tipados (AnalysisInput, DetectionResult, PipelineResult)
  detectors/                    Interface comum, Regras, Baseline (com guarda OOV), Prompt Guard 2 e Cascata
  services/                     AnalysisPipeline e ChatCompletionsClient (HTTPX + truststore)
  lab/                          Cenário Biblioteca Horizonte, cotas SQLite WAL, serviço e ASR
  web/                          Backend Starlette e interface estática mobile-first (HTML/CSS/JS)
  experiments/                  Auditoria, seleção, treinamento, avaliação e comparação offline
scripts/
  prepare_data.py               Aquisição, auditoria e preparação de NeurAlchemy/core
  train_baseline.py             Treinamento e seleção determinística do Baseline
  prepare_prompt_guard.py       Download verificado e seleção de limiar do Prompt Guard 2
  evaluate.py                   Avaliação única e rastreável por detector (rules/baseline/prompt_guard/cascade)
  compare_detectors.py          Comparação nos IDs comuns sem reexecutar modelos
  lab_admin.py                  Administração local do ledger SQLite (init, issue-code, enable, disable, asr)
  lab_backup.py                 Backup online consistente do SQLite WAL
  verify_deployment.py          Auditoria offline de modelos, runtime CPU e SQLite
  railway_bootstrap.py          Bootstrap idempotente do volume /data no Railway
tests/                          Suíte automatizada (pytest + Starlette TestClient)
docs/                           Documentação, relatórios experimentais e guias
models/                         Artefato versionado do Baseline e diretório local do PG2
data/                           Dados brutos, preparados e avaliações locais (não versionados)
```

---

## Reprodutibilidade via CLI e Testes

```powershell
# Verificação do ambiente e sintaxe
& .\.venv\Scripts\python.exe -m pip check
& .\.venv\Scripts\python.exe -m compileall -q app.py prompt_sentry scripts

# Suíte automatizada padrão (offline, sem exigir pesos locais do Prompt Guard)
& .\.venv\Scripts\python.exe -m pytest -q

# Suíte completa incluindo testes de integração offline com os pesos reais locais
& .\.venv\Scripts\python.exe -m pytest -q --run-model-integration
```

Documentação adicional em [docs/](docs/):
- [Escopo da PoC](docs/scope.md)
- [Arquitetura técnica](docs/architecture.md)
- [Relatório dos dados (`NeurAlchemy/core`)](docs/dataset_report.md)
- [Plano e execução da avaliação do Baseline](docs/evaluation_plan.md)
- [Avaliação e comparação do Prompt Guard 2](docs/prompt_guard_evaluation.md)
- [Operação e cotas do Laboratório / Chat](docs/llm_lab.md)
- [Guia completo de deploy no Railway](docs/deployment_railway.md)
