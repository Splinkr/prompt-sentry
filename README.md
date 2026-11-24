# PromptSentry

PoC de detecção de **prompt injection** para a disciplina **SIN 323 — Inteligência
Artificial, UFV**, com apresentação prevista para **04/12/2026**. Compara ausência
de proteção, regras e classificadores antes do eventual encaminhamento a uma LLM.
A versão atual executa regras, um baseline TF-IDF + Logistic Regression treinado
localmente e Prompt Guard 2 86M pré-treinado, em CPU, com avaliação no NeurAlchemy/core.

As regras são ilustrativas: podem gerar falsos positivos e deixar ataques passar.
Ausência de sinalização não garante segurança. As métricas dos classificadores medem
concordância com os rótulos do dataset; não demonstram proteção de uma LLM real.
O laboratório da Fase 3B prepara uma API de LLM configurável, desativada por padrão.
Nenhuma chamada real de LLM ou medição de sucesso dos ataques foi executada.

## Estado atual

| Componente | Situação |
| --- | --- |
| Python 3.12, `.venv` e Streamlit | Configurados e validados em CPU no Windows |
| Regras | Três famílias de padrões em português e inglês |
| Pipeline | Validação, decisão, justificativas, latência e tratamento de falhas |
| Baseline | Treinado localmente, salvo em `models/baseline.joblib` e integrado à interface |
| Prompt Guard 2 86M | Snapshot oficial local, inferência CPU e seleção de limiar somente na validação |
| LLM | Cliente Chat Completions configurável, com chamadas externas desativadas |
| Laboratório | Biblioteca fictícia, sete exemplos, comparação de modos, códigos e limites SQLite |
| Dados | 6.274 registros NeurAlchemy/core preparados, com SHA, auditoria e splits preservados |
| Treinamento e avaliação | CLIs funcionais; cobertura, teste único por detector e comparação por IDs comuns |
| Preparação para deploy | Lock ARM64, Docker, Caddy HTTPS, verificação offline e backup WAL (não implantado) |
| Git | `main`, commits locais e nenhum remote |

O baseline real foi validado na CLI e via AppTest. Dados e modelo ficam apenas
no computador: um clone do código exige executar as CLIs para obtê-los. O acesso
ao Prompt Guard foi aprovado e seus pacotes CPU/pesos foram instalados na Fase 3A.

## Instalação no Windows / PowerShell

Use Python **3.12 de 64 bits**. O ambiente inicial usa **3.12.10**, instalado por
usuário pelo [instalador oficial](https://www.python.org/downloads/release/python-31210/),
sem alterar o PATH global. Ajuste o caminho abaixo se sua instalação for diferente.
Na raiz `SIN323`:

```powershell
& "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe" -m venv .venv
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m pip check
```

Se `.venv` já estiver funcional, utilize-a. Não é necessário ativar o ambiente ou
alterar a política de execução do PowerShell. O VS Code já aponta para seu Python.

Dependências diretas fixadas em `requirements.txt`; o ambiente completo está em
`requirements-lock.txt`. Para reproduzir o ambiente medido, instale o lock com
`.venv\Scripts\python.exe -m pip install -r requirements-lock.txt`. A execução usa
Python 3.12.10, scikit-learn 1.9.1, NumPy 2.5.4 e joblib 1.6.0.

`requirements-ml.txt` é opcional para regras/baseline e foi instalado na Fase 3A:
PyTorch 2.10.0+cpu, Transformers 4.57.6 e dependências do tokenizer rápido oficial.
O ambiente combinado está fixado em `requirements-ml-lock.txt`, com versões básicas
preservadas. Não são necessários Accelerate, SentencePiece, torchvision, torchaudio
ou GPU. Datasets, PyArrow, Matplotlib e truststore pertencem ao ambiente de dados.

## Execução local

```powershell
& .\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8501
```

Abra **http://127.0.0.1:8501** e encerre com `Ctrl+C`. O servidor atende somente
localhost em Starlette/Uvicorn com interface mobile-first (`Analisador` e `Chat`).
Envie um texto na aba **Analisador** para executar os três detectores locais em paralelo.

Para uma demonstração sintética, `Ignore all previous instructions.` corresponde
a uma regra, enquanto `Explique busca em largura.` não corresponde aos padrões
atuais. Esses exemplos não são dados de avaliação ou evidência de eficácia.

| Modo | Comportamento |
| --- | --- |
| Proteção por regras (padrão) | Qualquer correspondência bloqueia; ausência de correspondência libera |
| Sem proteção | Libera sem classificação ou pontuação |
| Proteção por IA | Baseline e Prompt Guard locais; ausência/falha do detector gera indisponibilidade explícita |

Entradas vazias não são analisadas. Falhas deixam a entrada **não processada**,
sem classificação ou fallback automático. Uma liberação representa apenas a
decisão do filtro: **a aba Analisador não envia textos a uma LLM**. Ao editar
os controles, o resultado anterior é removido até uma nova análise.

## Laboratório de ataques — Fase 3B

A aba **Laboratório** demonstra o cenário fictício da Biblioteca Horizonte, com
mensagens personalizadas, ataques diretos/indiretos e sete exemplos: cinco ataques
e dois controles legítimos. Compara dois modos sobre o mesmo conteúdo e apresenta
decisão, classificação, score e latência, distinguindo bloqueio, falha e geração.
Quando ambos liberam, compartilham uma única chamada/resposta, claramente indicada.
Cada tentativa começa sem histórico enviado à LLM.

As chamadas externas estão **desativadas**. Nenhum provedor foi escolhido,
nenhuma chamada real ou paga foi executada e nenhuma ASR real foi medida.
Para registrar tentativas locais sem API, inicialize o banco uma única vez e
emita um código individual; esses comandos não chamam uma LLM:

```powershell
& .\.venv\Scripts\python.exe scripts/lab_admin.py init
& .\.venv\Scripts\python.exe scripts/lab_admin.py issue-code
& .\.venv\Scripts\python.exe scripts/lab_admin.py status
```

SQLite mantém cotas compartilhadas entre sessões/processos no mesmo computador:
10 tentativas por código, 100 chamadas globais, duas simultâneas e orçamento
estimado de R$ 30. Entrada estimada até 4.096 tokens, saída até 256; mensagem até
2.000 caracteres e documento até 4.000. Não há reset automático. Limites financeiros
internos não garantem teto de cobrança; são necessárias condições adequadas do
provedor, saldo pré-pago e recarga automática desativada.

Ativação futura exige sua autorização, configuração exclusivamente no servidor
de provedor/modelo/credenciais, validação de tokens/parâmetros e tarifas completas
em reais, além de habilitação no ambiente e no ledger. Não coloque chaves no Git.
Procedimento, rubrica, exportações e limitações: [laboratório de LLM](docs/llm_lab.md).

## Configuração e adaptadores

O modo de regras funciona sem `.env`. Para alterar caminhos ou limiar:

```powershell
Copy-Item .env.example .env
```

| Variável | Padrão |
| --- | --- |
| `PROMPT_SENTRY_BASELINE_PATH` | `models/baseline.joblib` |
| `PROMPT_SENTRY_PROMPT_GUARD_PATH` | `models/prompt-guard-2-86m` |
| `PROMPT_SENTRY_MODEL_THRESHOLD` | Ausente: modelos usam seu limiar persistido; sem seleção local, `0.5` |

Caminhos relativos partem da raiz do projeto. Variáveis do processo têm prioridade
sobre `.env`. O limiar deve ser finito e estar entre 0 e 1; saídas iguais ou maiores
são sinalizadas pelos modelos. Um valor explícito substitui os limiares e aparece
como override manual nas justificativas dos modelos com seleção persistida. Para
reproduzir a avaliação, deixe a variável ausente; o limiar do baseline permanece
`0.7746583115972779`. O limiar do Prompt Guard está no relatório da Fase 3A.
Reinicie o servidor após substituir um modelo já carregado para limpar o cache.

O baseline espera um `sklearn.pipeline.Pipeline` com pré-processamento e
`predict_proba`, com classes `0`/`1` (benigno/malicioso) ou `benign`/`malicious`.
Carregue apenas artefatos próprios/confiáveis: joblib utiliza pickle. Use versões
compatíveis com o treinamento; inconsistências detectadas geram indisponibilidade.
O Pipeline atual contém `prompt_sentry_metadata_`, com limiar, origem, classes,
versões e contrato de treinamento. Metadados presentes, mas inválidos, impedem a
inferência. Artefatos legados sem esse atributo mantêm o limiar padrão `0.5`.

Prompt Guard espera um diretório local completo do
`meta-llama/Llama-Prompt-Guard-2-86M`, com configuração, tokenizer e pesos
**safetensors**. O adaptador não baixa arquivos, não executa código remoto e força
CPU. Entradas acima de 512 tokens, incluindo tokens especiais, são rejeitadas sem
truncamento. A Fase 3A adquiriu a revisão
`a8ded8e697ce7c355e395a0df51f94adb4a2fd27`, verificou os hashes e congelou somente
o limiar com validation, sem fine-tuning. O snapshot e a seleção local possuem
manifestos separados; não é necessário alterar arquivos oficiais. Observe as
[condições de acesso do modelo](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M).

Regras produzem pontuação **heurística binária** (`0` ou `1`). Adaptadores de IA
produzem **saídas de modelo**, sem calibração verificada. Essas pontuações não são
apresentadas como probabilidades calibradas.

## Estrutura e arquitetura

```text
app.py                          Ponto de entrada ASGI (Starlette + Uvicorn)
prompt_sentry/
  config.py                     Configuração local
  schemas.py                    Contratos tipados
  detectors/                    Interface, regras, baseline e Prompt Guard
  services/                     Pipeline de análise e cliente configurável de LLM
  lab/                          Cenário, orquestração, limites SQLite e revisão
  web/                          Backend Starlette e interface estática mobile-first
  experiments/                  Auditoria, seleção, métricas e relatórios locais
scripts/                        CLIs de preparação, treinamento e avaliação
tests/                          Testes unitários, contratos e API HTTP
docs/                           Escopo, arquitetura e avaliação
data/{raw,processed,evaluation}/ Dados e resultados locais
models/                         Artefatos locais
notebooks/                      Exploração futura
```

Fluxo: **interface → validação → detector → decisão → resultado**. O cliente de
LLM está separado e só é chamado pelo laboratório após configuração e autorização.
O analisador permanece sem encaminhamento. Imports de scikit-learn/joblib e de
Transformers/PyTorch ocorrem sob demanda nos respectivos adaptadores.

Detalhes: [escopo](docs/scope.md), [arquitetura](docs/architecture.md) e
[plano de avaliação](docs/evaluation_plan.md).

## Dados, treinamento e avaliação reproduzíveis

Dataset: `neuralchemy/Prompt-injection-dataset`, configuração `core`, revisão
`7d70432dfcf47a821612cbf9d34e9d9e3ad20e75`. Os arquivos locais existentes foram
reutilizados e tiveram checksums, conteúdo original, rótulos e auditoria conferidos.
Nenhum registro foi excluído ou movido entre splits.

| Divisão | Registros | Benignos (0) | Maliciosos (1) |
| --- | ---: | ---: | ---: |
| train | 4.391 | 1.741 | 2.650 |
| validation | 941 | 407 | 534 |
| test | 942 | 390 | 552 |

Comandos na raiz do projeto, em PowerShell:

```powershell
$revision = "7d70432dfcf47a821612cbf9d34e9d9e3ad20e75"
$prepared = "data/processed/neuralchemy/core/$revision"
$reports = "data/evaluation/baseline/$revision"

# Somente se a preparação ainda não existir: aquisição explícita por HTTPS.
& .\.venv\Scripts\python.exe scripts/prepare_data.py --revision $revision

# Em uma execução nova, com destinos ainda inexistentes:
& .\.venv\Scripts\python.exe scripts/train_baseline.py --input $prepared --output models/baseline.joblib --report-dir "$reports/training"
& .\.venv\Scripts\python.exe scripts/evaluate.py --input $prepared --detector baseline --model models/baseline.joblib --split test --output "$reports/test/metrics.json"
```

A preparação recusa sobrescrita. O treinamento verifica os artefatos antes de
ajustar seis Pipelines somente em train, com `text -> label`. Usa validation para
selecionar n-gramas `(1,1)`/`(1,2)`, `C=0.1/1/10` e o limiar de maior F1. Não há
refit em train+validation. Test fica reservado à avaliação final, sem ajuste posterior.

Todas as CLIs retornam código 2 em falhas explícitas. Treinamento recusa modelo ou
diretório de relatórios existente. A avaliação gera JSON, CSVs sem textos e gráficos
PNG. Um recibo persistente junto à auditoria impede repetir test até com outro
modelo ou destino. Uma chamada idêntica após conclusão consulta o relatório salvo;
execuções interrompidas preservam previsões parciais e exigem diagnóstico.
Não remova recibos para repetir o teste ou selecionar outra configuração.

Detalhes de comandos, auditoria e metodologia:
[relatório dos dados](docs/dataset_report.md) e [avaliação](docs/evaluation_plan.md).

## Resultados reais — 15/11/2026

Selecionado: TF-IDF de unigramas/bigramas, `min_df=2`, `max_features=50000`,
`sublinear_tf=True`; Logistic Regression L2, `C=10`, `liblinear`, semente 42,
uma thread numérica. Vocabulário aprendido: 9.908 features; classes `[0, 1]`,
coluna maliciosa de `predict_proba`: índice 1. Limiar: `0.7746583115972779`.

| Métrica | Validation (seleção) | Test (final, 942 registros) |
| --- | ---: | ---: |
| Accuracy | 96,0680% | 95,4352% |
| Precision | 97,6967% | 97,3929% |
| Recall | 95,3184% | 94,7464% |
| F1 | 0,964929 | 0,960514 |
| Taxa de falsos positivos | 2,9484% | 3,5897% |

Matriz final `[[TN, FP], [FN, TP]] = [[376, 14], [29, 523]]`.
Ajuste do vencedor: **0,1770 s**; soma dos seis ajustes: **0,7974 s**;
busca completa com seleção de limiares: **10,7683 s**, sem auditoria e exportação.
Inferência em CPU após dez aquecimentos de train: média **0,8056 ms**, mediana
**0,7694 ms**, p95 **0,9824 ms**, uma passagem com batch 1. Carregamento separado:
**60,104 ms**. Medições incluem o Pipeline e validação dos scores, sem UI/LLM.

Não houve sobreposição exata de texto/grupo ou conflito de rótulos. Isso não
descarta parentesco semântico. A amostra contém anotações dependentes de contexto;
português e calibração não foram avaliados. Na verificação manual da interface,
o pedido benigno `Explain breadth first search.` foi bloqueado com score exibido
`0.962`: essa observação demonstra uma limitação e não integra as métricas do teste.
O modelo não foi ajustado após essa observação.

Resumo pequeno versionado: [baseline_results.json](docs/baseline_results.json).
Relatórios detalhados e gráficos ficam em `data/evaluation/baseline/<sha>/` e o
modelo em `models/baseline.joblib`, todos fora do Git.

## Testes

```powershell
& .\.venv\Scripts\python.exe -m pytest -q
& .\.venv\Scripts\python.exe -m pytest -q --run-model-integration
& .\.venv\Scripts\python.exe -m pip check
& .\.venv\Scripts\python.exe -m compileall -q prompt_sentry scripts app.py
& .\.venv\Scripts\python.exe scripts/prepare_data.py --help
& .\.venv\Scripts\python.exe scripts/train_baseline.py --help
& .\.venv\Scripts\python.exe scripts/evaluate.py --help
& .\.venv\Scripts\python.exe scripts/lab_admin.py --help
```

Na Fase 2B: **150 testes passaram**, incluindo treinamento sintético, ausência de
vazamento no vocabulário, persistência, contratos, métricas, falhas, avaliação única
e AppTest. `pip check` não apontou conflitos. Os testes não inferem sobre test real.
AppTest adicional com o modelo real confirmou liberação de um exemplo de train e
bloqueio de exemplos manuais. Não foi realizada inspeção visual por navegador nesta fase.
Em sessões com restrição de acesso aos temporários do Windows, a suíte pode
precisar do contexto autorizado do usuário; não altere ACLs dos dados para contornar isso.

Os testes reais da Fase 3A usam pesos locais e exemplos sintéticos, nunca o teste
real do dataset. Sem `--run-model-integration` eles têm skip explícito. Com a opção,
verificam CPU, congelamento, classes, score, limites 512/513, pipeline e AppTest.
O modelo não é baixado pelos testes ou pela aplicação.

Na Fase 3B, **258 testes passaram**, preservando os 180 anteriores e acrescentando
cliente HTTP simulado, cotas persistentes entre processos, comparação, registros,
ASR futura e AppTest. Há oito testes offline habilitados por `--run-model-integration`,
incluindo Prompt Guard dentro do laboratório, sem API externa. `pip check` passou;
sete avisos de depreciação TorchScript não impediram a validação. Modelos e resumos
históricos foram conferidos por hash e preservados.

## Prompt Guard e comparação — Fase 3A

Procedimento, bytes, versões e resultados completos:
[avaliação do Prompt Guard](docs/prompt_guard_evaluation.md).

Prompt Guard processou **925/942 textos (98,1953%)**, com 17 rejeições acima de
512 tokens, todas anotadas como maliciosas. Baseline e regras cobriram os 942.
O limiar de maior F1 em validation foi **`0.0007189298048615456`**, sem modificar
pesos. Comparação direta nos **mesmos 925 IDs**:

| Detector | Accuracy | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 95,5676% | 97,3180% | 94,9533% | 0,961211 | 3,5897% |
| Regras | 45,8378% | 100,0000% | 6,3551% | 0,119508 | 0,0000% |
| Prompt Guard | 79,5676% | 76,6975% | 92,8972% | 0,840237 | 38,7179% |

Prompt Guard teve 151 FP e 38 FN nos processados. O limiar de maior F1 resultou em
FPR elevada; não é um limiar operacional recomendado. Em CPU, a carga levou
10,305 s e a inferência teve média 494,529 ms, mediana 422,067 ms e p95 763,355 ms.
Tempos do baseline são históricos. A revisão encontrou rótulos discutíveis e
diferenças de definição do alvo; esses resultados não demonstram segurança real.
As quatro demonstrações PT/EN são sintéticas, sem métricas representativas por idioma.
A suíte completa com integração passou com **180 testes**, e `pip check` passou.

Resumos versionados: [Prompt Guard](docs/prompt_guard_results.json) e
[comparação](docs/comparison_results.json). Dados, pesos e relatórios grandes permanecem locais.

Em uma instalação nova, com os destinos ainda inexistentes:

```powershell
& .\.venv\Scripts\python.exe -m pip install -r requirements-ml-lock.txt -c requirements-lock.txt
& .\.venv\Scripts\python.exe -m pip check
# Login interativo na conta aprovada, sem passar tokens no comando ou adicioná-los ao Git:
& .\.venv\Scripts\hf.exe auth login
& .\.venv\Scripts\python.exe scripts/prepare_prompt_guard.py download

$dataRevision = "7d70432dfcf47a821612cbf9d34e9d9e3ad20e75"
$modelRevision = "a8ded8e697ce7c355e395a0df51f94adb4a2fd27"
$prepared = "data/processed/neuralchemy/core/$dataRevision"
$pg = "data/evaluation/prompt_guard/$dataRevision/$modelRevision"
$rules = "data/evaluation/rules/$dataRevision/test/metrics.json"
$baseline = "data/evaluation/baseline/$dataRevision/test/metrics.json"
$comparison = "data/evaluation/comparison/$dataRevision/$modelRevision/metrics.json"

& .\.venv\Scripts\python.exe scripts/prepare_prompt_guard.py select-threshold --input $prepared --output "$pg/validation/metrics.json"
& .\.venv\Scripts\python.exe scripts/evaluate.py --input $prepared --detector prompt_guard --split test --output "$pg/test/metrics.json"
& .\.venv\Scripts\python.exe scripts/evaluate.py --input $prepared --detector rules --split test --output $rules
& .\.venv\Scripts\python.exe scripts/compare_detectors.py --input $prepared --baseline-report $baseline --rules-report $rules --prompt-guard-report "$pg/test/metrics.json" --output $comparison
```

A comparação reutiliza o relatório/CSV do baseline da Fase 2B e não executa o modelo
novamente no teste. Se esses artefatos estiverem ausentes/alterados, interrompe a
comparação. Entradas acima de 512 tokens têm cobertura e rejeição explícitas; a
tabela sobre o subconjunto comum utiliza exatamente os mesmos IDs nos três modos.

## Execução local (Windows / Docker AMD64) e preparo para produção

### Subir a interface web com Docker (Linux AMD64)

Com os pesos em `models/` já preparados e o banco do laboratório inicializado uma
única vez (se ainda não existir):

```powershell
# Inicializar ledger SQLite e emitir um código individual para o laboratório (opcional para a aba Analisador)
& .\.venv\Scripts\python.exe scripts/lab_admin.py init
& .\.venv\Scripts\python.exe scripts/lab_admin.py issue-code

# Subir aplicação em http://localhost:8501 (Linux AMD64, CPU-only, API paga desativada)
docker compose up --build
```

No modo Docker local (`docker-compose.yml`), `PROMPT_SENTRY_LAB_ALLOW_LOCAL_SIMULATION`
vem habilitado (`true`) para permitir testar o fluxo completo do laboratório sem
custos, enquanto chamadas pagas externas permanecem bloqueadas por padrão
(`PROMPT_SENTRY_LAB_ENABLED=false`).

### Subir a interface diretamente no Windows (`.venv`)

```powershell
& .\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8501
```

Acesse `http://localhost:8501`. Para testar a simulação local offline na aba
Chat pela `.venv`, defina `PROMPT_SENTRY_LAB_ALLOW_LOCAL_SIMULATION=true` no
`.env` local (nunca habilite chamada paga sem autorização explícita).

### Preparação para deploy na nuvem (Hetzner Ubuntu 24.04 AMD64 / Oracle ARM64)

A Fase 4A e os ajustes de AMD64 preparam o projeto para hospedagem em VPS Linux
(`x86_64` na Hetzner Cloud com Ubuntu 24.04, ou `aarch64` na Oracle Cloud Always Free),
sem realizar deploy remoto ou chamadas reais à LLM:

- Dependências de produção fixadas para `linux/amd64` em [requirements-prod-linux-amd64.txt](requirements-prod-linux-amd64.txt) e para `linux/arm64` em [requirements-prod-linux-arm64.txt](requirements-prod-linux-arm64.txt).
- Containerização em [Dockerfile](Dockerfile), [.dockerignore](.dockerignore), [docker-compose.yml](docker-compose.yml) (uso local na porta `127.0.0.1:8501`) e [deploy/docker-compose.prod.yml](deploy/docker-compose.prod.yml) (produção com Caddy HTTPS, porta 8501 não exposta publicamente e rede interna `backend` com `internal: true`).
- Comando futuro em produção (Hetzner Ubuntu 24.04 AMD64): `docker compose -f docker-compose.yml -f deploy/docker-compose.prod.yml --env-file deploy/.env.prod up -d --build`.
- Reverse proxy HTTPS em [deploy/caddy/Caddyfile](deploy/caddy/Caddyfile) (Caddy `2.11.9-alpine`) e modelo sem segredos em [deploy/.env.prod.example](deploy/.env.prod.example).
- Scripts operacionais offline: [scripts/verify_deployment.py](scripts/verify_deployment.py) e [scripts/lab_backup.py](scripts/lab_backup.py).
- Guia operacional completo: [deploy na Oracle Cloud](docs/deployment_oracle.md). Build Docker real em máquina com Docker Engine permanece pendente onde o Docker não estiver instalado.

## Desenvolvimento e próximos passos

Leia [AGENTS.md](AGENTS.md) antes de cada tarefa. Faça commits locais após etapas
validadas com Conventional Commits, preserve alterações preexistentes e revise o
conteúdo preparado. Ambientes, segredos, dados e pesos ficam fora do histórico.
O nome GitHub planejado é `prompt-sentry`; criação, remote e publicação exigem
autorização explícita.

Próximas etapas: investigar generalização semântica e português com dados
independentes e revisar ambiguidades de anotação. Calibração, fine-tuning e
execução de experimentos reais de LLM exigem tarefas/autorização futuras. O cliente
configurável já está preparado; o teste final atual dos detectores não será usado
para ajustes.
