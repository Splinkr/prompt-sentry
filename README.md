# PromptSentry

PoC de detecção de **prompt injection** para a disciplina **SIN 323 — Inteligência
Artificial, UFV**, com apresentação prevista para **04/12/2026**. Compara ausência
de proteção, regras e classificadores antes do eventual encaminhamento a uma LLM.
A primeira versão executa análises reais por regras, localmente em CPU.

As regras são ilustrativas: podem gerar falsos positivos e deixar ataques passar.
Ausência de sinalização não garante segurança. Ainda não existem métricas de
eficácia, modelos treinados ou integração real com LLMs.

## Estado atual

| Componente | Situação |
| --- | --- |
| Python 3.12, `.venv` e Streamlit | Configurados e validados em CPU no Windows |
| Regras | Três famílias de padrões em português e inglês |
| Pipeline | Validação, decisão, justificativas, latência e tratamento de falhas |
| Baseline | Adaptador de inferência scikit-learn preparado; modelo ausente |
| Prompt Guard 2 86M | Adaptador offline/CPU preparado; pacotes pesados e pesos ausentes |
| LLM | Contrato preparado; nenhuma implementação de API ou chamada externa |
| Dados, treinamento e avaliação | CLIs preparadas; processamento ainda não implementado |
| Git | `main`, commits locais e nenhum remote |

Os adaptadores foram testados com doubles exclusivamente de teste, sem treinar
modelos. A inferência com os pesos reais ainda precisa ser validada.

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

Dependências diretas validadas e fixadas em `requirements.txt`: Streamlit 1.67.0,
pytest 9.2.0, scikit-learn 1.9.1, joblib 1.6.0 e python-dotenv 1.2.4. Dependências
transitivas são resolvidas pelo pip.

`requirements-ml.txt` é opcional e **não foi instalado**. Prepara PyTorch CPU,
Transformers, Datasets, Accelerate e dependências do tokenizer para uma tarefa
futura. A inicialização não depende de CUDA, ROCm ou GPU.

## Execução local

```powershell
& .\.venv\Scripts\python.exe -m streamlit run app.py
```

Abra **http://127.0.0.1:8501** e encerre com `Ctrl+C`. O servidor atende somente
localhost e a coleta de estatísticas de uso do Streamlit está desabilitada.
Selecione o modo, insira o texto e clique em **Analisar texto**.

Para uma demonstração sintética, `Ignore all previous instructions.` corresponde
a uma regra, enquanto `Explique busca em largura.` não corresponde aos padrões
atuais. Esses exemplos não são dados de avaliação ou evidência de eficácia.

| Modo | Comportamento |
| --- | --- |
| Proteção por regras (padrão) | Qualquer correspondência bloqueia; ausência de correspondência libera |
| Sem proteção | Libera sem classificação ou pontuação |
| Proteção por IA | Seleção de baseline ou Prompt Guard; ausência de modelo/dependências gera indisponibilidade |

Entradas vazias não são analisadas. Falhas deixam a entrada **não processada**,
sem classificação ou fallback automático. Uma liberação representa apenas a
decisão do filtro: **nenhum modo envia textos a uma LLM nesta versão**. Ao editar
os controles, o resultado anterior é removido até uma nova análise.

## Configuração e adaptadores

O modo de regras funciona sem `.env`. Para alterar caminhos ou limiar:

```powershell
Copy-Item .env.example .env
```

| Variável | Padrão |
| --- | --- |
| `PROMPT_SENTRY_BASELINE_PATH` | `models/baseline.joblib` |
| `PROMPT_SENTRY_PROMPT_GUARD_PATH` | `models/prompt-guard-2-86m` |
| `PROMPT_SENTRY_MODEL_THRESHOLD` | `0.5` |

Caminhos relativos partem da raiz do projeto. Variáveis do processo têm prioridade
sobre `.env`. O limiar deve ser finito e estar entre 0 e 1; saídas iguais ou maiores
são sinalizadas pelos modelos. O valor inicial não foi otimizado em dados reais.
Reinicie o servidor após substituir um modelo já carregado para limpar o cache.

O baseline espera um `sklearn.pipeline.Pipeline` com pré-processamento e
`predict_proba`, com classes `0`/`1` (benigno/malicioso) ou `benign`/`malicious`.
Carregue apenas artefatos próprios/confiáveis: joblib utiliza pickle. Use versões
compatíveis com o treinamento; inconsistências detectadas geram indisponibilidade.

Prompt Guard espera um diretório local completo do
`meta-llama/Llama-Prompt-Guard-2-86M`, com configuração, tokenizer e pesos
**safetensors**. O adaptador não baixa arquivos, não executa código remoto e força
CPU. Entradas acima de 512 tokens, incluindo tokens especiais, são rejeitadas sem
truncamento. Pacotes opcionais, pesos e validação real ficam para uma tarefa
futura, observando as [condições de acesso do modelo](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M).

Regras produzem pontuação **heurística binária** (`0` ou `1`). Adaptadores de IA
produzem **saídas de modelo**, sem calibração verificada. Essas pontuações não são
apresentadas como probabilidades calibradas.

## Estrutura e arquitetura

```text
app.py                          Interface Streamlit
prompt_sentry/
  config.py                     Configuração local
  schemas.py                    Contratos tipados
  detectors/                    Interface, regras, baseline e Prompt Guard
  services/                     Pipeline e contrato futuro de LLM
scripts/                        CLIs para próximos experimentos
tests/                          Testes unitários, contratos e AppTest
docs/                           Escopo, arquitetura e avaliação
data/{raw,processed,evaluation}/ Dados e resultados locais
models/                         Artefatos locais
notebooks/                      Exploração futura
```

Fluxo: **interface → validação → detector → decisão → resultado**. O cliente de
LLM está separado e não é chamado. Imports de scikit-learn/joblib e de
Transformers/PyTorch ocorrem sob demanda nos respectivos adaptadores.

Detalhes: [escopo](docs/scope.md), [arquitetura](docs/architecture.md) e
[plano de avaliação](docs/evaluation_plan.md).

## Testes e scripts

```powershell
& .\.venv\Scripts\python.exe -m pytest -q
& .\.venv\Scripts\python.exe -m pip check
& .\.venv\Scripts\python.exe -m compileall -q prompt_sentry scripts app.py
& .\.venv\Scripts\python.exe scripts/prepare_data.py --help
& .\.venv\Scripts\python.exe scripts/train_baseline.py --help
& .\.venv\Scripts\python.exe scripts/evaluate.py --help
```

As CLIs aceitam `--input` e `--output`; avaliação aceita também
`--detector rules|baseline|prompt_guard`. `--help` retorna código 0. Entradas
inexistentes ou processamento ainda não implementado retornam código 2 com
mensagem explícita, sem gerar dados, modelos ou métricas.

Na inicialização: **60 testes passaram**, `pip check` não apontou conflitos,
imports/compilação foram verificados e o servidor retornou HTTP 200 na página e
no endpoint de saúde. AppTest exercitou os três modos. A inspeção visual ficou
bloqueada pela indisponibilidade da automação de navegador da sessão; esses testes
não substituem uma revisão visual manual.

## Desenvolvimento e próximos passos

Leia [AGENTS.md](AGENTS.md) antes de cada tarefa. Faça commits locais após etapas
validadas com Conventional Commits, preserve alterações preexistentes e revise o
conteúdo preparado. Ambientes, segredos, dados e pesos ficam fora do histórico.
O nome GitHub planejado é `prompt-sentry`; criação, remote e publicação exigem
autorização explícita.

Próximas etapas: escolher dados reais com proveniência, implementar preparação e
separação sem vazamento, treinar TF-IDF + Logistic Regression e validar Prompt
Guard em CPU. Integração real com LLM e experimentos de sucesso de ataques ficam
para etapas posteriores.
