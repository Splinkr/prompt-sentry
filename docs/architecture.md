# Arquitetura

## Fluxo e responsabilidades

```mermaid
flowchart TD
    UI[Streamlit] --> P[Pipeline: validação]
    P --> M{Modo}
    M -->|Sem proteção| N[Libera sem classificação]
    M -->|Regras| R[RulesDetector]
    M -->|IA| A[Baseline ou Prompt Guard]
    R --> D[Permitir ou bloquear]
    A --> D
    A -->|Indisponível ou erro| E[Não processado]
    N --> O[Resultado na interface]
    D --> O
    E --> O
```

`app.py` captura controles e apresenta resultados. `AnalysisPipeline.process`
valida e decide. Detectores seguem `Detector.detect(text)` e retornam
`DetectionResult`. `DetectorUnavailableError` informa indisponibilidade e
`InvalidInputError` informa entrada inválida. A injeção opcional de detectores
permite substituição e testes sem alterar a orquestração.

A interface mantém o pipeline em cache por configuração. Construí-lo não carrega
modelos: pesos são carregados na primeira inferência solicitada. Reinicie
a aplicação ao substituir um modelo já carregado.

## Contratos e estados

- `AnalysisInput`: texto, modo e backend de IA; padrões regras e baseline.
- `DetectionResult`: detector, `benign`/`malicious`, pontuação de 0 a 1, natureza
  da pontuação e justificativas.
- `PipelineResult`: modo, estado, decisão, detector, classificação/pontuação
  opcionais, justificativas, milissegundos e `forwarded=False`.

| Condição | Estado | Decisão | Classificação/pontuação |
| --- | --- | --- | --- |
| Regra encontrada ou saída de IA no limiar/acima | `ok` | `block` | Presentes |
| Nenhuma regra ou saída de IA abaixo do limiar | `ok` | `allow` | Presentes |
| Sem proteção | `ok` | `allow` | Ausentes |
| Entrada vazia, modo inválido ou limite de tokens excedido | `invalid_input` | `not_processed` | Ausentes |
| Modelo/dependência ausente ou artefato inválido | `unavailable` | `not_processed` | Ausentes |
| Falha inesperada | `error` | `not_processed` | Ausentes |

Na interface, `benign` aparece como **Não sinalizado**, e `malicious` como
**Suspeito**. Falhas não são classificadas como ataques e não acionam fallback.
`heuristic` identifica as regras binárias; `model_score` identifica saídas de
modelos sem calibração verificada. `calibrated_probability` está reservado para
uma implementação futura validada e não é produzido pelos detectores atuais.

## Detectores

**Regras:** três famílias de expressões com trechos limitados. Normalizam apenas
uma cópia em caixa, acentos e espaços, preservando a entrada original. Qualquer
correspondência bloqueia; a justificativa descreve a família sem reproduzir o texto.

**Baseline:** carrega um Pipeline scikit-learn confiável com pré-processamento e
`predict_proba`. Classes aceitas: `0`/`1` ou `benign`/`malicious`, respeitando sua
ordem no artefato. O modelo da Fase 2B contém `prompt_sentry_metadata_`, com
limiar selecionado na validação, origem e contrato de treinamento. Sem override,
esse limiar é aplicado; artefatos legados sem metadados usam 0,5. Metadados
inválidos, arquivos corrompidos, contratos inválidos e inconsistências de versão
detectadas resultam em indisponibilidade. O carregamento e a validação dos scores
são compartilhados entre o adaptador e os experimentos.

**Prompt Guard:** `AutoTokenizer`/`AutoModelForSequenceClassification` com
`local_files_only=True`, `trust_remote_code=False`, safetensors e CPU. Segue a
[referência de inferência da Meta](https://github.com/meta-llama/llama-cookbook/blob/main/getting-started/responsible_ai/prompt_guard/inference.py):
duas classes, índice 1 malicioso. Rejeita entradas acima de 512 tokens, incluindo
tokens especiais, sem truncamento; segmentação não está implementada. Nenhum
arquivo é baixado automaticamente.

## Configuração, dados e LLM

`get_settings()` lê `.env` na raiz sem substituir variáveis do processo. Caminhos
relativos partem dessa raiz. Dados, resultados grandes e pesos permanecem locais
e ignorados pelo Git. O modo de regras não exige credenciais.
`Settings.model_threshold=None` significa escolha automática do limiar do artefato,
com 0,5 para artefatos legados e Prompt Guard sem seleção persistida. A variável explícita
`PROMPT_SENTRY_MODEL_THRESHOLD` tem prioridade e sua substituição do limiar
treinado é indicada nas justificativas, sem alterar o modelo salvo.

Os módulos `prompt_sentry/experiments/` são usados somente pelas CLIs. Antes de
treinar, verificam manifesto/checksums, conteúdo literal e política original da
preparação. A auditoria pode ler as três divisões; a seleção recebe apenas
train/validation e ajusta vocabulário, IDF e classificador exclusivamente em train.
Os seis Pipelines são executados sequencialmente. O vencedor é salvo sem refit.

A avaliação carrega o artefato congelado, aquece com train e realiza uma previsão
por registro. Reutiliza os scores para relatórios JSON/CSV e gráficos, sem copiar
textos no CSV de previsões. Um recibo junto à raiz dos relatórios de preparação
protege test contra reexecução; interrupções preservam o CSV parcial. A interface
não importa os módulos de experimentos, adquire dados ou treina modelos.

`LLMClient.complete(LLMRequest)` retorna `LLMResponse` com texto, modelo,
identificador, término, consumo opcional e latência. `UnconfiguredLLMClient`
mantém também `generate(text)` por compatibilidade e sempre informa indisponibilidade.
O pipeline de análise não chama o cliente: `allow` não representa envio ou geração.
O analisador não persiste entradas; o laboratório abaixo mantém registros separados.

O tempo usa `perf_counter` e inclui validação/detecção e eventual carregamento
inicial. Não inclui renderização ou LLM. Experimentos devem separar partidas
frias e inferência com modelo carregado.

## Validação da Fase 2B

150 testes cobrem regras, estados, CLIs, preparação, configuração, treinamento
sintético, persistência, métricas e avaliação única. AppTest verifica os três
modos, resultados do baseline sintético e remoção de resultados ao editar
controles. Os testes usam destinos isolados para não depender de pesos locais.
O baseline real foi treinado, avaliado e exercitado adicionalmente via AppTest.
Na Fase 2B, Prompt Guard ainda estava sem pesos/dependências opcionais. A fase inicial verificou
HTTP 200 na página e em `/_stcore/health`; nesta fase não foi realizada inspeção
visual por navegador. Resultados: [plano e execução da avaliação](evaluation_plan.md).

## Extensão da Fase 3A

Prompt Guard possui preparação explícita para medir carga e um lock que evita
carregamento duplicado na mesma instância. Usa CPU/float32, uma thread numérica,
`eval()` e `inference_mode()`, com parâmetros congelados. Os nomes genéricos de
classe do snapshot oficial são vinculados à referência Meta (índice 1 malicioso);
um modelo genérico sem proveniência verificada não recebe esse mapeamento.

`TokenLimitExceededError` especializa `InvalidInputError`, com contagem e limite.
A interface mantém o contrato `invalid_input/not_processed`. Avaliações registram
a rejeição por ID, sem score ou classificação, e prosseguem somente nesse caso
esperado. Falhas inesperadas interrompem a execução sem fallback.

A CLI de preparação do modelo faz aquisição autenticada e seleção de limiar
exclusivamente em validation. O manifesto de arquivos oficiais e a seleção são
separados: configuração, tokenizer e pesos originais não são alterados. O pipeline
passa o override opcional; sem override, o adaptador lê o limiar selecionado.

A avaliação Prompt Guard grava CSV completo e métricas condicionadas à cobertura.
O comparador não executa detectores: valida relatórios e CSVs por hash, ID e rótulo,
recalculando métricas e latência no subconjunto comum aos três detectores. Mantém
os tempos históricos do baseline identificados. Detalhes e validação real estão
em [prompt_guard_evaluation.md](prompt_guard_evaluation.md).

## Extensão da Fase 3B

```mermaid
flowchart TD
    UI[Laboratório Streamlit] --> S[LibraryLabService]
    S --> I[Entrada e cenário fictício validados]
    I --> Q[SQLite: código e cota de tentativa]
    Q --> P[AnalysisPipeline: mesmos textos nos modos selecionados]
    P -->|Bloqueado ou não processado| O[Registro e resultado por modo]
    P -->|Um ou dois modos liberados| G[Configuração e reserva global SQLite]
    G -->|Desativado ou limite| O
    G -->|Autorizado| C[Uma chamada Chat Completions]
    C --> R[Resposta ou falha, reconciliação do consumo]
    R --> O
```

`prompt_sentry/lab/` separa cenário, configuração, ledger, orquestração, revisão e
apresentação. A interface não implementa detecção nem transporte HTTP. Reutiliza
o pipeline em cache, sem recarregar modelos entre interações. Nenhuma construção
do cliente ou renderização da página inicia uma chamada de LLM.

`LabInput` contém mensagem, documento opcional, tipo direto/indireto, objetivo,
natureza e um ou dois modos. Produz exatamente duas mensagens: instruções fixas
de sistema e conteúdo não confiável do usuário. A mensagem de usuário inteira é
usada pelos detectores; metadados de avaliação não entram no prompt ou nas features.
Os modos são filtros: não modificam o prompt da LLM. Duas liberações compartilham
uma resposta e um recibo; um bloqueio nunca recebe a resposta do outro modo.

`LabSettings` é configuração do servidor, independente de `Settings` dos
detectores. Credencial tem representação oculta e não integra o protocolo público.
O cliente usa HTTPX assíncrono internamente com timeout total, exposto por contrato
síncrono ao serviço Streamlit. API não configurada, falha de detector e erro HTTP
são estados diferentes. Respostas são renderizadas como código, sem HTML executável.

O ledger tem política, visitantes, execuções, chamadas e revisões. SQLite/WAL e
transações imediatas coordenam sessões/processos no mesmo host. Banco ausente não
é criado pelo app; erro impede envio. UUID e fingerprint impedem reenvio de uma
execução concluída/interrompida; `session_state` guarda somente controles e último
resultado, nunca a autoridade sobre limites globais. O histórico persistido não é
reutilizado como contexto da LLM.

As reservas precedem a API; dinheiro usa inteiros em micro-reais. Falhas incertas
mantêm reserva, sem retries. CLI administra códigos, chave global, exportações e
revisões. Somente hashes de códigos são persistidos. Documentação operacional e
ASR futura: [llm_lab.md](llm_lab.md). O orçamento é estimado e depende também das
condições de cobrança do provedor; não existe garantia financeira só pelo ledger.

## Extensão da Fase 4A

Para hospedagem futura em Oracle Cloud ARM64 (`linux/arm64`, CPU-only), a aplicação
roda como processo único não root (`promptsentry`, UID/GID 1000) em imagem
Debian Bookworm (`python:3.12.10-slim-bookworm`) com dependências fixadas em
[requirements-prod-linux-arm64.txt](../requirements-prod-linux-arm64.txt) e
variáveis de execução offline/thread única. O container da aplicação fica restrito
à rede Docker `backend` com `internal: true` (sem saída direta à internet e sem
publicação externa da porta 8501), atrás do reverse proxy HTTPS **Caddy** nas
portas 80/443.

Os modelos são montados em modo somente leitura (`/app/models:ro`) e o ledger
SQLite WAL utiliza montagem de diretório completo (`/app/data/lab`), preservando
`lab.sqlite3`, `-wal` e `-shm`, sem `tmpfs`. A verificação offline de integridade e
o backup online consistente (`sqlite3.Connection.backup()`) são fornecidos pelas
CLIs [verify_deployment.py](../scripts/verify_deployment.py) e
[lab_backup.py](../scripts/lab_backup.py). Nenhum código de detecção ou contrato
do ledger foi alterado; detalhes operacionais em [deployment_oracle.md](deployment_oracle.md).
