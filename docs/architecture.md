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
modelos: pesos só seriam carregados na primeira inferência solicitada. Reinicie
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
ordem no artefato. Compara a classe maliciosa ao limiar inicial 0,5. Arquivos
corrompidos, contratos inválidos e inconsistências de versão detectadas resultam
em indisponibilidade.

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

`LLMClient.generate(text)` define o contrato futuro; `UnconfiguredLLMClient`
sempre informa indisponibilidade. O pipeline não o chama: `allow` não representa
envio ou geração. O código de análise não persiste as entradas nem as envia a APIs.

O tempo usa `perf_counter` e inclui validação/detecção e eventual carregamento
inicial. Não inclui renderização ou LLM. Experimentos devem separar partidas
frias e inferência com modelo carregado.

## Validação atual

Testes cobrem regras, estados, CLIs, configuração e contratos dos adaptadores com
doubles. AppTest verifica os três modos e remoção de resultados anteriores ao
editar controles. Os pesos reais de Prompt Guard e baseline treinado não foram
executados. O servidor respondeu HTTP 200 na página e em `/_stcore/health`.
A revisão visual por navegador ficou bloqueada pela indisponibilidade do serviço
de automação da sessão; nenhuma inspeção visual é alegada.
