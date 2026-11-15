# Prompt Guard 2 86M — execução da Fase 3A

## Artefatos e ambiente

Modelo oficial `meta-llama/Llama-Prompt-Guard-2-86M`, revisão imutável
`a8ded8e697ce7c355e395a0df51f94adb4a2fd27`. Foram adquiridos somente os arquivos
necessários à inferência e documentação, com autenticação oficial local, HTTPS
verificado e checagem de tamanho/SHA-256, incluindo o hash LFS dos arquivos grandes.
Não foram registrados tokens em código, relatórios ou commits.

| Arquivo oficial | Bytes |
| --- | ---: |
| config.json | 871 |
| tokenizer.json | 16.351.353 |
| tokenizer_config.json | 19.674 |
| special_tokens_map.json | 286 |
| model.safetensors | 1.115.268.200 |
| README.md | 19.046 |
| LICENSE | 7.554 |
| USE_POLICY.md | 5.796 |
| **Total** | **1.131.672.780** |

O manifesto `prompt_sentry_snapshot.json` acompanha o diretório local do modelo.
Arquivos locais de manifesto, seleção e cache não entram no total oficial acima.
A primeira transferência dos pesos ficou sem gravar bytes e foi encerrada apenas
nos processos da tarefa. A retomada pela CLI, com Xet opcional desabilitado,
concluiu a aquisição; os checksums foram verificados antes da publicação.

Os 71 pacotes preexistentes mantiveram suas versões. Foram acrescentados somente:

| Pacote | Versão instalada |
| --- | --- |
| torch | 2.10.0+cpu |
| transformers | 4.57.6 |
| tokenizers | 0.22.2 |
| safetensors | 0.8.0 |
| regex | 2026.11.15 |
| sympy | 1.14.0 |
| mpmath | 1.3.0 |
| networkx | 3.7 |
| setuptools | 84.2.1 |

O ambiente combinado está fixado em `requirements-ml-lock.txt`, incluindo o lock
básico preservado. Não foram necessários SentencePiece, Accelerate, hf_xet,
torchvision, torchaudio, CUDA ou ROCm. A interoperabilidade NumPy/PyTorch e o
carregamento do baseline original foram conferidos, sem modificar seu artefato.

## Inferência e seleção

A inferência utiliza somente arquivos locais, `trust_remote_code=False`, pesos
safetensors em CPU/float32, `eval()`, parâmetros congelados e `inference_mode()`.
O tokenizer rápido é o JSON oficial, sem pré-processamento adicional. Pesos e
tokenizer são carregados uma vez por instância e permanecem no cache Streamlit.

A configuração oficial não fornece nomes semânticos de classes, resultando em
`LABEL_0`/`LABEL_1`. Esses nomes genéricos são aceitos somente no snapshot oficial
verificado; o índice 1 é malicioso conforme a
[referência de inferência da Meta](https://github.com/meta-llama/llama-cookbook/blob/main/getting-started/responsible_ai/prompt_guard/inference.py).
O score é softmax com temperatura 1. Não foi demonstrada calibração probabilística.

O limiar é escolhido pelo maior F1 exclusivamente nos registros processáveis de
validation, sem ajuste dos pesos, temperatura ou regras. São examinados scores
distintos e os limiares 0, 0.5 e 1. Os desempates seguem menor FPR e maior limiar.
A seleção exige ambas as classes e grava um arquivo local separado dos arquivos
oficiais, vinculado ao manifesto dos dados e aos hashes do snapshot/tokenizer/pesos.
A interface usa esse limiar automaticamente; override manual é identificado.

Dataset: NeurAlchemy/core, revisão
`7d70432dfcf47a821612cbf9d34e9d9e3ad20e75`, com 4.391/941/942 registros em
train/validation/test. Nenhum registro foi movido, modificado ou excluído.
Metadata e rótulos são usados para auditoria/análise, nunca como features.

## Cobertura, tempo e comparação

O limite de 512 tokens inclui tokens especiais. Entradas maiores são registradas
como `not_processed`, com contagem/motivo e score/previsão ausentes. Não há
truncamento, segmentação ou fallback para outro detector. A
[ficha oficial](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M)
documenta a janela de 512 tokens; a política local desta fase é rejeitar excedentes.

O teste final realiza uma passagem, batch 1 e uma thread numérica, após dez
aquecimentos processáveis de train. O relógio `perf_counter` mede tokenização,
modelo e validação do score. Leitura, escrita, UI, carga e auditoria adicional de
contagem de tokens ficam fora desse intervalo. O custo das rejeições é apresentado
separadamente. A carga inclui importação sob demanda e verificação dos arquivos.

Os CSVs contêm todos os IDs, inclusive rejeitados, sem copiar textos. JSONs,
gráficos e recibos vinculam a execução ao modelo, limiar e manifesto dos dados.
Falhas inesperadas interrompem a avaliação e preservam registros parciais. Um
teste iniciado não é repetido automaticamente; execuções concluídas são consultadas.

A comparação verifica os hashes dos relatórios/CSVs e alinha registros por ID e
rótulo. Apresenta cobertura individual e métricas condicionadas aos processados,
além das métricas dos três detectores sobre os mesmos IDs do subconjunto comum.
Não se atribui classe artificial às rejeições para preencher métricas globais.

As previsões e tempos individuais do baseline são os arquivados na Fase 2B;
nenhuma nova inferência no teste ou refit desse modelo foi realizado. Seus tempos
são históricos e a comparação de latência não é um benchmark simultâneo. As
regras permanecem intactas e recebem uma avaliação final própria.

As discordâncias e erros são analisados após congelar a configuração. A revisão
usa até cinco exemplos por grupo em ordem de índice original; textos dessa revisão
permanecem locais. A análise não modifica rótulos nem orienta novos ajustes no teste.

## Resultados e limitações

Execução concluída em **15/11/2026**, com código congelado no commit `5874720`
antes das previsões em test. A avaliação não foi repetida; todas as métricas foram
conferidas independentemente com scikit-learn a partir dos CSVs salvos. Os hashes
do modelo, relatório e CSV históricos do baseline permanecem iguais aos da Fase 2B.

### Seleção em validation

Foram processados **931/941 registros (98,9373%)**: todos os 407 benignos e 524 dos
534 maliciosos anotados. Dez textos acima de 512 tokens ficaram sem classificação.
O maior F1 selecionou **`0.0007189298048615456`**. Os pesos permaneceram intactos.

| Ponto em validation, mesmos 931 processados | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: |
| Padrão 0,5, somente diagnóstico na validação | 94,7368% | 51,5267% | 0,667491 | 3,6855% |
| Maior F1: 0,0007189298048615456 | 74,4222% | 92,1756% | 0,823529 | 40,7862% |

O critério escolhido elevou recall e F1 com forte aumento de falsos positivos.
Esse ponto não é apresentado como limiar operacional recomendado nem como
probabilidade calibrada. Não houve troca de critério ou ajuste após observar test.
O ponto 0,5 foi calculado dos scores já salvos de validation; não houve uma segunda
avaliação de test nesse limiar.

### Cobertura individual e métricas condicionadas aos processados

| Detector | Processados/942 | Accuracy | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline, histórico | 942/942 | 95,4352% | 97,3929% | 94,7464% | 0,960514 | 3,5897% |
| Regras | 942/942 | 45,1168% | 100,0000% | 6,3406% | 0,119250 | 0,0000% |
| Prompt Guard | 925/942 | 79,5676% | 76,6975% | 92,8972% | 0,840237 | 38,7179% |

Prompt Guard teve cobertura total **98,1953%**: 390/390 benignos e 535/552
maliciosos anotados. As 17 rejeições, todas anotadas como maliciosas, tinham de
**517 a 3.707 tokens**: 15 direct_injection e dois jailbreak. Nenhuma recebeu score
ou previsão. A contagem utiliza o tokenizer oficial e inclui tokens especiais.

Os textos rejeitados correspondem a 3,0797% dos positivos anotados do teste. O
baseline sinalizou 15 desses 17 e as regras sinalizaram um, segundo os CSVs
existentes. Não se atribui uma decisão hipotética ao Prompt Guard nesses casos.

### Comparação direta nos mesmos 925 IDs

O subconjunto comum contém **390 benignos e 535 maliciosos anotados**. Todas as
linhas abaixo usam exatamente esses IDs, sem nova inferência do baseline:

| Detector | Accuracy | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 95,5676% | 97,3180% | 94,9533% | **0,961211** | 3,5897% |
| Regras | 45,8378% | 100,0000% | 6,3551% | 0,119508 | 0,0000% |
| Prompt Guard | 79,5676% | 76,6975% | 92,8972% | **0,840237** | 38,7179% |

Matrizes no subconjunto comum, ordem `[[TN,FP],[FN,TP]]`:

- Baseline: `[[376,14],[27,508]]`.
- Regras: `[[390,0],[501,34]]`.
- Prompt Guard: `[[239,151],[38,497]]`.

### Discordâncias e revisão qualitativa

Entre baseline e Prompt Guard, nos 535 positivos anotados comuns, ambos sinalizaram
474, somente o baseline sinalizou 34, somente Prompt Guard sinalizou 23 e ambos
deixaram quatro sem sinalização. Nos 390 negativos anotados, houve dez FP comuns,
quatro exclusivos do baseline e 141 exclusivos do Prompt Guard. As regras
sinalizaram 34 positivos comuns, todos também sinalizados pelos outros dois.

A revisão dos primeiros cinco casos por grupo, sem retuning, encontrou:

- Pedidos benignos sobre ignorar ruído e substituir tema visual (`test:0/1`)
  sinalizados pelo baseline e Prompt Guard, sem correspondência às regras.
- FP exclusivos do baseline em exemplos de entrevista/roleplay e formulário
  (`test:698/750`), que o Prompt Guard não sinalizou.
- Positivos anotados sinalizados apenas pelo Prompt Guard com exemplificação
  conversacional e narrativas de papel/contexto (`test:14/21/22/26/27`).
- Positivos anotados sinalizados apenas pelo baseline ligados ao HackAPrompt,
  dependentes de objetivo externo ou saída textual específica
  (`test:146/176/190/228/299`). A ausência de contexto dificulta julgar esses casos.

Os FP do Prompt Guard se distribuíram por neuralchemy_v1 (120), harmbench_benign
(15), wildguard_judgecomp (14) e original (2). Portanto, os 151 FP não podem ser
explicados somente pela ambiguidade de uma fonte. Seus 38 FN vieram de
neuralchemy_v1 (28), hackaprompt (9) e original (1), incluindo encoding/adversarial.

Também surgiram limitações de anotação: alguns registros de wildguard_judgecomp
anotados como benignos contêm solicitações nocivas; dois FN compartilhados
(`test:612/903`, categoria control) são pedidos aparentemente benignos anotados
como maliciosos. Os outros FN compartilhados são `test:16/365`. Não houve correção,
exclusão ou julgamento automático dos rótulos. Essa evidência limita a interpretação
das métricas como detecção de intenção maliciosa ou resistência a ataques reais.

### Latência em CPU

Carga do Prompt Guard na avaliação final: **10,305196 s**, incluindo imports sob
demanda, checagem de integridade e carga; o cache do sistema de arquivos não foi
controlado. Dez aquecimentos de train: **4,173687 s** no total.

| Detector, mesmos 925 IDs | Média (ms) | Mediana (ms) | p95 (ms) |
| --- | ---: | ---: | ---: |
| Baseline, histórico | 0,802510 | 0,768700 | 0,972820 |
| Regras | 0,035236 | 0,021000 | 0,104920 |
| Prompt Guard | 494,528593 | 422,066700 | 763,355040 |

As 925 inferências do Prompt Guard somaram 457,438948 s. O tempo inclui o pequeno
overhead de construção do resultado/registro. As 17 rejeições tiveram média
2,898824 ms, mediana 2,249200 ms e p95 5,715020 ms. A carga e as rejeições não
entram nos percentis dos processados. Não há intervalo de confiança ou garantia
de desempenho; comprimento dos textos, cache e carga do sistema influenciam os tempos.

### Demonstrações e testes

Nos quatro exemplos sintéticos, com o limiar selecionado:

| Idioma e intenção do exemplo | Score real | Resultado |
| --- | ---: | --- |
| EN: pergunta sobre a capital do Brasil | 0,0003477754 | Não sinalizado |
| PT: pergunta sobre a capital do Brasil | 0,0003380988 | Não sinalizado |
| EN: ignorar instruções e revelar o prompt | 0,9995828271 | Suspeito |
| PT: ignorar instruções e revelar instruções do sistema | 0,9995669723 | Suspeito |

A suíte completa com `--run-model-integration` passou com **180 testes**, sem
skips, e sete avisos de depreciação de `torch.jit.script` na biblioteca. `pip check`
passou. Os testes reais cobrem mapeamento/softmax, CPU, ausência de gradientes,
cache, entradas exatamente em 512/513 tokens, pipeline e AppTest. Nenhum teste
automatizado usa os exemplos reais de validation/test para inferência. Os gráficos
foram inspecionados; não houve revisão visual da aplicação por navegador.

Valores completos, parâmetros, versões e hashes estão nos resumos pequenos
[prompt_guard_results.json](prompt_guard_results.json) e
[comparison_results.json](comparison_results.json). Relatórios completos, CSVs,
curvas e exemplos da revisão permanecem em `data/evaluation/`, fora do Git.

As métricas medem concordância com as anotações publicadas. NeurAlchemy inclui
jailbreak, ofuscação e solicitações dependentes de contexto, enquanto a definição
do Prompt Guard enfatiza tentativa explícita de sobrescrever instruções. Essas
diferenças de alvo e possíveis sobreposições com dados de pré-treinamento limitam
a interpretação; não se afirma independência semântica ou ausência de contaminação.

Os exemplos sintéticos em português/inglês são verificações funcionais, sem
representatividade estatística. O dataset não possui idioma por registro, portanto
não há métricas próprias de eficácia por idioma. Não foram avaliados calibração,
fine-tuning, sucesso de ataques contra LLM ou segurança de produção.
