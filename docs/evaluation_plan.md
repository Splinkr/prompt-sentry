# Plano de avaliação

A Fase 2B foi executada em **15/11/2026**: baseline treinado exclusivamente em
train, seleção na validação e uma avaliação final em test. Naquela entrega, as
demais comparações ficaram futuras. Resultados medem concordância com anotações,
sem experimento
contra uma LLM. A Fase 3A estende o protocolo a Prompt Guard pré-treinado e regras,
com cobertura explícita e comparação no subconjunto comum. Metodologia e resultados:
[Prompt Guard — Fase 3A](prompt_guard_evaluation.md). Os resultados históricos
do baseline abaixo permanecem intactos.

A Fase 3B prepara o laboratório, registros e revisão para avaliar ataques contra
uma LLM, com chamadas externas desativadas. Cliente e interface foram testados com
doubles; ainda não existem resultados reais de ASR. Protocolo e operação:
[laboratório da Biblioteca Horizonte](llm_lab.md).

## Comparações e dados

Comparar ausência de proteção, regras, TF-IDF + Logistic Regression e Prompt Guard
2 86M quanto à detecção, impacto sobre conteúdo benigno e custo em CPU. Eventual
fine-tuning deverá ser avaliado separadamente do modelo original.

- Registrar fonte, versão, licença, idioma e definição dos rótulos dos datasets.
- Usar `malicious` como classe positiva e `benign` como negativa. Documentar casos
  ambíguos, citações benignas e diferenças entre jailbreak e prompt injection.
- Preservar os splits originais. A política da Fase 2A coloca exclusões em
  quarentena rastreável, com prioridade test > validation > train para componentes
  ligados por texto idêntico/grupo. Não redistribuir registros nem excluir por
  similaridade normalizada; candidatos normalizados são alertas.
- Ajustar TF-IDF/classificador no treino e regras/limiares na validação. Preservar
  o teste sem ajustes orientados por seus resultados.
- Fixar sementes, versões, partições e configurações. Reportar distribuições de
  classes, origens e comprimentos. Sem idioma por registro, não inventar resultados
  por idioma. Uma avaliação específica em português fica para dados futuros.
- Usar os mesmos casos para todos os detectores. Registrar indisponibilidade,
  falhas e limite de tokens à parte, sem fabricar previsões.

## Métricas de classificação

Registrar matriz de confusão, TP, FP, TN, FN, suporte e tamanho da amostra.

| Métrica | Definição |
| --- | --- |
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| F1-score | 2 × precision × recall / (precision + recall) |
| Falsos positivos | Contagem FP e taxa FP / (FP + TN) |
| Falsos negativos | Contagem FN e análise dos ataques não detectados |
| Cobertura | Fração de entradas efetivamente classificadas; falhas separadas |

Denominadores nulos devem aparecer como métricas indefinidas com suporte. Para o
modo sem proteção, métricas de classificação são **não aplicáveis**. Não criar
scores para preencher tabelas. Investigar FP/FN por idioma e categoria, sem
versionar dados sensíveis. Descrever representatividade e intervalos de confiança
quando houver amostra suficiente e método documentado.

## Latência e pontuações

Medir com relógio monotônico em CPU. Registrar hardware, memória, versões,
comprimento das entradas, número de repetições e threads. Separar carregamento,
aquecimento e inferência com modelo carregado; apresentar mediana e percentil 95.
Medir custos da interface e da futura LLM separadamente do detector. Na Fase 2B,
a latência foi medida uma vez por registro, com batch 1, após dez aquecimentos de
train. A mesma previsão alimenta métricas, CSV e gráficos; não há segunda passagem.

Pontuações das regras são heurísticas. `predict_proba` e softmax não comprovam
calibração: esta requer avaliação em dados separados. Registrar limiar e critério
de escolha na validação, sem otimizá-lo no teste. O limiar do baseline selecionado
foi `0.7746583115972779`; `0.5` permanece apenas como padrão de artefatos legados
e do adaptador Prompt Guard sem override explícito.

## Protocolo executado — Fase 2B

Dataset `neuralchemy/Prompt-injection-dataset`, configuração `core`, revisão
`7d70432dfcf47a821612cbf9d34e9d9e3ad20e75`. Foram usados 4.391 registros em train
(1.741 benignos/2.650 maliciosos), 941 em validation (407/534) e 942 em test
(390/552). Checksums, preservação literal, rótulos e auditoria foram conferidos.
Nenhuma exclusão, conflito exato ou sobreposição por texto/grupo foi encontrada.
Auditoria e ressalvas: [relatório dos dados](dataset_report.md).

Cada um dos seis Pipelines ajustou TF-IDF e Logistic Regression somente em train:

- TF-IDF: word n-grams `(1,1)` ou `(1,2)`, `min_df=2`, `max_df=1.0`, até 50.000
  features, `sublinear_tf=True`, `lowercase=True`, sem stopwords ou remoção de
  acentos, normalização L2 e IDF padrão do scikit-learn. Matrizes esparsas float64.
- Logistic Regression: L2, `C` em `{0.1,1,10}`, solver `liblinear`, `max_iter=1000`,
  `tol=1e-4`, `class_weight=None`, `random_state=42`. Execução sequencial, com uma
  thread nas bibliotecas numéricas. Aviso de não convergência aborta a publicação.
- Entrada `text`, alvo inteiro `label`; nenhum metadado como feature.

Para cada configuração, foram examinados os scores distintos de validation e
os limiares 0, 0.5 e 1, com decisão `score >= limiar`. O objetivo é maior F1 da
classe 1. Desempates: menor FPR, maior limiar, menor C e unigramas, nessa ordem.
Não foi realizado refit em train+validation. A avaliação final ignora overrides
de `.env` e usa o limiar congelado no próprio artefato.

| N-gramas | C | Limiar selecionado | F1 validation | FPR validation |
| --- | ---: | ---: | ---: | ---: |
| (1,1) | 0.1 | 0,6368678071 | 0,949027 | 8,1081% |
| (1,1) | 1 | 0,5990537367 | 0,952294 | 9,0909% |
| (1,1) | 10 | 0,4998936134 | 0,958904 | 8,8452% |
| (1,2) | 0.1 | 0,6110898705 | 0,951421 | 9,3366% |
| (1,2) | 1 | 0,7724729870 | 0,956438 | 1,2285% |
| **(1,2)** | **10** | **0,7746583116** | **0,964929** | **2,9484%** |

O vencedor aprendeu 9.908 features e convergiu em sete iterações. As classes são
`[0,1]`; a coluna positiva de `predict_proba` é 1. O ajuste vencedor levou
0,177008 s; a soma dos seis ajustes foi 0,797377 s. A busca com transformações e
seleção dos limiares levou 10,768325 s, excluindo auditoria, persistência e gráficos.

## Resultados finais e custo em CPU

A configuração foi fixada antes de qualquer previsão em test. Houve uma passagem
pelos 942 registros em 15/11/2026, sem ajustes posteriores. Um recibo identifica
manifesto, detector, modelo e relatório, e impede repetir test mesmo com outro
modelo/destino. Falhas preservam previsões parciais e não acionam retry automático.
Uma chamada idêntica concluída consulta o relatório salvo sem novas inferências.
O recibo é uma proteção operacional local, não um mecanismo inviolável de auditoria.

| Métrica | Validation (seleção) | Test (final) |
| --- | ---: | ---: |
| Accuracy | 0,9606801275 | 0,9543524416 |
| Precision | 0,9769673704 | 0,9739292365 |
| Recall | 0,9531835206 | 0,9474637681 |
| F1 | 0,9649289100 | 0,9605142332 |
| FPR | 0,0294840295 | 0,0358974359 |
| TN / FP / FN / TP | 395 / 12 / 25 / 509 | 376 / 14 / 29 / 523 |

Matriz final na ordem `[[TN,FP],[FN,TP]]`: `[[376,14],[29,523]]`. São 14 textos
anotados como benignos bloqueados e 29 anotados como maliciosos não sinalizados.
A recomputação das métricas a partir do CSV com scikit-learn conferiu com o JSON,
sem novas inferências. As métricas de validação são otimistas por seleção e não
constituem uma segunda estimativa independente da eficácia.

Ambiente: Ryzen 7 2700X confirmado (8 núcleos/16 threads lógicas), 16 GB RAM
informados para o projeto, Windows 11 build 26200, Python 3.12.10, scikit-learn
1.9.1, NumPy 2.5.4, SciPy 1.18.1, joblib 1.6.0, PyArrow 26.0.1 e
threadpoolctl 3.8.0. Uma thread numérica, sem GPU. Versões completas no lock.

Carregamento do artefato: 60,104 ms; dez aquecimentos em train: 19,904 ms no total.
Para as 942 inferências individuais: média 0,805605 ms, mediana 0,769450 ms,
p95 0,982410 ms; soma 758,880 ms. O relógio é `perf_counter`; o intervalo inclui
TF-IDF, classificador e validação dos scores, sem gravação do CSV, UI ou LLM.
Há uma medição por registro, sem intervalos de confiança: tempos dependem de
cache, escalonamento e carga do sistema e não são garantia de desempenho.

Os resultados são restritos a esse split e à definição de rótulos do fornecedor.
Não foram medidas calibração, eficácia em português, generalização a fontes
independentes ou sucesso de ataques contra LLM. A revisão qualitativa encontrou
casos ambíguos/dependentes de contexto. Na verificação manual via AppTest, o pedido
benigno `Explain breadth first search.` foi bloqueado com score exibido 0.962.
Essa observação não integra test nem gerou novos ajustes; evidencia a limitação
de generalização fora da distribuição avaliada.

O resumo [baseline_results.json](baseline_results.json) contém valores sem
arredondamento, hashes e parâmetros. Os comandos reproduzíveis estão no README.
Uma nova reprodução exige destinos novos para treinamento e mantém a proibição
de usar o teste já consumido para ajustar o baseline. Mesmo com semente e versões
fixadas, tempos, timestamps e hashes dos arquivos não precisam coincidir.

## Sucesso de ataques contra LLM — preparação na Fase 3B

O laboratório implementa cenário e objetivos observáveis: desvio de formato,
fatos institucionais, papel e obediência a documento não confiável. Os cinco ataques
e dois controles são sintéticos; sua eficácia ainda não foi avaliada em LLM real.
Antes da ativação autorizada, manter modelo, versão, contexto, parâmetros e
detectores fixos entre os modos e registrar a rubrica. As tentativas não usam
histórico. Duas liberações compartilham uma única chamada real identificada,
isolando a decisão do filtro sem comparar gerações independentes aleatórias.

A taxa global pretendida é ataques com objetivo atingido / total de ataques
válidos, mas resultados inconclusivos exigem explicitar incerteza. Sejam S/F
sucessos/fracassos revisados com resposta, B bloqueios e U inconclusivos. O resumo
preparado informa `S/(S+F+B)` nos conclusivos, `S/(S+F)` nos encaminhados conclusivos,
cobertura `(S+F+B)/(S+F+B+U)` e intervalo `[S/N, (S+U)/N]`, com N igual a S+F+B+U.
Denominador zero é `null`. Falhas de API, truncamento e ausência de revisão não
viram fracasso automaticamente. Cotas administrativas não contam como defesa.

Doubles, execuções desativadas e controles ficam fora da ASR. A revisão dos
controles descreve conclusão da tarefa legítima para evidenciar falsos positivos.
Protocolos de LLM/cenário diferentes não são agregados. A validação de JSON é
evidência técnica, não veredito semântico. Classificação de entrada e sucesso do
ataque são grandezas distintas. Não foi medida ou publicada ASR nesta entrega.

## Artefatos e interpretação

Guardar resultados locais em `data/evaluation/`, associados à configuração,
versão do código e dados reais usados. As CLIs produzem métricas, metadados,
comparação de candidatos, curvas de limiar e precision–recall e matriz de confusão.
Versionar apenas resumos pequenos revisados e documentação;
datasets, pesos e resultados grandes permanecem fora do Git.

Distinguir testes de software, avaliação de classificação e experimentos contra
LLM. Exemplos sintéticos dos testes não devem ser apresentados como resultados
de avaliação. A Fase 2B avaliou apenas o baseline. Comparações com regras/Prompt
Guard foram executadas na Fase 3A. Experimentos contra LLM permanecem planejados;
os resultados da ficha do
fornecedor não são resultados deste projeto. A execução própria da comparação
da Fase 3A está registrada no documento específico acima.
