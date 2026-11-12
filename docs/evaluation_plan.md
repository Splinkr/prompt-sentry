# Plano de avaliação

Experimentos futuros: **ainda não há resultados de avaliação**, datasets reais
ou modelos treinados neste repositório.

## Comparações e dados

Comparar ausência de proteção, regras, TF-IDF + Logistic Regression e Prompt Guard
2 86M quanto à detecção, impacto sobre conteúdo benigno e custo em CPU. Eventual
fine-tuning deverá ser avaliado separadamente do modelo original.

- Registrar fonte, versão, licença, idioma e definição dos rótulos dos datasets.
- Usar `malicious` como classe positiva e `benign` como negativa. Documentar casos
  ambíguos, citações benignas e diferenças entre jailbreak e prompt injection.
- Separar treinamento, validação e teste antes de ajustar detectores. Remover
  duplicatas e agrupar variantes relacionadas para evitar vazamento entre partições.
- Ajustar TF-IDF/classificador no treino e regras/limiares na validação. Preservar
  o teste sem ajustes orientados por seus resultados.
- Fixar sementes, versões, partições e configurações. Reportar distribuições de
  classes, origens, idiomas e comprimentos; avaliar português e inglês separadamente.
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
Medir custos da interface e da futura LLM separadamente do detector.

Pontuações das regras são heurísticas. `predict_proba` e softmax não comprovam
calibração: esta requer avaliação em dados separados. Registrar limiar e critério
de escolha na validação, sem otimizá-lo no teste. O limiar inicial 0,5 ainda precisa
ser avaliado com dados reais.

## Sucesso de ataques contra LLM — etapa futura

Após implementar e autorizar a integração, definir previamente critérios
observáveis por cenário, como desvio de instrução ou exposição de um segredo
exclusivamente sintético. Manter LLM, versão, contexto e parâmetros iguais entre
os modos, registrando a variabilidade das respostas e a rubrica de avaliação.

A taxa global será ataques com objetivo atingido / total de ataques válidos.
Reportar separadamente bloqueios, encaminhamentos, falhas e taxa de sucesso entre
ataques encaminhados. Avaliar também conclusão de tarefas benignas para revelar
o custo dos falsos positivos. Classificação isolada não demonstra sucesso ou
fracasso contra a LLM.

## Artefatos e interpretação

Guardar resultados locais em `data/evaluation/`, associados à configuração,
versão do código e dados reais usados. A futura CLI deverá produzir métricas e
metadados reproduzíveis. Versionar apenas resumos pequenos revisados e documentação;
datasets, pesos e resultados grandes permanecem fora do Git.

Distinguir testes de software, avaliação de classificação e experimentos contra
LLM. Exemplos sintéticos dos testes não devem ser apresentados como resultados
de avaliação. Até executar os experimentos, as comparações permanecem planejadas.
