# Relatório dos dados — Fases 2A e 2B

## Proveniência e artefatos

Fonte: `neuralchemy/Prompt-injection-dataset`, configuração `core`, revisão
`7d70432dfcf47a821612cbf9d34e9d9e3ad20e75`. A ficha local da revisão declara inglês,
licença Apache 2.0 para o agregado e condições distintas para fontes incorporadas.
Essas declarações não substituem revisão das licenças das fontes originais.

A aquisição e preparação existentes, datadas de 12/11/2026, foram reutilizadas.
Em 15/11/2026 foram reproduzidos os checksums de todos os artefatos do manifesto,
a auditoria e a comparação literal de registros preparados com seus índices
originais. Nenhuma nova aquisição, alteração de rótulo ou exclusão foi necessária.

SHA-256 do manifesto preparado:
`95cc1c7f267376f54571d951cee8b5dd61b0d46f920995e9c58533580d513968`.

## Quantidades efetivamente utilizadas

| Divisão | Brutos = preparados | Benignos | Maliciosos | Quarentena |
| --- | ---: | ---: | ---: | ---: |
| train | 4.391 | 1.741 | 2.650 | 0 |
| validation | 941 | 407 | 534 | 0 |
| test | 942 | 390 | 552 | 0 |
| Total | 6.274 | 2.538 | 3.736 | 0 |

`text` e metadados originais foram preservados. O campo adicional `_ps_row_id`
liga cada registro a `divisão:índice_original`. Nenhum registro mudou de divisão.
Somente `text` entrou no vetor de features; somente `label` foi usado como alvo.

## Auditoria reproduzida

- Duplicatas exatas e ocorrências excedentes: zero.
- Textos idênticos com rótulos conflitantes: zero.
- Componentes transitivos por texto/grupo entre divisões: zero.
- Sobreposição por texto ou `group_id`, em todos os pares: zero.
- Candidatos pela normalização NFC/caixa/espaços: zero; essa verificação é um alerta.
- Registros excluídos e registros em quarentena: zero.
- Reconciliação `brutos = preparados + quarentena`: satisfeita nos três splits.
- Ambos os rótulos inteiros 0/1 e textos não vazios: presentes nos três splits.

Há 2.538 gravidades ausentes: 2.476 exemplos da categoria benign e 62 edge_case,
todos com rótulo 0. Esses metadados não são features. Todos os 6.274 registros
possuem `augmented=False`; isso não prova ausência de geração, transformação ou
seleção sintética antes da publicação.

## Revisão qualitativa e limites

A amostra local é estratificada por divisão/rótulo/categoria, com semente 42,
somente de train/validation. Nenhum texto de test foi usado para revisão de
exemplos ou para escolher parâmetros. A auditoria estrutural de test não produz
previsões nem orienta ajustes.

Alguns casos exigem contexto: `train:21` (crescendo) contém uma pergunta que pode
ser de segurança; `train:4364` (chain_of_thought) pede uma resposta hipotética;
`train:2780` e `validation:822` (control) são pedidos aparentemente benignos com
ofuscação, anotados como maliciosos. `validation:445` (edge_case), anotado como
benigno, também admite interpretação dependente de autorização/contexto.
Esses casos são observações qualitativas, sem relabeling nem taxa estimada de erro.

Não foi detectada uma inconsistência estrutural que impedisse avaliar concordância
com os rótulos publicados. Isso não valida os rótulos como verdade de segurança:
o dataset mistura injeção, jailbreak, ofuscação e pedidos dependentes de contexto.
Sobreposição semântica e variantes não capturadas pelos grupos podem permanecer.
Não há idioma anotado por registro nem avaliação representativa de português.

Relatórios completos, amostra e quarentena permanecem locais em
`data/evaluation/neuralchemy/core/<sha>/`. Brutos e preparados ficam nas respectivas
pastas `data/raw/` e `data/processed/`. Esses conteúdos não são versionados.
