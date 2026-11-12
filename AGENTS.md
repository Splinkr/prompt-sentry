# Instruções permanentes — PromptSentry

Leia este arquivo antes de trabalhar neste repositório.

## Objetivo e escopo

PoC acadêmica da disciplina SIN 323 — Inteligência Artificial, UFV, para comparar
ausência de proteção, regras e classificadores de prompt injection. Apresentação
prevista para 04/12/2026. Priorize simplicidade, modularidade, reprodutibilidade e
execução em CPU no Windows. Não apresente heurísticas como segurança robusta.

A primeira entrega contempla infraestrutura, regras e interface Streamlit.
Treinamento, datasets, fine-tuning e chamadas reais a LLMs exigem tarefas futuras.
Nunca invente modelos treinados, classificações, métricas ou resultados reais.

## Organização

- `app.py`: interface Streamlit, sem lógica de detecção.
- `prompt_sentry/detectors/`: interface comum, regras e adaptadores locais.
- `prompt_sentry/services/`: pipeline e interface futura de LLM.
- `prompt_sentry/schemas.py` e `config.py`: contratos tipados e configuração.
- `scripts/`: interfaces de preparação, treinamento e avaliação.
- `tests/`: testes automatizados; `docs/`: documentação em português brasileiro.
- `data/`, `models/` e `.venv/`: conteúdo local, não versionado, salvo `.gitkeep`.

## Qualidade e validação

Use type hints e mantenha as dependências estritamente necessárias. Utilize
`.venv\Scripts\python.exe` para instalar pacotes, executar testes e iniciar a app;
nunca instale pacotes globalmente. Mantenha dependências Transformers separadas
em `requirements-ml.txt` e imports pesados sob demanda. Não baixe modelos ou dados
automaticamente e não faça chamadas externas durante análises nesta etapa.

Valide entradas vazias e indisponibilidade de detectores. Não use fallback
silencioso: se o detector escolhido falhar, não classifique nem encaminhe o texto.
Distinga pontuação heurística, saída do modelo e probabilidade calibrada.

Execute os testes relevantes antes de **cada commit**. Para alterações no código,
execute `.venv\Scripts\python.exe -m pytest`; para dependências, execute também
`-m pip check`. Verifique interações Streamlit com AppTest quando aplicável.
Não faça commits de código sabidamente quebrado sem autorização expressa.

## Git obrigatório

Após concluir e validar uma etapa funcional ou um conjunto lógico de alterações,
crie um commit local automaticamente, sem pedir autorização a cada commit.
Use Conventional Commits: `feat:`, `fix:`, `refactor:`, `test:`, `docs:` ou `chore:`.
Evite commits excessivamente pequenos; inclua os testes correspondentes ao código.

Antes de adicionar arquivos, examine `git status` e os diffs. Adicione somente
arquivos pertencentes à tarefa e revise `git diff --cached` antes do commit.
Preserve alterações preexistentes do usuário. Não reescreva commits, sobrescreva
trabalho alheio ou execute `git reset --hard`, `git push --force`, limpeza ou outros
comandos destrutivos sem autorização. Mantenha a branch principal `main` e a
identidade Git já configurada; não altere configurações globais.

Nunca versione `.venv`, arquivos `.env`, credenciais, segredos, datasets grandes,
pesos de modelos ou resultados grandes. `.env.example` contém apenas exemplos
sem credenciais. Revise o conteúdo preparado mesmo que exista `.gitignore`.

Trabalhe exclusivamente com Git local. **Não configure remotes, crie repositórios
remotos, publique código ou execute push sem autorização explícita do usuário.**
O nome planejado para o futuro repositório GitHub é `prompt-sentry`.

Ao concluir cada tarefa, informe alterações, testes e resultados, hashes curtos e
mensagens dos commits, branch/estado atual do repositório e pendências.
