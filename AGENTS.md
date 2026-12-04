# Instruções permanentes — PromptSentry

Leia este arquivo antes de trabalhar neste repositório.

## Objetivo e escopo

PoC acadêmica da disciplina SIN 323 — Inteligência Artificial, UFV, para comparar
ausência de proteção, regras e classificadores de prompt injection. Apresentação
prevista para 04/12/2026. Priorize simplicidade, modularidade, reprodutibilidade e
execução em CPU no Windows. Não apresente heurísticas como segurança robusta.

A primeira entrega contemplou infraestrutura, regras e interface local (hoje em
Starlette + Uvicorn). A Fase 2A adicionou aquisição explícita e preparação de
NeurAlchemy/core pela CLI, com revisão SHA, preservação dos splits e quarentena
rastreável. A versão de entrega inclui Defesa em Camadas (`CascadeDetector`),
avaliação offline, laboratório da Biblioteca Horizonte e empacotamento Docker/Railway.
Nunca invente modelos treinados, classificações, métricas ou resultados reais.

## Organização

- `app.py`: ponto de entrada ASGI (Starlette + Uvicorn), sem lógica de detecção.
- `prompt_sentry/web/`: servidor Starlette e interface estática mobile-first.
- `prompt_sentry/detectors/`: interface comum, regras, baseline, Prompt Guard e cascata.
- `prompt_sentry/services/`: pipeline e cliente de LLM OpenAI-compatible.
- `prompt_sentry/lab/`: cenário Biblioteca Horizonte, cotas SQLite WAL e revisão.
- `prompt_sentry/schemas.py` e `config.py`: contratos tipados e configuração.
- `scripts/prepare_data.py`: aquisição, auditoria e exportação de dados; demais
  scripts: interfaces futuras de treinamento e avaliação.
- `tests/`: testes automatizados; `docs/`: documentação em português brasileiro.
- `data/`, `models/` e `.venv/`: conteúdo local, não versionado, salvo `.gitkeep`.

## Qualidade e validação

Use type hints e mantenha as dependências estritamente necessárias. Utilize
`.venv\Scripts\python.exe` para instalar pacotes, executar testes e iniciar a app;
nunca instale pacotes globalmente. Mantenha dependências Transformers separadas
em `requirements-ml.txt` e imports pesados sob demanda. Atualize também
`requirements-lock.txt` ao alterar o ambiente básico. Datasets faz parte das
dependências de dados; isso não autoriza instalar PyTorch/Transformers.
Não baixe modelos ou dados durante análises na aplicação. Aquisição de dados é
permitida apenas pela CLI em tarefas explicitamente autorizadas. Use certificados
confiáveis do sistema, sem desativar a verificação HTTPS.

Na preparação, preserve literalmente texto e metadados originais e não mude
registros entre divisões. Rótulos binários: inteiros 0=benigno e 1=malicioso.
Registre toda exclusão em quarentena com motivo e ID de divisão/índice original.
Para componentes ligados por texto idêntico ou group_id, a prioridade é
test > validation > train. Similaridades normalizadas são alertas, não exclusões.
Não interprete anotações como verdade incontestável. O futuro baseline usa somente
text como entrada e label como alvo, nunca metadados como features.

Valide entradas vazias e indisponibilidade de detectores. Não use fallback
silencioso: se o detector escolhido falhar, não classifique nem encaminhe o texto.
Distinga pontuação heurística, saída do modelo e probabilidade calibrada.

Execute os testes relevantes antes de **cada commit**. Para alterações no código,
execute `.venv\Scripts\python.exe -m pytest`; para dependências, execute também
`-m pip check`. Verifique rotas e interface HTTP via Starlette `TestClient` quando aplicável.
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
