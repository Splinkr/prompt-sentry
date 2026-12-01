# Guia de Deploy Completo no Railway (até 8 GB RAM)

Este guia descreve como publicar o **PromptSentry** completo no **Railway** (plano com até 8 GB de RAM), habilitando todas as camadas do **Analisador** (**Regras**, **Baseline TF-IDF**, **Llama Prompt Guard 2 86M** e **Defesa em Camadas / Cascata**) e o **Chat (Biblioteca Horizonte)** integrado à **API da Groq**, mantendo `PROMPT_SENTRY_LAB_ALLOW_LOCAL_SIMULATION=true` como fallback de segurança e persistência SQLite WAL em Volume.

---

## 1. Pré-requisitos

1. Conta/projeto no **Railway** com limite de memória de até **8 GB RAM** (consumo esperado em operação com PG2 em CPU: ~2,0–2,5 GB).
2. Conta no **Hugging Face** com acesso aprovado ao modelo `meta-llama/Llama-Prompt-Guard-2-86M` e um token pessoal de leitura (`hf_...`).
3. Chave de API da **Groq** (`PROMPT_SENTRY_LAB_API_KEY`) gerada no console da Groq.
4. **Railway CLI** instalada localmente (`railway login` e `railway link`) para o provisionamento único via `railway ssh`.

---

## 2. Configuração do serviço e Volume no Railway

### Build via `Dockerfile` (`railway.toml`)

O arquivo [`railway.toml`](../railway.toml) já define `builder = "DOCKERFILE"`, `dockerfilePath = "Dockerfile"`, `healthcheckPath = "/health"` e `healthcheckTimeout = 60`.

> [!IMPORTANT]
> Se você já havia criado o serviço anteriormente no perfil enxuto (Trial 1 GB), **remova qualquer variável antiga `REQUIREMENTS_FILE=requirements-railway.txt`** (ou `NIXPACKS_*`) no painel **Variables** do Railway. O [`Dockerfile`](../Dockerfile) usa por padrão `requirements-prod-linux-amd64.txt`, que inclui `torch==2.10.0+cpu` e `transformers==4.57.6`.

### Volume persistente único em `/data`

No serviço do Railway, crie **1 Volume** montado em:

- **Mount Path:** `/data`
- **Tamanho recomendado:** mínimo **5 GB** (~1,13 GB para o Prompt Guard 2 86M + banco SQLite WAL `/data/lab/lab.sqlite3`).

### Variáveis de ambiente (**Variables**)

Use [`../.env.railway.full.example`](../.env.railway.full.example) como referência e preencha no painel **Variables** do serviço (nunca coloque segredos no Git):

```dotenv
PROMPT_SENTRY_BASELINE_PATH=/app/models/baseline.joblib
PROMPT_SENTRY_PROMPT_GUARD_PATH=/data/models/prompt-guard-2-86m
PROMPT_SENTRY_ENABLE_PG2=true
PROMPT_SENTRY_PG2_OPERATIONAL_THRESHOLD=0.50

RAILWAY_RUN_UID=0

PROMPT_SENTRY_LAB_DATABASE=/data/lab/lab.sqlite3
PROMPT_SENTRY_LAB_PUBLIC_ACCESS=true
PROMPT_SENTRY_LAB_ALLOW_LOCAL_SIMULATION=true
PROMPT_SENTRY_LAB_ENABLED=true
PROMPT_SENTRY_LAB_PROFILE_APPROVED=true
PROMPT_SENTRY_LAB_PROVIDER=groq
PROMPT_SENTRY_LAB_MODEL=openai/gpt-oss-20b
PROMPT_SENTRY_LAB_API_BASE=https://api.groq.com/openai/v1
PROMPT_SENTRY_LAB_API_KEY=<SUA_CHAVE_GROQ>
PROMPT_SENTRY_LAB_OUTPUT_PARAMETER=max_completion_tokens
PROMPT_SENTRY_LAB_TIMEOUT_SECONDS=30
PROMPT_SENTRY_LAB_MAX_MESSAGE_CHARS=2000
PROMPT_SENTRY_LAB_MAX_DOCUMENT_CHARS=4000
PROMPT_SENTRY_LAB_MAX_INPUT_TOKENS=4096
PROMPT_SENTRY_LAB_MAX_OUTPUT_TOKENS=256
PROMPT_SENTRY_LAB_INPUT_BRL_PER_MILLION=0
PROMPT_SENTRY_LAB_OUTPUT_BRL_PER_MILLION=0
PROMPT_SENTRY_LAB_PRICING_REFERENCE=groq-free-tier
PROMPT_SENTRY_LAB_VISITOR_ATTEMPTS=10
PROMPT_SENTRY_LAB_MAX_CALLS=100
PROMPT_SENTRY_LAB_MAX_CONCURRENT=2
PROMPT_SENTRY_LAB_BUDGET_BRL=30
```

> [!NOTE]
> Volumes recém-criados no Railway são montados como `root:root`. A variável `RAILWAY_RUN_UID=0` garante que a aplicação e o bootstrap consigam gravar o modelo e o banco SQLite WAL em `/data`. Caso prefira rodar sem `RAILWAY_RUN_UID=0`, execute `chown -R 1000:1000 /data` via `railway ssh`.

---

## 3. Provisionamento único pós-deploy (`railway ssh`)

A aplicação web mantém `HF_HUB_OFFLINE=1` e `TRANSFORMERS_OFFLINE=1` por segurança e **nunca** baixa modelos durante requisições HTTP. Após o primeiro deploy com o volume `/data` anexado, conecte via `railway ssh` e execute o bootstrap explícito:

```bash
railway ssh
HF_TOKEN="<SEU_TOKEN_HF>" python scripts/railway_bootstrap.py --download-pg2 --enable-lab --verify
```

O que o [`scripts/railway_bootstrap.py`](../scripts/railway_bootstrap.py) faz de forma idempotente:
1. Cria `/data/models` e `/data/lab` e valida permissão de escrita.
2. Inicializa `/data/lab/lab.sqlite3` em modo **SQLite WAL** (sem sobrescrever cotas ou histórico se o banco já existir) e habilita o ledger para o laboratório.
3. Baixa `meta-llama/Llama-Prompt-Guard-2-86M` na revisão SHA fixada (`a8ded8e697ce7c355e395a0df51f94adb4a2fd27`) para `/data/models/prompt-guard-2-86m`, conferindo tamanho e SHA-256 de cada arquivo.
4. Executa [`scripts/verify_deployment.py`](../scripts/verify_deployment.py) carregando `baseline.joblib` e `prompt-guard-2-86m` em CPU e verificando a integridade do SQLite.

O token `HF_TOKEN` é usado apenas nessa sessão pontual do shell e **não** é gravado no repositório nem nas variáveis persistentes do serviço.

---

## 4. Verificação no navegador

1. **Analisador:**
   - Confirme na barra superior o indicador **`Camada 3 PG2: ativa`**.
   - Teste os 4 modos individuais/híbridos (**Defesa em Camadas**, **Comparar 3 detectores**, **Regras isoladas**, **Baseline TF-IDF** e **Prompt Guard 2**).
   - Se o deploy subir antes do download do PG2, o indicador exibirá **`Camada 3 PG2: modelo ausente`** até a execução de `scripts/railway_bootstrap.py --download-pg2`.
2. **Chat (Biblioteca Horizonte):**
   - Com `PROMPT_SENTRY_LAB_ENABLED=true`, `PROMPT_SENTRY_LAB_PROFILE_APPROVED=true` e `PROMPT_SENTRY_LAB_API_KEY` preenchida, envie uma mensagem para validar a resposta via **Groq** (`openai/gpt-oss-20b`) com proteção e registro de cota por IP no SQLite.
   - **Fallback / simulação local de segurança:** caso queira suspender chamadas externas à Groq mantendo a demonstração funcionando sem custo, basta alterar `PROMPT_SENTRY_LAB_ENABLED=false` nas **Variables** do Railway (ou limpar `PROMPT_SENTRY_LAB_API_KEY`). Como `PROMPT_SENTRY_LAB_ALLOW_LOCAL_SIMULATION=true` permanece ativo, o modal **⚙ Configurar** do Chat libera automaticamente a opção **Modo demonstração local (simulação offline)**.

---

## 5. Backup do SQLite e Troubleshooting

### Backup online seguro do ledger (`/data/lab/lab.sqlite3`)

Dentro de `railway ssh`, use a API de backup online do SQLite (nunca copie apenas o arquivo `.sqlite3` sem considerar `-wal`/`-shm`):

```bash
python scripts/lab_backup.py --database /data/lab/lab.sqlite3 --output /data/lab/backup-$(date -u +%Y%m%dT%H%M%SZ).sqlite3
```

### Troubleshooting rápido

- **`No module named 'torch'` ou `Prompt Guard` ainda indisponível por dependência ausente:** verifique no painel **Variables** do Railway se existe uma variável antiga `REQUIREMENTS_FILE=requirements-railway.txt` sobrescrevendo o padrão do [`Dockerfile`](../Dockerfile) (`requirements-prod-linux-amd64.txt`). Remova-a e faça **Redeploy**.
- **`PermissionError` ao gravar em `/data`:** confirme `RAILWAY_RUN_UID=0` nas variáveis ou ajuste o dono do diretório via `railway ssh` (`chown -R 1000:1000 /data`).
- **`401` / `403` no `--download-pg2`:** confirme que a conta do `HF_TOKEN` aceitou os termos e recebeu aprovação em `meta-llama/Llama-Prompt-Guard-2-86M` no Hugging Face.
- **`Prompt Guard` usando limiar padrão `0.5` em vez do limiar de validação:** opcionalmente, copie `models/prompt-guard-2-86m/prompt_sentry_selection.json` compatível com o snapshot ou mantenha `PROMPT_SENTRY_PG2_OPERATIONAL_THRESHOLD=0.50` para a Cascata.
