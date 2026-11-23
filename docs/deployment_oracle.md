# Guia de Deploy na Oracle Cloud Always Free (Ubuntu 24.04 ARM64)

Este documento descreve o procedimento completo e reproduzível para preparar e operar o **PromptSentry** em uma instância **Oracle Cloud Infrastructure (OCI) Always Free** com arquitetura **ARM64 (`aarch64`)** em **CPU**.

> [!IMPORTANT]
> **Escopo desta fase (4A):** este repositório contém toda a configuração de containerização, reverse proxy HTTPS, persistência e scripts de verificação, porém **nenhum deploy remoto, contratação ou chamada paga à LLM foi executado**. Os passos em ambiente ARM64/Docker devem ser executados e validados no provisionamento real da instância.

---

## 1. Pré-requisitos na Oracle Cloud (OCI)

1. Conta **Oracle Cloud Free Tier / Always Free** ativa na região desejada.
2. **VCN (Virtual Cloud Network)** com sub-rede pública e **Internet Gateway**.
3. **IP público reservado** (ou efêmero associado à VNIC primária) e um **registro DNS tipo `A`** (por exemplo, `promptsentry.seudominio.example`) apontando para esse IP público antes de iniciar o Caddy, para emissão do certificado TLS via Let's Encrypt.
4. **Security List** (ou Network Security Group) da sub-rede configurada com:
   - **Ingress TCP 80** de `0.0.0.0/0` (desafio HTTP-01 ACME e redirecionamento para HTTPS).
   - **Ingress TCP 443** de `0.0.0.0/0` (tráfego HTTPS público via Caddy).
   - **Ingress TCP 22** restrita exclusivamente ao **IP fixo/CIDR do administrador** (`<IP_DO_ADMIN>/32`). **Nunca deixe a porta 22 aberta para `0.0.0.0/0`**.
   - **Porta 8501 bloqueada externamente** (nunca criar regra de ingresso para 8501).
5. Par de chaves SSH Ed25519 ou RSA gerado previamente no computador local do administrador.

---

## 2. Configuração recomendada da instância

| Parâmetro | Valor recomendado |
| --- | --- |
| Forma (Shape) | `VM.Standard.A1.Flex` (Ampere Altra ARM64, Always Free) |
| OCPUs | **2 OCPUs** |
| Memória RAM | **12 GB** |
| Boot Volume | **50 GB** |
| Sistema Operacional | **Ubuntu Server 24.04 LTS Minimal aarch64** (ou padrão ARM64) |
| Execução | Somente CPU (sem GPU) |
| Usuário administrativo padrão | `ubuntu` (UID/GID `1000:1000`) |

### Endurecimento inicial do sistema operacional e firewall

Após conectar via SSH (`ssh -i <chave> ubuntu@<IP_PUBLICO>`):

```bash
sudo apt-get update && sudo apt-get upgrade -y
```

1. **Confirmar autenticação SSH somente por chave** em `/etc/ssh/sshd_config` (ou `/etc/ssh/sshd_config.d/`):
   - `PasswordAuthentication no`
   - `PermitRootLogin no`
   - `PubkeyAuthentication yes`
   Reinicie o serviço SSH se alterar: `sudo systemctl reload ssh`.

2. **Firewall do host (Ubuntu + regras padrão OCI)**:
   As imagens Ubuntu da OCI costumam trazer regras restritivas em `iptables` na chain `INPUT` (com `REJECT` antes do tráfego HTTP/HTTPS). Se utilizar `ufw` ou `iptables`, garanta portas `80/tcp` e `443/tcp` abertas e `22/tcp` restrita ao administrador, **mantendo `8501/tcp` fechada**:

   ```bash
   sudo ufw default deny incoming
   sudo ufw default allow outgoing
   sudo ufw allow from <IP_DO_ADMIN>/32 to any port 22 proto tcp
   sudo ufw allow 80/tcp
   sudo ufw allow 443/tcp
   sudo ufw enable
   sudo ufw status verbose
   ```

   Caso a imagem OCI possua regra `REJECT` explícita em `iptables` bloqueando 80/443 mesmo com Security List e `ufw`, verifique com `sudo iptables -L INPUT -n --line-numbers` e insira as regras de liberação para 80/443 acima da regra `REJECT` (persistindo com `netfilter-persistent` se aplicável).

---

## 3. Compatibilidade Linux ARM64 e recursos estimados

### Auditoria das dependências (Python 3.12.10 / `linux_aarch64`)

A auditoria realizada nos índices do PyTorch CPU e do PyPI confirmou disponibilidade de wheels pré-compilados `linux_aarch64` (`cp312`/`abi3`/`py3-none-any`) para todo o runtime definido em `requirements-prod-linux-arm64.txt`:

| Componente | Versão fixada | Disponibilidade `linux_aarch64` | Observações |
| --- | --- | --- | --- |
| Python | `3.12.10` | `python:3.12.10-slim-bookworm` (`arm64v8`) | Mesma versão patch das Fases 2B/3A; Debian 12 (glibc 2.36 ≥ `manylinux_2_28`) |
| PyTorch CPU | `2.10.0+cpu` | `torch-2.10.0+cpu-cp312-cp312-manylinux_2_28_aarch64.whl` | Índice `https://download.pytorch.org/whl/cpu`; sem CUDA; exige `libgomp1` no Debian `-slim` |
| Transformers | `4.57.6` | `py3-none-any` | Sem Accelerate, torchvision, torchaudio ou SentencePiece |
| Tokenizers | `0.22.2` | `manylinux_2_17_aarch64` (`cp39-abi3`) | Tokenizer rápido oficial; `TOKENIZERS_PARALLELISM=false` no container |
| Safetensors | `0.8.0` | `manylinux_2_17_aarch64` (`cp310-abi3`) | Carregamento offline `use_safetensors=True` |
| Hugging Face Hub + Xet | `0.36.0` + `hf-xet==1.8.0` | `hf_xet-1.8.0-cp38-abi3-manylinux_2_28_aarch64.whl` | `hf-xet` é exigido por marcador `platform_machine == "aarch64"` em `huggingface-hub==0.36.0` (não disparado no Windows `AMD64`) |
| scikit-learn / NumPy / SciPy / joblib | `1.9.1` / `2.5.4` / `1.18.1` / `1.6.0` | Wheels `manylinux_2_27/2_28_aarch64` (`joblib` pure) | Versões exatas mantidas para evitar `InconsistentVersionWarning` em `baseline.joblib` |
| Streamlit e stack web | `1.67.0` (`starlette`, `uvicorn`, `websockets`, `pandas`, `pyarrow`, `pillow`, `protobuf`, `rpds-py`, `watchdog`) | Todos com wheels `manylinux_*_aarch64` ou `py3-none-any` | Healthcheck nativo em `/_stcore/health` (`200 ok`) |
| HTTPX + Truststore | `0.28.1` + `0.10.5` | `py3-none-any` | `truststore` usa OpenSSL do sistema; exige pacote Debian `ca-certificates` |
| SQLite | Biblioteca padrão Python 3.12 + `libsqlite3-0` (Debian 12) | Nativo `aarch64` | Suporte completo a WAL, `BEGIN IMMEDIATE`, `ON CONFLICT DO UPDATE` e `?mode=rw` |

**Incompatibilidades e pontos de atenção documentados:**

- **Alpine Linux (`musllinux`) é incompatível:** `torch==2.10.0+cpu` e `scikit-learn==1.9.1` não oferecem wheels binários `musllinux_aarch64`. Por isso o `Dockerfile` utiliza `python:3.12.10-slim-bookworm` (glibc).
- **Pacote condicional `hf-xet==1.8.0`:** o ambiente Windows não instala `hf-xet` porque `platform.machine()` retorna `"AMD64"`. Em Linux ARM64 (`aarch64`), `huggingface-hub==0.36.0` exige `hf-xet<2.0.0,>=1.1.3`. Ele foi incluído em `requirements-prod-linux-arm64.txt` para que `pip check` passe sem alterações nas versões dos demais 57 pacotes. Em runtime, `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1` e `HF_HUB_DISABLE_XET=1` mantêm o funcionamento 100% offline.
- **Carregamento cross-OS de `baseline.joblib`:** o modelo TF-IDF + Logistic Regression foi serializado no Windows (`AMD64`, little-endian, arrays `float64`/`int64`/`int32`) com as mesmas versões de `scikit-learn`/`numpy`/`scipy`/`joblib`. Embora a compatibilidade teórica em Linux `aarch64` little-endian seja esperada, **não foi executada validação prática em hardware ARM64 nesta etapa**.

### Recursos estimados na instância (2 OCPUs · 12 GB RAM · 50 GB disco)

| Recurso | Estimativa de uso típico | Limites configurados no Compose | Folga aproximada |
| --- | --- | --- | --- |
| Disco | SO (~4 GB) + imagens Docker (~1,8–2,5 GB) + modelos (~1,06 GiB) + SQLite/logs (< 0,5 GB) ≈ **7,5–9 GB** | Logs rotacionados (`json-file`, `10m` × `5` por serviço ≈ máx. 100 MB) | > 40 GB livres de 50 GB |
| RAM | SO (~0,4 GB) + Caddy (~40–80 MB) + Python/Streamlit/Baseline (~0,3–0,5 GB) + Prompt Guard 86M CPU (~1,0–1,6 GB em uso) ≈ **1,8–2,6 GB** | `promptsentry`: `mem_limit: 6g` (`mem_reservation: 2g`); `caddy`: `mem_limit: 256m` | > 5,7 GB livres no teto |
| CPU | `OMP_NUM_THREADS=1`, `OPENBLAS_NUM_THREADS=1`, `MKL_NUM_THREADS=1`, `torch.set_num_threads(1)` | `promptsentry`: `cpus: "1.75"`; `caddy`: `cpus: "0.25"` | Soma exatamente 2.00 vCPUs |

> [!NOTE]
> As estimativas de RAM e latência em ARM64 são projeções de engenharia baseadas no tamanho do modelo (`1,13 GB` em safetensors) e no footprint do runtime Python; a latência real da CPU Ampere Altra só poderá ser medida após o deploy na instância.

---

## 4. Instalação do Docker Engine e Docker Compose (Ubuntu 24.04 ARM64)

Execute os comandos oficiais da Docker para Ubuntu (`noble` / 24.04 `arm64`):

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl

sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

sudo usermod -aG docker "$USER"
```

Encerre a sessão SSH e conecte novamente para aplicar o grupo `docker`. Em seguida valide:

```bash
uname -m
docker --version
docker compose version
```

`uname -m` deve imprimir `aarch64`.

---

## 5. Transferência segura do projeto

No servidor, crie o diretório de implantação com permissões restritas:

```bash
mkdir -p ~/promptsentry/models ~/promptsentry/data/lab ~/promptsentry/backups
chmod 750 ~/promptsentry ~/promptsentry/data ~/promptsentry/data/lab ~/promptsentry/backups
```

Na máquina local (Windows PowerShell, na raiz `SIN323`), gere um pacote limpo **somente dos arquivos versionados pelo Git** (sem `.venv`, `.env`, dados, pesos ou bancos) e transfira por `scp`:

```powershell
git archive --format=tar.gz -o promptsentry-src.tar.gz HEAD
scp -i <chave> promptsentry-src.tar.gz ubuntu@<IP_PUBLICO>:~/
Remove-Item promptsentry-src.tar.gz
```

No servidor Ubuntu:

```bash
tar -xzf ~/promptsentry-src.tar.gz -C ~/promptsentry
rm -f ~/promptsentry-src.tar.gz
cd ~/promptsentry
ls -la
```

Confirme que não existem arquivos `.env`, `data/lab/*.sqlite3` ou `models/*.joblib` dentro do pacote transferido.

---

## 6. Provisionamento manual e seguro dos modelos

**Regra:** nunca inclua pesos na imagem Docker, nunca publique pesos ou tokens no Git e nunca embuta credenciais HF na imagem.

### Opção A (recomendada): transferência binária direta dos artefatos já verificados

Esta opção preserva exatamente todos os checksums das Fases 2B e 3A, **incluindo os finais de linha CRLF de `models/prompt-guard-2-86m/prompt_sentry_snapshot.json`** (`1.398` bytes, SHA-256 `39a5c136739dfc3de3ee535f089be37096257874c6793cda8c2f7ae4913c894e`), necessários para que `prompt_sentry_selection.json` valide automaticamente o limiar congelado `0.0007189298048615456`.

No computador local (Windows PowerShell, na raiz `SIN323`):

```powershell
# Empacota em modo binário, excluindo o diretório interno .cache do Hugging Face
tar --exclude=".cache" -cf models-bundle.tar -C models baseline.joblib prompt-guard-2-86m
scp -i <chave> models-bundle.tar ubuntu@<IP_PUBLICO>:~/
Remove-Item models-bundle.tar
```

No servidor Ubuntu:

```bash
tar -xf ~/models-bundle.tar -C ~/promptsentry/models
rm -f ~/models-bundle.tar
```

Verifique os hashes SHA-256 esperados no servidor:

```bash
cd ~/promptsentry
sha256sum \
  models/baseline.joblib \
  models/prompt-guard-2-86m/config.json \
  models/prompt-guard-2-86m/tokenizer.json \
  models/prompt-guard-2-86m/tokenizer_config.json \
  models/prompt-guard-2-86m/special_tokens_map.json \
  models/prompt-guard-2-86m/model.safetensors \
  models/prompt-guard-2-86m/README.md \
  models/prompt-guard-2-86m/LICENSE \
  models/prompt-guard-2-86m/USE_POLICY.md \
  models/prompt-guard-2-86m/prompt_sentry_snapshot.json \
  models/prompt-guard-2-86m/prompt_sentry_selection.json
```

Valores oficiais esperados:

| Arquivo | Bytes | SHA-256 |
| --- | ---: | --- |
| `models/baseline.joblib` | `169972` | `a43afef7a3692e8489423b3f0bfceaaef98dbf999042226c72ebbe36a715a5ea` |
| `models/prompt-guard-2-86m/config.json` | `871` | `cd54ac39a1f2c3c5146bd5295b34038f8b4d9069e2f844450da014a523bb7653` |
| `models/prompt-guard-2-86m/tokenizer.json` | `16351353` | `3e7e96867c2acdd575f0862c74822e05d1d15b93d9d9a4a2144b1ce83ae3339f` |
| `models/prompt-guard-2-86m/tokenizer_config.json` | `19674` | `fa09cf22b9d723377f95706967f789ca1a8267e1412385705e1ed51ce0559189` |
| `models/prompt-guard-2-86m/special_tokens_map.json` | `286` | `9463f61e1b109a8eb4688b829260d7c6b1e6dff04c98ff7269bb89e2b92369b9` |
| `models/prompt-guard-2-86m/model.safetensors` | `1115268200` | `e72017dbbe89c1232dcbc4a74ce0c389db5b468c42afd05850347b2a8c5f6b09` |
| `models/prompt-guard-2-86m/README.md` | `19046` | `5d2a3e0c46397609a784a5034dc823da408aa8b5a414828609f32dc18ee16933` |
| `models/prompt-guard-2-86m/LICENSE` | `7554` | `73755cee886613ae3135140882289e0a4955d5f0e90f8b1c1ffc962aa9082917` |
| `models/prompt-guard-2-86m/USE_POLICY.md` | `5796` | `5ae40fe842b87b5773c47cfd25992a496cc09b17cbb246968762f06352d89270` |
| `models/prompt-guard-2-86m/prompt_sentry_snapshot.json` | `1398` | `39a5c136739dfc3de3ee535f089be37096257874c6793cda8c2f7ae4913c894e` |
| `models/prompt-guard-2-86m/prompt_sentry_selection.json` | `3844` | `a29290a30bb6bf360adf94c7a83b19f31a72d4d6fd1238a00536177c0ba10557` |

### Opção B (alternativa): download direto do Prompt Guard no host

Caso o snapshot oficial ainda não esteja disponível localmente, execute a aquisição autenticada **fora da imagem Docker** em um ambiente Python temporário com `huggingface-hub` e `truststore`, utilizando uma conta com acesso aprovado ao repositório `meta-llama/Llama-Prompt-Guard-2-86M`:

```bash
python3 -m venv /tmp/hf-acq
/tmp/hf-acq/bin/pip install --no-cache-dir huggingface-hub==0.36.0 truststore==0.10.5
/tmp/hf-acq/bin/hf auth login
/tmp/hf-acq/bin/python scripts/prepare_prompt_guard.py download \
  --revision a8ded8e697ce7c355e395a0df51f94adb4a2fd27 \
  --output ~/promptsentry/models/prompt-guard-2-86m
/tmp/hf-acq/bin/hf auth logout
rm -rf /tmp/hf-acq ~/.cache/huggingface
```

> [!NOTE]
> Como `prompt_sentry_snapshot.json` contém `created_at_utc` e `snapshot_sha256` varia conforme o manifesto gerado, um novo download exigirá transferir ou manter apenas o arquivo `prompt_sentry_selection.json` compatível caso queira reutilizar o limiar `0.0007189298048615456` (ou configurar explicitamente em `PROMPT_SENTRY_MODEL_THRESHOLD` se desejar testar outro ponto). Para preservar exatamente o manifesto e os hashes históricos, prefira a **Opção A**.

Ajuste as permissões somente leitura para o diretório de modelos:

```bash
chmod -R a-w ~/promptsentry/models
find ~/promptsentry/models -type d -exec chmod 555 {} +
find ~/promptsentry/models -type f -exec chmod 444 {} +
```

---

## 7. Configuração dos volumes persistentes e ledger SQLite WAL

O `docker-compose.yml` mapeia quatro volumes persistentes:

| Origem (Host / Volume Docker) | Destino no Container | Modo | Finalidade |
| --- | --- | --- | --- |
| `./models` | `/app/models` | `:ro` | Pesos `baseline.joblib` e `prompt-guard-2-86m` imutáveis em produção |
| `./data/lab` | `/app/data/lab` | `rw` | Diretório completo do ledger `lab.sqlite3` + `-wal` + `-shm` |
| `caddy_data` | `/data` | `rw` | Certificados TLS e chaves ACME gerenciados pelo Caddy |
| `caddy_config` | `/config` | `rw` | Estado de configuração em execução do Caddy |

### Regras críticas para SQLite WAL em container

- **Nunca utilize `tmpfs`** para `/app/data/lab`: todas as cotas, reservas, leases e registros devem sobreviver a reinicializações.
- **Monte o diretório `./data/lab` inteiro**, nunca apenas o arquivo `lab.sqlite3`. O modo WAL cria arquivos irmãos (`lab.sqlite3-wal` e `lab.sqlite3-shm`) no mesmo diretório.
- O UID/GID dentro do container `promptsentry` é `1000:1000` (coincidente com o usuário `ubuntu` padrão). Garanta a propriedade correta no host antes da primeira inicialização:

```bash
sudo chown -R 1000:1000 ~/promptsentry/data/lab
chmod 750 ~/promptsentry/data/lab
```

### Inicialização única do ledger e emissão de códigos

Construa a imagem primeiro (Etapa 9) ou execute via `docker compose run --rm --no-deps promptsentry`:

```bash
cd ~/promptsentry
docker compose --env-file deploy/.env.prod build
docker compose --env-file deploy/.env.prod run --rm --no-deps promptsentry \
  python scripts/lab_admin.py init
docker compose --env-file deploy/.env.prod run --rm --no-deps promptsentry \
  python scripts/lab_admin.py status
```

Para emitir códigos individuais de visitante (o código secreto aparece uma única vez no terminal e não é armazenado em claro no banco):

```bash
docker compose --env-file deploy/.env.prod run --rm --no-deps promptsentry \
  python scripts/lab_admin.py issue-code
```

- `init` grava `enabled=0` e os limites da Fase 3B (`10` tentativas/código, `100` chamadas globais, `2` simultâneas, orçamento estimado `R$ 30`, lease `120 s`).
- A interface web não expõe comandos de administração (`init`, `issue-code`, `revoke-code`, `enable`, `disable`, `export`). Toda administração ocorre exclusivamente por SSH + CLI local.

---

## 8. Configuração de HTTPS com Caddy e segurança de rede

1. Crie o arquivo de ambiente de produção a partir do modelo sem segredos:

```bash
cd ~/promptsentry
cp deploy/.env.prod.example deploy/.env.prod
chmod 600 deploy/.env.prod
```

2. Edite `deploy/.env.prod` preenchendo **apenas**:
   - `PROMPT_SENTRY_DOMAIN=<seu-subdominio.exemplo.com>`
   - `PROMPT_SENTRY_ACME_EMAIL=<seu-email@exemplo.com>`

   Mantenha inalterados:
   - `PROMPT_SENTRY_LAB_ENABLED=false`
   - `PROMPT_SENTRY_LAB_PROFILE_APPROVED=false`
   - `# PROMPT_SENTRY_MODEL_THRESHOLD=` (comentada, preservando os limiares dos modelos; **nunca** deixe como `PROMPT_SENTRY_MODEL_THRESHOLD=` vazia).
   - Credenciais e tarifas vazias até autorização formal futura.

3. Arquitetura de segurança aplicada pelo stack:
   - **Portas 80 e 443 públicas** servidas apenas pelo `caddy` (com redirecionamento automático HTTP→HTTPS, TLS 1.2/1.3 Let's Encrypt, HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` e limite de corpo `1MB`).
   - **Porta 8501 não pública:** `promptsentry` usa apenas `expose: ["8501"]` e não possui `ports:` no `docker-compose.yml`, sendo acessível somente pelo Caddy pela rede privada interna.
   - **Isolamento de egress (`internal: true`):** a rede Docker `backend` tem `internal: true`. O container `promptsentry` não possui rota de saída para a internet pública enquanto permanecer nessa configuração padrão.
   - **Privilégios mínimos:** container não root (`promptsentry`), `cap_drop: ["ALL"]`, `no-new-privileges:true`, Streamlit com `client.toolbarMode=minimal` e `client.showErrorDetails=none`.
   - **Ativação futura de LLM (fora do escopo da Fase 4A):** exigiria autorização prévia do operador, saldo pré-pago com recarga automática desativada, preenchimento seguro de provedor/modelo/base HTTPS/tarifas/chave em `deploy/.env.prod`, habilitação persistente via `scripts/lab_admin.py enable` e uso explícito do override `deploy/docker-compose.llm-egress.yml`. **Não ative nesta etapa.**

---

## 9. Comandos para inicializar, reiniciar e acompanhar logs

Sempre execute a partir de `~/promptsentry` especificando `--env-file deploy/.env.prod`:

```bash
cd ~/promptsentry

# Validar o Compose expandido (sem iniciar)
docker compose --env-file deploy/.env.prod config

# Build da imagem ARM64 (sem cache após alterações de dependências)
docker compose --env-file deploy/.env.prod build

# Subir em segundo plano (aguarda healthcheck de promptsentry antes do caddy)
docker compose --env-file deploy/.env.prod up -d

# Verificar estado e healthchecks
docker compose --env-file deploy/.env.prod ps

# Reiniciar serviços preservando volumes e cotas SQLite
docker compose --env-file deploy/.env.prod restart

# Inspecionar logs recentes (rotação configurada: máx. 10 MB × 5 arquivos/serviço)
docker compose --env-file deploy/.env.prod logs --tail=100 -f
```

---

## 10. Verificação completa pós-deploy

Execute os checks abaixo na instância Oracle Cloud após subir os containers:

1. **Confirmar que a porta 8501 não está exposta publicamente**:
   ```bash
   sudo ss -tulpn | grep -E ':(80|443|8501)\b'
   ```
   Apenas as portas `80` e `443` (Caddy / `docker-proxy`) devem aparecer vinculadas a interfaces externas. A porta `8501` **não** pode estar listada no host.

2. **Auditoria interna no container (`verify_deployment.py`)**:
   ```bash
   docker compose --env-file deploy/.env.prod exec promptsentry \
     python scripts/verify_deployment.py --load-models --require-db --require-lab-disabled
   ```
   Deve retornar código `0`, `status: "ok"`, `torch_cuda: null`, `journal_mode: "wal"`, `integrity: "ok"`, `env_enabled: false`, `db_enabled: false`, e hashes/limiares idênticos aos das Fases 2B e 3A.

3. **Saúde interna e resposta HTTPS pública**:
   ```bash
   docker compose --env-file deploy/.env.prod exec promptsentry \
     python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health').read())"
   curl -I https://"$PROMPT_SENTRY_DOMAIN"/_stcore/health
   ```
   Ambos devem responder `200 OK` (no `curl`, com certificado válido Let's Encrypt e cabeçalho `Strict-Transport-Security`).

4. **Teste de persistência após reinicialização**:
   - Na interface web (`https://<dominio>`), acesse a aba **Analisador** e teste o modo Regras, Baseline e Prompt Guard.
   - Acesse a aba **Laboratório**, execute uma tentativa com um código emitido e observe registro local com chamada desativada.
   - Execute `docker compose --env-file deploy/.env.prod restart promptsentry`, aguarde `healthy`, e confirme via `scripts/lab_admin.py status` (ou "Consultar meu histórico" na UI) que tentativas consumidas e `enabled: false` foram preservadas.

5. **Checklist de validações ainda pendentes de execução em ARM64/Docker** (não executadas localmente no host Windows):
   - [ ] Build real da imagem em `linux/arm64` com `requirements-prod-linux-arm64.txt` e `pip check`.
   - [ ] Carregamento cross-OS de `models/baseline.joblib` (treinado em Windows `AMD64`) dentro do container `aarch64` sem `InconsistentVersionWarning`.
   - [ ] Inferência real do `Llama-Prompt-Guard-2-86M` em CPU Ampere Altra (`2 OCPUs`) e observação do consumo de RAM e latência.
   - [ ] Healthcheck do Docker, proxy WebSocket do Streamlit atrás do Caddy e emissão real de certificado ACME/TLS.

---

## 11. Backup e recuperação do banco SQLite WAL

**Nunca copie apenas `lab.sqlite3` usando `cp` enquanto o container está gravando sem incluir `-wal`/`-shm` ou sem usar a API de backup do SQLite**, pois transações confirmadas recentes podem estar apenas no arquivo `-wal`.

### Backup online seguro (sem parar a aplicação)

```bash
cd ~/promptsentry
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
docker compose --env-file deploy/.env.prod exec -T promptsentry \
  python scripts/lab_backup.py --output "/app/data/lab/backup-${STAMP}.sqlite3"
mv ~/promptsentry/data/lab/backup-${STAMP}.sqlite3 ~/promptsentry/backups/
sha256sum ~/promptsentry/backups/backup-${STAMP}.sqlite3
```

Copie o arquivo de `~/promptsentry/backups/` para fora da instância por `scp` e mantenha `chmod 600` (contém textos e registros do laboratório, nunca chaves de API ou códigos em claro).

### Restauração segura

```bash
cd ~/promptsentry
BACKUP_FILE=~/promptsentry/backups/backup-<TIMESTAMP>.sqlite3

# 1. Valide o arquivo de backup antes de interromper o serviço
docker compose --env-file deploy/.env.prod run --rm --no-deps \
  -v "${BACKUP_FILE}:/tmp/restore-check.sqlite3:ro" promptsentry \
  python -c "import sqlite3; c=sqlite3.connect('file:/tmp/restore-check.sqlite3?mode=ro', uri=True); assert c.execute('PRAGMA user_version').fetchone()[0]==1; assert c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'; print('backup ok')"

# 2. Pare somente o container da aplicação para liberar locks WAL/SHM
docker compose --env-file deploy/.env.prod stop promptsentry

# 3. Arquive os arquivos atuais (inclusive -wal e -shm) antes de substituir
mkdir -p ~/promptsentry/backups/pre-restore
mv -f ~/promptsentry/data/lab/lab.sqlite3* ~/promptsentry/backups/pre-restore/ 2>/dev/null || true

# 4. Restaure o backup validado e garanta propriedade UID/GID 1000
cp "${BACKUP_FILE}" ~/promptsentry/data/lab/lab.sqlite3
sudo chown 1000:1000 ~/promptsentry/data/lab/lab.sqlite3
chmod 640 ~/promptsentry/data/lab/lab.sqlite3

# 5. Suba novamente e valide WAL, integridade e cotas preservadas
docker compose --env-file deploy/.env.prod up -d promptsentry
docker compose --env-file deploy/.env.prod exec promptsentry \
  python scripts/verify_deployment.py --require-db --require-lab-disabled
```

---

## 12. Procedimento de atualização e desligamento de emergência

### Atualização segura da aplicação

1. Realize um backup online do banco SQLite (Seção 11).
2. Transfira a nova versão do código (via `git archive` + `scp`, preservando `deploy/.env.prod`, `models/` e `data/lab/`).
3. Reconstrua e reinicie os containers:
   ```bash
   cd ~/promptsentry
   docker compose --env-file deploy/.env.prod build
   docker compose --env-file deploy/.env.prod up -d
   docker compose --env-file deploy/.env.prod exec promptsentry \
     python scripts/verify_deployment.py --load-models --require-db --require-lab-disabled
   ```
4. Em caso de falha na nova versão, restaure o código anterior, reconstrua a imagem e valide com `verify_deployment.py` sem apagar `./data/lab`.

### Desligamento de emergência

Execute na ordem abaixo conforme a gravidade do incidente (**sem apagar o ledger `lab.sqlite3`**):

1. **Desativação persistente imediata de novas chamadas no ledger** (caso o laboratório esteja habilitado):
   ```bash
   cd ~/promptsentry
   docker compose --env-file deploy/.env.prod exec promptsentry \
     python scripts/lab_admin.py disable
   ```
2. **Revogação de código específico comprometido** (usando o `visitor_id` registrado em `status`):
   ```bash
   docker compose --env-file deploy/.env.prod exec promptsentry \
     python scripts/lab_admin.py revoke-code --visitor-id <VISITOR_ID>
   ```
3. **Parada completa dos containers HTTP/aplicação** (preserva os volumes `./data/lab`, `./models` e `caddy_data`):
   ```bash
   cd ~/promptsentry
   docker compose --env-file deploy/.env.prod down
   ```
4. **Bloqueio de rede no host (se necessário cortar acesso externo imediatamente)**:
   ```bash
   sudo ufw deny 80/tcp
   sudo ufw deny 443/tcp
   ```
   Se houver chave de API externa configurada no provedor, revogue também a chave diretamente no painel do provedor.
