# Secure Chat — Projeto de Redes

<img src="docs/img/logo-secure-chat.png" alt="Secure Chat — cadeado estilizado, logo do projeto" width="120" />

Chat em tempo real com foco em segurança e privacidade, desenvolvido para a
disciplina de Redes (Engenharia de Software). O backend parte de um fork
saneado de [asafebxd/MessageWebApp](https://github.com/asafebxd/MessageWebApp)
(ver atribuição abaixo).

## Status

🚧 Em desenvolvimento. Etapas concluídas:

- [x] **Etapa 0** — Modelo de ameaças ([`docs/00-modelo-ameacas.md`](docs/00-modelo-ameacas.md))
- [x] **Etapa 1** — Saneamento do projeto base ([`docs/01-baseline-seguranca.md`](docs/01-baseline-seguranca.md))
- [x] **Etapa 2** — Autenticação e autorização ([`docs/02-autenticacao-autorizacao.md`](docs/02-autenticacao-autorizacao.md))
- [x] **Etapa 3** — Camada de comunicação: protocolo próprio sobre WebSocket ([`docs/03-protocolo.md`](docs/03-protocolo.md))
- [x] **Etapa 4a** — TLS, proxy reverso (Caddy) e origem única ([`docs/04-tls-e-proxy.md`](docs/04-tls-e-proxy.md))
- [x] **Etapa 4b-1** — Criptografia ponta a ponta, núcleo ([`docs/05-e2ee.md`](docs/05-e2ee.md))
- [x] **Etapa 4b-2** — E2EE: composição da sala (sair, remover, transferir o dono, trocar a chave) ([`docs/05-e2ee.md`](docs/05-e2ee.md) §11)
- [x] **Etapa 5, Parte A** — Privacidade: mensagens efêmeras e retenção, nome da sala cifrado e assinado pelo dono, CSRF, banimentos, logs e metadados ([`docs/06-privacidade.md`](docs/06-privacidade.md), [`docs/05-e2ee.md`](docs/05-e2ee.md) §12)
- [x] **Etapa 5, Partes B e C** — Frontend com E2EE no navegador ([`docs/07-frontend.md`](docs/07-frontend.md); andamento em [`docs/status-5.md`](docs/status-5.md))
- [x] **Etapa 6** — Validação comparativa (matriz de ataques), endurecimento e implantação ([`docs/09-validacao-comparativa.md`](docs/09-validacao-comparativa.md), [`docs/08-implantacao.md`](docs/08-implantacao.md))
- [ ] Etapa 7 — Entrega

> **Importante**: desde a Etapa 4a, tudo passa por uma **origem única
> `https://localhost`**, servida pelo Caddy, que termina o TLS: página em
> `/`, API em `/api/*`, tempo real em `wss://localhost/ws`. Backend e banco
> não publicam portas. **O TLS termina no proxy**: proxy, backend e banco
> ainda veem senha e mensagens em claro, e as mensagens ficam em claro no
> banco. Só a criptografia ponta a ponta (Etapa 4b) resolve isso. O
> `POST /messages` foi removido na Etapa 3; o envio é só pelo WebSocket
> ([`docs/03-protocolo.md`](docs/03-protocolo.md) §10).

## Estrutura

```
secure-chat/
├── docs/
│   ├── 00-modelo-ameacas.md          # Etapa 0
│   ├── 01-baseline-seguranca.md      # Etapa 1 — registro antes/depois
│   ├── 02-autenticacao-autorizacao.md # Etapa 2
│   ├── 03-protocolo.md           # Etapa 3 — especificação do protocolo
│   ├── 04-tls-e-proxy.md         # Etapa 4a — TLS, proxy e origem única
│   ├── 05-e2ee.md                # Etapas 4b-1, 4b-2 e 5 — criptografia ponta a ponta e troca da chave
│   ├── 06-privacidade.md         # Etapa 5 — efêmeras, nome cifrado, CSRF, metadados e logs
│   ├── 07-frontend.md            # Etapa 5 — frontend: arquitetura, chaves, CSP, limites
│   ├── 08-implantacao.md         # Etapa 6 — produção, endurecimento, firewall, backups
│   └── 09-validacao-comparativa.md # Etapa 6 — matriz "antes e depois" e limitações
├── proxy/
│   ├── Caddyfile                 # proxy reverso, política TLS, CSP do frontend
│   └── Caddyfile.prod            # perfil de produção (domínio + Let's Encrypt)
├── scripts/
│   ├── export-ca.sh              # exporta a raiz da CA local do Caddy
│   ├── verify-tls.sh             # provas da Etapa 4a contra a stack no ar
│   ├── verify-e2ee.sh            # provas das Etapas 4b-1, 4b-2 e 5 (E2EE, rotação, efêmeras, nome, logs)
│   ├── verify-frontend.sh        # provas do frontend (build, dist, src, dependências, CSP)
│   ├── verify-hardening.sh       # Etapa 6 — endurecimento dos contêineres e portas
│   ├── painel-ataques.sh         # painel de ataques ao vivo (apresentação)
│   └── compare/                  # Etapa 6 — stack do original e matriz de ataques
├── attacks/                       # Etapa 6 — cliente de ataque (socket.io-client, ws)
│   └── painel/                    # painel de ataques ao vivo, em 127.0.0.1:9000
├── deploy/                        # Etapa 6 — modelos: firewall, WireGuard, checklist (NÃO aplicados)
├── docker-compose.prod.yml        # Etapa 6 — perfil de produção (override)
├── shared/e2ee/                   # núcleo E2EE isomórfico (Node, ws-client e navegador)
├── frontend/                      # React + Vite: src/, tests/ (vitest), e2e/ (Playwright), Dockerfile
├── backend/
│   ├── server.js                  # ponto de entrada (sobe o createServer)
│   ├── createServer.js            # HTTP (Express) + tempo real (/ws), mesma sessão
│   ├── app.js                     # montagem do Express (rotas, middlewares)
│   ├── realtime/                  # protocolo sobre WebSocket: upgrade, conexão, pacotes, salas
│   ├── db.js                      # pool único de conexão ao Postgres
│   ├── config/session.js          # sessão no servidor (express-session + Postgres)
│   ├── middleware/                # requireAuth, requireRoomMember, validate, errorHandler
│   ├── validation/schemas.js      # schemas zod de cada rota
│   ├── routes/
│   ├── helpers/
│   ├── tests/                     # testes de ataque (jest + supertest + ws)
│   ├── tools/ws-client.js         # cliente de referência do protocolo (CLI)
│   ├── database/
│   │   ├── migrations.sql
│   │   └── seeds.sql
│   ├── .env.example
│   ├── Dockerfile
│   └── package.json
├── docker-compose.yml             # proxy (único publicado), backend e banco
├── docker-compose.test.yml        # Postgres descartável para os testes
└── .gitignore
```

O frontend React do projeto original não foi reaproveitado: o `frontend/`
é novo (Etapa 5) e segue o contrato da
[Etapa 3](docs/03-protocolo.md#10-mudanças-de-contrato-para-o-frontend) e as
regras de E2EE do `ws-client`.

**Como abrir no navegador:** suba a stack (abaixo), exporte a CA local com
`scripts/export-ca.sh certs/caddy-local-root.crt`, importe esse certificado
no navegador como autoridade (passo a passo em
[`docs/07-frontend.md`](docs/07-frontend.md) §1) e abra `https://localhost`.
Crie a conta, depois o cofre (senha de cifragem DIFERENTE da de login; não
há recuperação).

## Como rodar

### Opção 1: Docker (recomendado)

```bash
cp backend/.env.example backend/.env
# edite backend/.env com valores reais — em especial SESSION_SECRET
# (mínimo 32 caracteres; o servidor não sobe com o placeholder) e DB_PASSWORD
docker compose --env-file backend/.env up --build
```

O `--env-file` faz o banco nascer com a mesma senha que o backend usa
(sem ele, o compose recusa subir: `DB_PASSWORD` é obrigatório). O único
serviço publicado é o **proxy**, em `127.0.0.1:80` (redireciona) e
`127.0.0.1:443`. Backend e banco ficam só na rede interna do compose, e o
backend roda como usuário sem privilégios (`node`).

O certificado de `https://localhost` vem da **CA local do Caddy**. Exporte a
raiz e use-a nos clientes (a verificação nunca é desligada):

```bash
scripts/export-ca.sh                                   # → certs/caddy-local-root.crt
curl --cacert certs/caddy-local-root.crt https://localhost/api/health   # {"status":"ok"}
scripts/verify-tls.sh                                  # provas de TLS e da origem única
```

Para testar o chat pelo terminal (com usuário e sala já criados):

```bash
CHAT_PASSWORD='sua-senha' node backend/tools/ws-client.js --server https://localhost/api \
  --ca certs/caddy-local-root.crt --origin https://localhost --email voce@example.com --room 1
```

Comandos dentro do cliente: `/members`, `/safety <id>`, `/trust <id>`,
`/approve <id>`, `/keys` e, desde a Etapa 4b-2, `/kick <id>` (remove e troca
a chave), `/leave`, `/rotate`, `/owner <id>` e `/invite` (convite novo). Quando
alguém sai, o envio fica bloqueado até a chave ser trocada, o que o cliente
faz sozinho se tiver a chave atual ([`docs/05-e2ee.md`](docs/05-e2ee.md) §11.4).
Desde a Etapa 5: `/ttl <1min|1h|24h|7d|off>` (as próximas mensagens
expiram), `/retention <segundos|off>`, `/bans`, `/unban <id>` e
`/rename <nome>` (os três últimos e a retenção, só o dono; o nome vai
cifrado e assinado pelo dono: o cliente só o mostra com a assinatura do
dono atual, senão "Sala #id (nome não verificado)") —
[`docs/06-privacidade.md`](docs/06-privacidade.md).

Para derrubar: `docker compose --env-file backend/.env down` (sem `-v`,
preserva o banco e a CA local).

> Vindo de uma etapa anterior? O schema mudou (Etapa 2: tabela de sessões,
> e-mail único; Etapa 3: `messages.message` em TEXT e coluna `cid`; Etapa
> 4b-1: chaves e envelopes; Etapa 4b-2: dono, convite só como hash,
> banimentos e rotação; Etapa 5: envelope v2, nome cifrado, retenção) e o
> script de init só roda num volume vazio: recrie com
> `docker compose down -v && docker compose --env-file backend/.env up --build`
> (apaga os dados de desenvolvimento). Se o volume foi criado sem o
> `--env-file`, a senha do banco é a antiga padrão (`troque_esta_senha`) e o
> `/health` responde 503: recrie o volume ou ajuste a senha com
> `ALTER USER` no `psql` do container.

### Opção 2: manual (desenvolvimento, sem TLS)

Requer Node.js ≥ 22 e PostgreSQL rodando localmente. Sobe o backend direto
em `http://localhost:8000`, sem proxy nem TLS: serve só para desenvolvimento
local.

```bash
cd backend
cp .env.example .env
# edite .env
npm install
createdb -U seu_usuario secure_chat
psql -U seu_usuario -d secure_chat -f database/migrations.sql
npm run dev
```

## Testes

Testes de ataque automatizados (jest + supertest, e WebSocket real para o
protocolo) contra um Postgres de teste separado:

```bash
docker compose -f docker-compose.test.yml up -d --wait
cd backend
npm test
cd ../frontend && npm ci && npm test     # vitest: cofre, paridade, cliente, /ws
# com a stack no ar:
npx playwright install chromium          # uma vez, sem sudo (~/.cache)
npm run e2e                              # ponta a ponta com navegador real
cd .. && scripts/verify-frontend.sh      # build, dist, src, dependências, CSP
```

### Provas contra a stack no ar (Etapa 6)

Com a stack final de pé (`docker compose --env-file backend/.env up --build -d`)
e o grupo `wireshark` ativo na sessão (para o `dumpcap`, sem sudo):

```bash
scripts/verify-tls.sh                 # TLS, origem única, cabeçalhos
scripts/verify-e2ee.sh                # E2EE, rotação, efêmeras, nome, logs
scripts/verify-frontend.sh            # frontend: build, dist, CSP servida
scripts/verify-hardening.sh           # endurecimento dos contêineres e portas
scripts/compare/attack-matrix.sh      # matriz "antes e depois" (sobe e derruba o original)
```

Para **apresentar** os ataques um por vez, ao vivo e lado a lado, use o
painel: `scripts/painel-ataques.sh` e abra `http://localhost:9000`
([`docs/10-painel-ataques.md`](docs/10-painel-ataques.md)).

A `attack-matrix.sh` só mira `127.0.0.1`/`localhost`; grava
`evidencias/etapa6/matriz.{md,json}` (não versionadas) e sai com 1 se
qualquer defesa da versão final falhar.

## Atribuição

Backend baseado em [asafebxd/MessageWebApp](https://github.com/asafebxd/MessageWebApp)
(licença ISC), usado como ponto de partida e reescrito ao longo do projeto
conforme o modelo de ameaças e o roteiro de etapas da disciplina.

## Documentação

- [Modelo de ameaças](docs/00-modelo-ameacas.md)
- [Linha de base de segurança (antes/depois)](docs/01-baseline-seguranca.md)
- [Criptografia ponta a ponta (Etapas 4b-1, 4b-2 e 5)](docs/05-e2ee.md)
- [Implantação e endurecimento (Etapa 6)](docs/08-implantacao.md)
- [Validação comparativa — matriz "antes e depois" (Etapa 6)](docs/09-validacao-comparativa.md)
- [Painel de ataques ao vivo (apresentação)](docs/10-painel-ataques.md)
- [Frontend com E2EE (Etapa 5)](docs/07-frontend.md)
- [Privacidade (Etapa 5)](docs/06-privacidade.md) — **o schema mudou de novo** (envelope v2, nome cifrado): recrie o banco. Só o volume do banco, mantendo a CA local: `docker compose --env-file backend/.env down && docker volume rm secure-chat_db_data`; ou tudo (`down -v`, que também apaga a CA: depois `scripts/export-ca.sh` e importe de novo)
- [Autenticação e autorização (Etapa 2)](docs/02-autenticacao-autorizacao.md)
- [Protocolo de tempo real (Etapa 3)](docs/03-protocolo.md)
- [TLS, proxy reverso e origem única (Etapa 4a)](docs/04-tls-e-proxy.md)
