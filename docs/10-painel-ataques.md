# Painel de ataques ao vivo (apresentação)

Página para **mostrar os ataques da Etapa 6 acontecendo**, um por vez, contra o
projeto original e contra o Secure Chat, lado a lado. Cada passo aparece na
hora: a requisição que o atacante manda, a resposta do servidor, o comando
rodado e a saída, com os trechos importantes destacados. No fim, um veredito:
**VULNERÁVEL**, **BLOQUEADO** ou **INCONCLUSIVO**.

A matriz oficial continua sendo o `scripts/compare/attack-matrix.sh`
([docs/09](09-validacao-comparativa.md)). O painel é a versão para apresentar:
mesmos ataques, mesmos alvos e as mesmas regras de "controle positivo", mas
passo a passo.

## Como abrir

```bash
docker compose --env-file backend/.env up -d   # o Secure Chat no ar
scripts/painel-ataques.sh                      # painel em http://127.0.0.1:9000
```

Abra `http://localhost:9000` no navegador e clique em **Preparar**. Ele sobe o
original em `127.0.0.1:18000` (na primeira vez clona o repositório e constrói a
imagem, o que leva alguns minutos), zera o limite de tentativas do Secure Chat e
cria os usuários de ataque.

Para a escuta de rede (ataque 1), instale uma vez, com sudo:

```bash
sudo apt install tshark            # responda "Sim" para captura sem root
sudo usermod -aG wireshark $USER   # depois feche e abra o terminal
```

Sem isso, o ataque 1 sai **INCONCLUSIVO** e o painel avisa no topo ("Sem tshark").

## Botões

| Botão | O que faz |
|---|---|
| **Executar ataque** (ou Enter) | roda o ataque da tela contra os dois alvos |
| ← → | troca de ataque |
| **Rodar todos** | roda os 13 em sequência, a tela acompanha; a força bruta fica por último |
| **Resumo (matriz)** | tabela "antes e depois" com o placar |
| **Ao vivo / Gravação** | ver abaixo |
| **Zerar limite** | reinicia só o backend para zerar o limite de tentativas |
| **Encerrar** | apaga os usuários e salas de ataque do Secure Chat e derruba o original |

## Modo gravação (plano B)

Toda execução ao vivo é salva em `evidencias/painel/gravacao.json` (fora do
git). Se algo falhar na hora, troque para **Gravação**: o painel mostra o
resultado real da última execução de cada ataque, com uma faixa amarela dizendo
a data e que **não é ao vivo**. Rode tudo uma vez antes da apresentação para ter
a gravação completa.

## Roteiro do dia

1. Antes: suba o Secure Chat, converse um pouco no chat (assim o ataque 7 mostra
   mensagens reais cifradas no banco), abra o painel, clique em **Preparar** e
   depois em **Rodar todos** uma vez (isso também grava o plano B).
2. Na hora: um ataque por vez. O quadro amarelo **"Fale:"** de cada tela traz a
   frase-resumo. Explique o que o atacante tenta, clique em **Executar**, mostre
   o destaque em amarelo do lado vermelho e depois a recusa do lado verde.
3. Feche com **Resumo (matriz)**.
4. Depois: **Encerrar**.

Ordem sugerida, da mais visual para a mais técnica: 1 (senha capturada), 5 (hash
vazado), 3 (sala lida sem login), 7 (banco), 2, 4, 6, 8a, 8b, 9, 10, 11h e 11t.

## Diferenças em relação à matriz oficial

- **8a (CSRF):** em vez de `checkUserExists`, o painel usa uma ação real,
  `createRoom` com o cookie da vítima e o `Origin` de outro site. O controle
  positivo é a mesma ação a partir do próprio site, que responde 201.
- **7 (banco):** além de ler as mensagens, o painel tenta **gravar texto puro
  direto no Postgres** (dentro de `BEGIN … ROLLBACK`). O `CHECK` do schema
  recusa a gravação, e essa recusa é a prova mostrada.
- **11t (TLS 1.1):** o cliente é forçado a oferecer TLS 1.1
  (`-cipher DEFAULT@SECLEVEL=0`). Sem isso, o OpenSSL local nem oferece a
  versão ("no protocols available"), e a "recusa" seria do cliente, não do
  servidor. Só conta como bloqueado se o **servidor** responder com o alerta
  `protocol version`. A matriz oficial passou a usar a mesma regra.
- **Usuários de ataque:** são criados uma vez e reaproveitados. O login e o
  registro do Secure Chat têm limite de 20 por IP a cada 15 min, e o
  apresentador também precisa logar.

## Efeitos colaterais

- **Força bruta (9):** depois dela, o painel reinicia o backend para zerar o
  limite. As sessões ficam no Postgres e sobrevivem, mas o WebSocket de quem
  está com o chat aberto cai e reconecta.
- **Escuta de rede (1):** as capturas ficam em `evidencias/painel/*.pcapng`
  (fora do git). A captura no loopback (`lo`) funciona no WSL2 com o Docker
  Desktop. Se o terminal foi aberto antes de você entrar no grupo
  `wireshark`, o `scripts/painel-ataques.sh` reabre sozinho com o grupo
  aplicado (`sg wireshark`).

## Segurança do próprio painel

O painel comanda o Docker e dispara ataques, por isso:

- escuta **só em `127.0.0.1:9000`** e fica fora do chat (não é uma rota do
  Secure Chat: o backend do chat continua sem acesso ao Docker);
- recusa `Host` diferente de `127.0.0.1:9000` ou `localhost:9000` (421, contra
  DNS rebinding);
- toda ação exige o `Origin` do próprio painel e o cabeçalho `X-Painel: 1`
  (403): um site aberto no navegador não consegue disparar nada;
- os alvos são fixos no servidor (`attacks/painel/infra.js`) e passam pela
  mesma trava de "só local" da matriz. Nenhum alvo vem do navegador;
- os comandos rodam com argumentos em lista, sem shell. A página usa CSP
  `default-src 'none'` e insere o texto vindo dos alvos só como texto (nunca
  como HTML).

## Arquivos

```
attacks/painel/
├── server.js     # servidor HTTP (127.0.0.1), ações e respostas em fluxo
├── ataques.js    # os 13 ataques, com os passos registrados ao vivo
├── infra.js      # alvos fixos, Docker, psql, estado das stacks
└── public/       # index.html, painel.css, painel.js
scripts/painel-ataques.sh          # abre o painel
scripts/compare/cleanup-final.sql  # limpeza compartilhada com a matriz
```
