// Painel de ataques ao vivo (apresentação). Roda SÓ em 127.0.0.1:9000, fora
// do chat: ele comanda o Docker e dispara ataques, então nunca deve ficar
// exposto. Defesas do próprio painel:
//   - escuta só no loopback;
//   - Host precisa ser 127.0.0.1:PORTA ou localhost:PORTA (DNS rebinding);
//   - toda ação (POST) exige Origin do próprio painel e o cabeçalho
//     X-Painel: 1 (um site qualquer não consegue disparar ações);
//   - os alvos são fixos no servidor (infra.js), nunca vêm do navegador;
//   - comandos com argumentos em lista, sem shell.
// Uso: node attacks/painel/server.js   (ou scripts/painel-ataques.sh)
import http from "node:http";
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ROOT, estado, subirOriginal, derrubarOriginal, zerarLimitador, limparFinal, composeFinal, run } from "./infra.js";
import { ATAQUES, ESPERADO, ataquePorId, tracer, esquecerUsuarios, usuariosOriginal, usuariosFinal } from "./ataques.js";

const PORTA = Number(process.env.PAINEL_PORTA ?? 9000);
const HOSTS = new Set([`127.0.0.1:${PORTA}`, `localhost:${PORTA}`]);
const ORIGENS = new Set([`http://127.0.0.1:${PORTA}`, `http://localhost:${PORTA}`]);
const PUBLICO = path.join(path.dirname(fileURLToPath(import.meta.url)), "public");
const GRAVACAO = path.join(ROOT, "evidencias/painel/gravacao.json");
const ARQUIVOS = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/painel.css": ["painel.css", "text/css; charset=utf-8"],
  "/painel.js": ["painel.js", "text/javascript; charset=utf-8"],
};
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

let ocupado = false;

// --- Gravação (modo de reserva para a apresentação) -------------------------
const lerGravacao = () => { try { return JSON.parse(readFileSync(GRAVACAO, "utf8")); } catch { return {}; } };
function gravar(id, eventos) {
  const g = lerGravacao();
  g[id] = { em: new Date().toISOString(), eventos };
  mkdirSync(path.dirname(GRAVACAO), { recursive: true });
  writeFileSync(GRAVACAO, JSON.stringify(g, null, 1), { mode: 0o600 });
}

// --- Execução de um ataque nos dois alvos -----------------------------------
async function executar(ataque, emit) {
  const eventos = [];
  const registra = (ev) => { eventos.push(ev); emit(ev); };
  registra({ t: "inicio", id: ataque.id });
  for (const alvo of ["original", "final"]) {
    const t = tracer(registra, alvo);
    let r;
    try {
      r = await ataque[alvo](t);
    } catch (err) {
      r = { vulneravel: null, explicacao: `erro: ${err.message}` };
    }
    let observado = "inconclusivo";
    if (r.vulneravel === true) observado = "vulneravel";
    else if (r.vulneravel === false) observado = "bloqueado";
    registra({ t: "veredito", id: ataque.id, alvo, esperado: ESPERADO[alvo], observado, ok: observado === ESPERADO[alvo], explicacao: r.explicacao });
  }
  registra({ t: "fim", id: ataque.id });
  gravar(ataque.id, eventos);
  if (ataque.zeraLimiteDepois) {
    emit({ t: "log", texto: "zerando o limite de tentativas (reiniciando só o backend) para não travar o resto da demonstração…" });
    const z = await zerarLimitador();
    emit({ t: "log", texto: z.code === 0 ? "limite zerado." : `falha ao zerar o limite: ${z.stderr.trim()}` });
  }
}

// --- Ações de preparação ----------------------------------------------------
async function preparar(emit) {
  const log = (texto) => emit({ t: "log", texto });
  const e = await estado();
  if (!e.ferramentas.dumpcap || !e.ferramentas.tshark) log("AVISO: dumpcap/tshark ausentes: o ataque 1 (escuta de rede) vai sair inconclusivo. Instale com: sudo apt install tshark");
  if (!e.final) {
    log("subindo o Secure Chat…");
    const r = await composeFinal(["up", "-d", "--wait"], { onLine: log, timeoutMs: 300_000 });
    if (r.code !== 0) throw new Error("o Secure Chat não subiu (veja o log acima)");
  }
  log("exportando o certificado da CA local…");
  const ca = await run("scripts/export-ca.sh", [], { timeoutMs: 30_000 });
  if (ca.code !== 0) throw new Error(`export-ca.sh falhou: ${ca.stderr.trim()}`);
  log("subindo o projeto original (vulnerável) em 127.0.0.1:18000 — na 1ª vez clona e constrói, demora alguns minutos…");
  const o = await subirOriginal(log);
  if (o.code !== 0) throw new Error("o original não subiu (veja o log acima)");
  log("zerando o limite de tentativas do Secure Chat…");
  const z = await zerarLimitador();
  if (z.code !== 0) throw new Error(`não consegui reiniciar o backend: ${z.stderr.trim()}`);
  esquecerUsuarios();
  await usuariosOriginal(log);
  await usuariosFinal(log);
  log("PRONTO: as duas stacks estão no ar e os usuários de ataque estão criados.");
}

async function encerrar(emit) {
  const log = (texto) => emit({ t: "log", texto });
  log("apagando os usuários e salas de ataque do Secure Chat…");
  const l = await limparFinal();
  log(l.code === 0 ? "limpo." : `AVISO: a limpeza falhou: ${l.stderr.trim()}`);
  log("derrubando o original…");
  await derrubarOriginal(log);
  esquecerUsuarios();
  log("encerrado. O Secure Chat continua no ar.");
}

async function rodarTodos(emit) {
  // A força bruta (9) fica por último: ela esgota o limite de tentativas.
  const ordem = [...ATAQUES.filter((a) => a.id !== "9"), ataquePorId("9")];
  for (const a of ordem) await executar(a, emit);
}

const ACOES = {
  "/api/preparar": preparar,
  "/api/encerrar": encerrar,
  "/api/rodar-todos": rodarTodos,
  "/api/zerar-limite": async (emit) => {
    emit({ t: "log", texto: "reiniciando o backend para zerar o limite de tentativas…" });
    const z = await zerarLimitador();
    emit({ t: "log", texto: z.code === 0 ? "limite zerado." : `falhou: ${z.stderr.trim()}` });
  },
};

// --- HTTP -------------------------------------------------------------------
function responde(res, status, corpo, tipo = "application/json; charset=utf-8") {
  res.writeHead(status, { "Content-Type": tipo, "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store" });
  res.end(typeof corpo === "string" || Buffer.isBuffer(corpo) ? corpo : JSON.stringify(corpo));
}

// Resposta em fluxo: uma linha JSON por evento, enviada na hora.
async function fluxo(res, tarefa) {
  if (ocupado) return responde(res, 409, { erro: "já há uma execução em andamento" });
  ocupado = true;
  res.writeHead(200, { "Content-Type": "application/x-ndjson; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
  const emit = (ev) => { if (!res.writableEnded) res.write(`${JSON.stringify(ev)}\n`); };
  try {
    await tarefa(emit);
  } catch (err) {
    emit({ t: "erro", texto: err.message });
  } finally {
    ocupado = false;
    emit({ t: "acabou" });
    res.end();
  }
}

const servidor = http.createServer(async (req, res) => {
  if (!HOSTS.has(req.headers.host ?? "")) return responde(res, 421, { erro: "Host não permitido" });
  const url = new URL(req.url, `http://${req.headers.host}`);

  if (req.method === "GET") {
    const arq = ARQUIVOS[url.pathname];
    if (arq) return responde(res, 200, readFileSync(path.join(PUBLICO, arq[0])), arq[1]);
    if (url.pathname === "/api/estado") return responde(res, 200, { ...(await estado()), ocupado, gravacao: existsSync(GRAVACAO) });
    if (url.pathname === "/api/ataques") return responde(res, 200, ATAQUES.map(({ id, titulo, tenta, fala }) => ({ id, titulo, tenta, fala })));
    if (url.pathname === "/api/gravacao") return responde(res, 200, lerGravacao());
    return responde(res, 404, { erro: "não encontrado" });
  }

  if (req.method === "POST") {
    if (!ORIGENS.has(req.headers.origin ?? "") || req.headers["x-painel"] !== "1") return responde(res, 403, { erro: "origem não permitida" });
    if (ACOES[url.pathname]) return fluxo(res, ACOES[url.pathname]);
    const m = /^\/api\/atacar\/([0-9a-z]{1,3})$/.exec(url.pathname);
    const ataque = m && ataquePorId(m[1]);
    if (ataque) return fluxo(res, (emit) => executar(ataque, emit));
    return responde(res, 404, { erro: "ação desconhecida" });
  }
  return responde(res, 405, { erro: "método não permitido" });
});

servidor.listen(PORTA, "127.0.0.1", () => {
  process.stdout.write(`Painel de ataques em http://127.0.0.1:${PORTA}  (só nesta máquina; Ctrl+C para sair)\n`);
});
