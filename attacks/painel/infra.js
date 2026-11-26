// Infraestrutura do painel: roda comandos (sempre com argumentos em lista,
// nunca por shell), conversa com o Docker das duas stacks e guarda os alvos
// FIXOS da demonstração. Nada aqui recebe alvo vindo do navegador.
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { request } from "../lib/net.js";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

// Alvos fixos (os mesmos do attack-matrix.sh). Só 127.0.0.1/localhost.
export const ALVOS = {
  original: { api: "http://127.0.0.1:18000" },
  final: {
    origin: "https://localhost",
    api: "https://localhost/api",
    ws: "wss://localhost/ws",
    caPath: path.join(ROOT, "certs/caddy-local-root.crt"),
  },
};

const hostOf = (v) => new URL(v).hostname.replace(/^\[|\]$/g, "");
const LOCAIS = new Set(["127.0.0.1", "localhost", "::1"]);
for (const url of [ALVOS.original.api, ALVOS.final.api, ALVOS.final.ws]) {
  if (!LOCAIS.has(hostOf(url))) throw new Error(`ABORTADO: alvo não-local recusado: ${url}`);
}

// Roda um comando e devolve { code, stdout, stderr }. `onLine` recebe cada
// linha de saída enquanto o comando roda (para o log ao vivo).
export const run = (cmd, args, { env, input, timeoutMs = 120_000, onLine } = {}) =>
  new Promise((resolve) => {
    const child = spawn(cmd, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    const feed = (chunk, isErr) => {
      const s = chunk.toString();
      if (isErr) stderr += s;
      else stdout += s;
      if (onLine) for (const l of s.split("\n")) if (l.trim()) onLine(l);
    };
    child.stdout.on("data", (c) => feed(c, false));
    child.stderr.on("data", (c) => feed(c, true));
    const timer = setTimeout(() => child.kill("SIGTERM"), timeoutMs);
    child.on("error", (err) => { clearTimeout(timer); resolve({ code: 127, stdout, stderr: stderr + err.message }); });
    child.on("close", (code) => { clearTimeout(timer); resolve({ code: code ?? 1, stdout, stderr }); });
    if (input !== undefined) child.stdin.end(input);
    else child.stdin.end();
  });

export const temComando = async (cmd) => (await run("sh", ["-c", 'command -v "$1"', "sh", cmd], { timeoutMs: 5000 })).code === 0;

// --- Stack final ------------------------------------------------------------
const envFinal = () => {
  const p = path.join(ROOT, "backend/.env");
  const txt = existsSync(p) ? readFileSync(p, "utf8") : "";
  const get = (k, padrao) => (txt.match(new RegExp(`^${k}=(.*)$`, "m"))?.[1] ?? "").trim() || padrao;
  return { DB_USER: get("DB_USER", "postgres"), DB_NAME: get("DB_NAME", "secure_chat") };
};
const COMPOSE_FINAL = ["compose", "--env-file", "backend/.env"];

export const composeFinal = (args, opts) => run("docker", [...COMPOSE_FINAL, ...args], opts);

export const psqlFinal = (sql, opts = {}) => {
  const { DB_USER, DB_NAME } = envFinal();
  return composeFinal(["exec", "-T", "db", "psql", "-U", DB_USER, "-d", DB_NAME, "-qAt", "-v", "ON_ERROR_STOP=1"], { ...opts, input: sql });
};

// Zera o rate limit (fica em memória no backend) recriando SÓ o backend. As
// sessões ficam no Postgres e sobrevivem; o WebSocket de quem está no chat
// cai e reconecta.
export const zerarLimitador = (onLine) =>
  composeFinal(["up", "-d", "--force-recreate", "--wait", "--wait-timeout", "60", "backend"], { onLine, timeoutMs: 90_000 });

export const limparFinal = () =>
  psqlFinal(readFileSync(path.join(ROOT, "scripts/compare/cleanup-final.sql"), "utf8"));

// --- Stack do original ------------------------------------------------------
// O compose do original exige ORIG_* na interpolação; run-original.sh grava
// os valores num arquivo temporário. Para `exec` num contêiner já de pé o
// valor não importa, então há um substituto se o arquivo sumiu.
const envOriginal = () => {
  const env = { ORIG_DB_PASSWORD: "indisponivel", ORIG_SESSION_KEY: "indisponivel" };
  try {
    const p = readFileSync(path.join(ROOT, ".cache/orig-secrets-path"), "utf8").trim();
    for (const linha of readFileSync(p, "utf8").split("\n")) {
      const i = linha.indexOf("=");
      if (i > 0) env[linha.slice(0, i)] = linha.slice(i + 1);
    }
  } catch { /* usa o substituto */ }
  return env;
};

export const psqlOriginal = (sql) =>
  run("docker", ["compose", "-f", "scripts/compare/original.compose.yml", "exec", "-T", "db-orig",
    "psql", "-U", "postgres", "-d", "messagewebapp", "-qAt", "-c", sql], { env: envOriginal() });

export const subirOriginal = (onLine) => run("scripts/compare/run-original.sh", [], { onLine, timeoutMs: 400_000 });
export const derrubarOriginal = (onLine) => run("scripts/compare/stop-original.sh", [], { onLine });

// --- Estado (para os indicadores do topo) -----------------------------------
export async function estado() {
  const [orig, fin, dumpcap, tshark, openssl] = await Promise.all([
    request("GET", `${ALVOS.original.api}/rooms`, { timeoutMs: 1500 }),
    existsSync(ALVOS.final.caPath)
      ? request("GET", `${ALVOS.final.api}/health`, { caPath: ALVOS.final.caPath, timeoutMs: 2000 })
      : Promise.resolve({ status: 0 }),
    temComando("dumpcap"),
    temComando("tshark"),
    temComando("openssl"),
  ]);
  return {
    original: orig.status > 0,
    final: fin.status === 200,
    ca: existsSync(ALVOS.final.caPath),
    ferramentas: { dumpcap, tshark, openssl },
  };
}
