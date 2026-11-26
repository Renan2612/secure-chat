// Painel de ataques: lista, execução ao vivo (resposta em fluxo, uma linha
// JSON por evento), modo gravação e matriz-resumo. Todo texto vindo dos
// alvos entra como TEXTO no DOM (nunca innerHTML): o original pode devolver
// qualquer coisa.
const $ = (id) => document.getElementById(id);
const el = (tag, cls, texto) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (texto !== undefined) e.textContent = texto;
  return e;
};

const estado = {
  ataques: [],
  atual: 0,
  tela: "ataque", // ataque | resumo
  modo: "vivo", // vivo | gravado
  vivo: {}, // id -> eventos desta sessão
  gravacao: {}, // id -> { em, eventos }
  ocupado: false,
};

// ---------- destaque (sem innerHTML) ----------
function comDestaque(pai, texto, agulhas = []) {
  const alvos = agulhas.filter(Boolean).map((a) => String(a).toLowerCase());
  const baixo = texto.toLowerCase();
  let i = 0;
  while (i < texto.length) {
    let melhor = -1;
    let tam = 0;
    for (const a of alvos) {
      const p = baixo.indexOf(a, i);
      if (p !== -1 && (melhor === -1 || p < melhor)) { melhor = p; tam = a.length; }
    }
    if (melhor === -1) { pai.append(texto.slice(i)); break; }
    if (melhor > i) pai.append(texto.slice(i, melhor));
    pai.append(el("mark", null, texto.slice(melhor, melhor + tam)));
    i = melhor + tam;
  }
}

const cabecalhos = (obj) => Object.entries(obj ?? {}).map(([k, v]) => `${k}: ${v}`).join("\n");
const nomeStatus = { 101: "Switching Protocols", 200: "OK", 201: "Created", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 415: "Unsupported Media Type", 429: "Too Many Requests", 500: "Internal Server Error" };

function renderPasso(ev) {
  const caixa = el("article", "passo");
  caixa.append(el("h3", null, ev.titulo));
  if (ev.tipo === "http") {
    const req = el("pre", "req");
    req.append(el("span", "metodo", `${ev.req.metodo} `));
    comDestaque(req, ev.req.url, ev.destaque);
    const cab = cabecalhos(ev.req.cabecalhos);
    if (cab) { req.append("\n"); comDestaque(req, cab, ev.destaque); }
    if (ev.req.corpo) { req.append("\n\n"); comDestaque(req, ev.req.corpo, ev.destaque); }
    const res = el("pre", "res");
    const s = ev.res.status;
    const st = el("span", `st s${String(s)[0]}`, s ? `← ${s} ${nomeStatus[s] ?? ""}` : `← sem resposta (${ev.res.erro ?? "erro"})`);
    res.append(st);
    const rc = cabecalhos(ev.res.cabecalhos);
    if (rc) { res.append("\n"); comDestaque(res, rc, ev.destaque); }
    if (ev.res.corpo) { res.append("\n\n"); comDestaque(res, ev.res.corpo, ev.destaque); }
    caixa.append(req, res);
  } else if (ev.tipo === "cmd") {
    const pre = el("pre");
    pre.append(el("span", "cmd", `$ ${ev.comando}\n`));
    comDestaque(pre, ev.saida, ev.destaque);
    caixa.append(pre);
  } else {
    const pre = el("pre");
    comDestaque(pre, (ev.linhas ?? []).join("\n"), ev.destaque);
    caixa.append(pre);
  }
  return caixa;
}

const ROTULO = { vulneravel: "VULNERÁVEL", bloqueado: "BLOQUEADO", inconclusivo: "INCONCLUSIVO" };
const LEGENDA = {
  vulneravel: "o ataque funcionou",
  bloqueado: "o ataque foi barrado",
  inconclusivo: "não deu para concluir",
};

function renderVeredito(ev) {
  const box = $(`ver-${ev.alvo}`);
  box.replaceChildren();
  box.className = `veredito ${ev.observado}`;
  box.append(el("strong", null, `${ROTULO[ev.observado]}: ${LEGENDA[ev.observado]}`));
  box.append(el("div", null, ev.explicacao));
  if (!ev.ok) box.append(el("div", "esp", `esperado: ${ROTULO[ev.esperado]}`));
  box.hidden = false;
}

// ---------- telas ----------
function limparColunas(msg) {
  for (const alvo of ["original", "final"]) {
    $(`passos-${alvo}`).replaceChildren(msg ? el("p", "vazio", msg) : "");
    $(`ver-${alvo}`).hidden = true;
  }
}

function aplicaEvento(ev) {
  if (ev.t === "passo") {
    const lista = $(`passos-${ev.alvo}`);
    lista.querySelector(".vazio")?.remove();
    lista.append(renderPasso(ev));
    lista.lastElementChild.scrollIntoView({ block: "nearest", behavior: "smooth" });
  } else if (ev.t === "log" && ev.alvo) {
    const lista = $(`passos-${ev.alvo}`);
    lista.querySelector(".vazio")?.remove();
    lista.append(el("p", "log-passo", `… ${ev.texto}`));
  } else if (ev.t === "veredito") {
    renderVeredito(ev);
  }
}

const eventosDo = (id) => (estado.modo === "gravado" ? estado.gravacao[id]?.eventos : estado.vivo[id]) ?? null;

function mostraAtaque(i) {
  estado.atual = (i + estado.ataques.length) % estado.ataques.length;
  estado.tela = "ataque";
  const a = estado.ataques[estado.atual];
  $("tela-ataque").hidden = false;
  $("tela-resumo").hidden = true;
  $("a-num").textContent = `Ataque ${a.id}  ·  ${estado.atual + 1} de ${estado.ataques.length}`;
  $("a-titulo").textContent = a.titulo;
  $("a-tenta").textContent = a.tenta;
  $("a-fala").textContent = a.fala;
  const g = estado.gravacao[a.id];
  const faixa = $("faixa-gravado");
  if (estado.modo === "gravado") {
    faixa.hidden = false;
    faixa.textContent = g
      ? `GRAVAÇÃO de ${new Date(g.em).toLocaleString("pt-BR")}: resultado real de uma execução anterior, não é ao vivo.`
      : "Sem gravação deste ataque: execute-o ao vivo uma vez antes para gravar.";
  } else faixa.hidden = true;
  const evs = eventosDo(a.id);
  limparColunas(evs ? null : estado.modo === "gravado" ? "sem gravação" : "Clique em “Executar ataque”.");
  (evs ?? []).forEach(aplicaEvento);
  atualizaLista();
  atualizaBotoes();
}

function resultados() {
  const r = {};
  for (const a of estado.ataques) {
    r[a.id] = { original: null, final: null };
    for (const ev of eventosDo(a.id) ?? []) if (ev.t === "veredito") r[a.id][ev.alvo] = ev.observado;
  }
  return r;
}

function atualizaLista() {
  const res = resultados();
  const ol = $("lista");
  ol.replaceChildren();
  estado.ataques.forEach((a, i) => {
    const b = el("button");
    b.type = "button";
    b.setAttribute("aria-current", String(estado.tela === "ataque" && i === estado.atual));
    b.append(el("span", "id", a.id), el("span", "nome", a.titulo));
    const pontos = el("span", "pontos");
    for (const alvo of ["original", "final"]) {
      const rodando = estado.ocupado && estado.rodandoId === a.id && !res[a.id][alvo];
      const p = el("span", `ponto ${rodando ? "rodando" : res[a.id][alvo] ?? ""}`);
      p.title = `${alvo === "original" ? "Original" : "Secure Chat"}: ${ROTULO[res[a.id][alvo]] ?? "não executado"}`;
      pontos.append(p);
    }
    b.append(pontos);
    b.addEventListener("click", () => mostraAtaque(i));
    const li = el("li");
    li.append(b);
    ol.append(li);
  });
  $("bt-resumo").setAttribute("aria-current", String(estado.tela === "resumo"));
  if (estado.tela === "resumo") renderResumo();
}

function renderResumo() {
  const res = resultados();
  const tb = $("matriz");
  tb.replaceChildren();
  let bloqueados = 0;
  let vulneraveisOrig = 0;
  for (const a of estado.ataques) {
    const tr = el("tr");
    tr.append(el("td", null, a.id), el("td", null, a.titulo));
    for (const alvo of ["original", "final"]) {
      const o = res[a.id][alvo];
      const td = el("td");
      td.append(el("span", `selo ${o ?? "pendente"}`, ROTULO[o] ?? "—"));
      tr.append(td);
    }
    if (res[a.id].final === "bloqueado") bloqueados += 1;
    if (res[a.id].original === "vulneravel") vulneraveisOrig += 1;
    tb.append(tr);
  }
  const n = estado.ataques.length;
  $("placar").textContent = `Original: ${vulneraveisOrig} de ${n} ataques funcionaram  ·  Secure Chat: ${bloqueados} de ${n} bloqueados`;
}

function mostraResumo() {
  estado.tela = "resumo";
  $("tela-ataque").hidden = true;
  $("tela-resumo").hidden = false;
  atualizaLista();
}

// ---------- console ----------
function log(texto, erro = false) {
  const pre = $("log");
  const linha = el("span", erro ? "erro" : null, `[${new Date().toLocaleTimeString("pt-BR")}] ${texto}\n`);
  pre.append(linha);
  pre.scrollTop = pre.scrollHeight;
}

// ---------- execução em fluxo ----------
async function executa(caminho) {
  if (estado.ocupado) return;
  estado.ocupado = true;
  atualizaBotoes();
  try {
    const resp = await fetch(caminho, { method: "POST", headers: { "X-Painel": "1" } });
    if (!resp.ok) { log(`o painel recusou (${resp.status}): ${(await resp.json().catch(() => ({}))).erro ?? ""}`, true); return; }
    const leitor = resp.body.getReader();
    const dec = new TextDecoder();
    let resto = "";
    for (;;) {
      const { value, done } = await leitor.read();
      if (done) break;
      resto += dec.decode(value, { stream: true });
      let n;
      while ((n = resto.indexOf("\n")) !== -1) {
        const linha = resto.slice(0, n);
        resto = resto.slice(n + 1);
        if (linha.trim()) trata(JSON.parse(linha));
      }
    }
  } catch (err) {
    log(`falha de comunicação com o painel: ${err.message}`, true);
  } finally {
    estado.ocupado = false;
    estado.rodandoId = null;
    atualizaLista();
    atualizaBotoes();
    atualizaEstado();
  }
}

function trata(ev) {
  if (ev.t === "inicio") {
    estado.vivo[ev.id] = [];
    estado.rodandoId = ev.id;
    log(`ataque ${ev.id}: iniciando`);
    // Ao vivo, a tela acompanha o ataque em execução (útil no "Rodar todos").
    if (estado.modo === "vivo" && estado.tela === "ataque") mostraAtaque(estado.ataques.findIndex((a) => a.id === ev.id));
    else atualizaLista();
    return;
  }
  if (ev.t === "log" && !ev.alvo) return log(ev.texto);
  if (ev.t === "erro") return log(`ERRO: ${ev.texto}`, true);
  if (ev.t === "acabou") return;
  const id = estado.rodandoId;
  if (id) {
    estado.vivo[id].push(ev);
    if (ev.t === "fim") estado.gravacao[id] = { em: new Date().toISOString(), eventos: estado.vivo[id] };
    if (ev.t === "veredito") log(`ataque ${id} no ${ev.alvo === "original" ? "original" : "Secure Chat"}: ${ROTULO[ev.observado]} (${ev.explicacao})`, ev.ok === false);
    const visivel = estado.modo === "vivo" && estado.tela === "ataque" && estado.ataques[estado.atual]?.id === id;
    if (visivel) aplicaEvento(ev);
    if (ev.t === "veredito" || ev.t === "fim") atualizaLista();
  }
}

// ---------- estado das stacks ----------
async function atualizaEstado() {
  try {
    const e = await (await fetch("/api/estado")).json();
    const p = (id, on, txt) => { const s = $(id); s.className = `pilula ${on ? "on" : "off"}`; s.textContent = txt; };
    p("st-original", e.original, `Original ${e.original ? "no ar" : "fora do ar"}`);
    p("st-final", e.final, `Secure Chat ${e.final ? "no ar" : "fora do ar"}`);
    const cap = e.ferramentas.dumpcap && e.ferramentas.tshark;
    p("st-captura", cap, cap ? "Captura pronta" : "Sem tshark");
  } catch {
    for (const id of ["st-original", "st-final", "st-captura"]) $(id).className = "pilula off";
  }
  atualizaBotoes();
}

function atualizaBotoes() {
  const ao = estado.modo === "vivo";
  const trava = estado.ocupado;
  $("bt-executar").disabled = trava || !ao;
  $("bt-executar").textContent = ao ? (trava ? "Executando…" : "Executar ataque") : "Modo gravação";
  for (const id of ["bt-preparar", "bt-todos", "bt-zerar", "bt-encerrar"]) $(id).disabled = trava || !ao;
}

function trocaModo(m) {
  estado.modo = m;
  $("modo-vivo").classList.toggle("ativo", m === "vivo");
  $("modo-gravado").classList.toggle("ativo", m === "gravado");
  $("modo-vivo").setAttribute("aria-pressed", String(m === "vivo"));
  $("modo-gravado").setAttribute("aria-pressed", String(m === "gravado"));
  if (estado.tela === "resumo") mostraResumo();
  else mostraAtaque(estado.atual);
}

// ---------- início ----------
async function inicia() {
  estado.ataques = await (await fetch("/api/ataques")).json();
  estado.gravacao = await (await fetch("/api/gravacao")).json();
  $("bt-executar").addEventListener("click", () => executa(`/api/atacar/${estado.ataques[estado.atual].id}`));
  $("bt-preparar").addEventListener("click", () => executa("/api/preparar"));
  $("bt-todos").addEventListener("click", () => { executa("/api/rodar-todos"); });
  $("bt-zerar").addEventListener("click", () => executa("/api/zerar-limite"));
  $("bt-encerrar").addEventListener("click", () => executa("/api/encerrar"));
  $("bt-resumo").addEventListener("click", mostraResumo);
  $("bt-limpar-log").addEventListener("click", () => $("log").replaceChildren());
  $("modo-vivo").addEventListener("click", () => trocaModo("vivo"));
  $("modo-gravado").addEventListener("click", async () => {
    estado.gravacao = await (await fetch("/api/gravacao")).json();
    trocaModo("gravado");
  });
  document.addEventListener("keydown", (e) => {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") { e.preventDefault(); mostraAtaque(estado.atual + 1); }
    else if (e.key === "ArrowLeft" || e.key === "ArrowUp") { e.preventDefault(); mostraAtaque(estado.atual - 1); }
    else if (e.key === "Enter" && e.target === document.body && !$("bt-executar").disabled) $("bt-executar").click();
  });
  mostraAtaque(0);
  atualizaEstado();
  setInterval(atualizaEstado, 5000);
  log("painel pronto. Comece por “Preparar” (sobe o original e cria os usuários de ataque).");
}

inicia().catch((err) => log(`não consegui iniciar o painel: ${err.message}`, true));
