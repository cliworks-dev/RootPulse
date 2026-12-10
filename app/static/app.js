"use strict";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

/* ---------- theme & sidebar ---------- */
document.addEventListener("click", (e) => {
  if (e.target.closest("[data-theme-toggle]")) {
    const dark = !document.documentElement.classList.contains("dark");
    document.documentElement.classList.toggle("dark", dark);
    localStorage.theme = dark ? "dark" : "light";
  }
  if (e.target.closest("[data-sidebar-toggle]") || e.target.id === "sidebar-backdrop") {
    $("#sidebar").classList.toggle("open");
    $("#sidebar-backdrop").classList.toggle("hidden");
  }
});

/* ---------- times ---------- */
const rtf = new Intl.RelativeTimeFormat("de", { numeric: "auto" });
const dtf = new Intl.DateTimeFormat("de-DE", { dateStyle: "medium", timeStyle: "medium" });
function ago(ms) {
  const s = (ms - Date.now()) / 1000;
  for (const [u, n] of [["year", 31536000], ["month", 2592000], ["day", 86400], ["hour", 3600], ["minute", 60]])
    if (Math.abs(s) >= n) return rtf.format(Math.round(s / n), u);
  return "gerade eben";
}
function fmtTimes() {
  $$("time[data-ts]").forEach((el) => {
    const ms = +el.dataset.ts * 1000;
    el.title = dtf.format(ms);
    el.textContent = el.dataset.fmt === "ago" ? ago(ms) : dtf.format(ms);
  });
}
fmtTimes();
setInterval(fmtTimes, 30000);

/* ---------- toasts ---------- */
const TOAST_ICON = { success: "text-emerald-500", error: "text-rose-500", waiting: "text-amber-500", info: "text-sky-500" };
function toast(msg, kind = "success", href = null) {
  const box = $("#toasts");
  const el = document.createElement(href ? "a" : "div");
  if (href) el.href = href;
  el.className = "toast";
  el.innerHTML = `<span class="mt-0.5 size-2.5 shrink-0 rounded-full bg-current ${TOAST_ICON[kind] || TOAST_ICON.info}"></span><span class="flex-1">${esc(msg)}</span>`;
  box.append(el);
  while (box.children.length > 4) box.firstElementChild.remove();
  setTimeout(() => { el.classList.add("leave"); setTimeout(() => el.remove(), 200); }, kind === "waiting" ? 10000 : 5000);
}
(RP.flashes || []).forEach(([k, m]) => toast(m, k));

/* ---------- dialogs & confirm ---------- */
document.addEventListener("click", (e) => {
  const opener = e.target.closest("[data-open]");
  if (opener) { $("#" + opener.dataset.open).showModal(); return; }
  if (e.target.closest("[data-close]")) { e.target.closest("dialog").close(); return; }
  if (e.target.tagName === "DIALOG") e.target.close(); // click on backdrop
});

let pendingConfirm = null;
document.addEventListener("submit", (e) => {
  const form = e.target;
  const text = e.submitter?.dataset.confirm || form.dataset.confirm;
  if (!text || form.dataset.confirmed) return;
  e.preventDefault();
  pendingConfirm = { form, submitter: e.submitter };
  $("#confirm-text").textContent = text;
  $("#confirm-dialog").showModal();
});
$("#confirm-ok").addEventListener("click", () => {
  $("#confirm-dialog").close();
  if (!pendingConfirm) return;
  const { form, submitter } = pendingConfirm;
  form.dataset.confirmed = "1";
  form.requestSubmit(submitter);
  delete form.dataset.confirmed;
  pendingConfirm = null;
});

/* ---------- clickable rows, filters, bulk selection ---------- */
document.addEventListener("click", (e) => {
  const row = e.target.closest("tr[data-href]");
  if (row && !e.target.closest("input, button, a, label")) location.href = row.dataset.href;
});
$$("form[data-autosubmit]").forEach((f) => f.addEventListener("change", () => f.submit()));

const bulk = $("#bulk-form");
if (bulk) {
  const boxes = $$('input[name="device_ids"]', bulk);
  const sync = () => {
    const n = boxes.filter((b) => b.checked).length;
    $("#bulk-count").textContent = n;
    $("#bulk-bar").classList.toggle("show", n > 0);
    $("#check-all").checked = n > 0 && n === boxes.length;
    $("#check-all").indeterminate = n > 0 && n < boxes.length;
  };
  $("#check-all")?.addEventListener("change", (e) => { boxes.forEach((b) => (b.checked = e.target.checked)); sync(); });
  boxes.forEach((b) => b.addEventListener("change", sync));
  sync();
}

/* ---------- live status ---------- */
const FINAL = ["success", "failed", "interrupted"];
const pillHTML = ([label, cls]) => `<span class="dot"></span>${esc(label)}`;
function setPill(el, state) {
  el.className = `pill pill-${state[1]}`;
  el.innerHTML = pillHTML(state);
}
function onStatus(ev) {
  const badge = $("#waiting-card");
  if (badge) { $("#waiting-count").textContent = ev.waiting; badge.classList.toggle("hidden", !ev.waiting); }
  const state = RP.status[ev.status];
  $$(`[data-action-pill="${ev.action_id}"]`).forEach((el) => setPill(el, state));
  const devState = ev.status === "success" ? ["Erreichbar", "success"] : FINAL.includes(ev.status) ? ["Fehler", "failed"] : state;
  $$(`[data-device-pill="${ev.device_id}"]`).forEach((el) => setPill(el, devState));
  if (RP.batch && ev.action_id in RP.batch) { RP.batch[ev.action_id] = ev.status; renderBatch(); return; }
  if (ev.batch && ev.status !== "waiting_input") return; // no toast storm for mass actions
  if (ev.action_id === RP.action) { setActionState(ev.status); return; }
  const href = `/actions/${ev.action_id}`;
  if (ev.status === "waiting_input") toast(`${ev.device_name}: ${ev.kind} wartet auf Eingabe`, "waiting", href);
  else if (ev.status === "success") toast(`${ev.device_name}: ${ev.kind} erfolgreich`, "success", href);
  else if (ev.status === "failed") toast(`${ev.device_name}: ${ev.kind} fehlgeschlagen`, "error", href);
}

/* ---------- terminal ---------- */
const term = $("#terminal");
let lastId = 0, line = null, pendingCR = false, autoScroll = true;
const ansi = { fg: null, bold: false };
const FG = { 30: "text-zinc-500", 31: "text-rose-400", 32: "text-emerald-400", 33: "text-amber-300", 34: "text-sky-400", 35: "text-fuchsia-400", 36: "text-cyan-300", 37: "text-zinc-100" };

function newLine() {
  line = document.createElement("div");
  line.className = "min-h-5 whitespace-pre-wrap break-all";
  term.append(line);
}
function appendText(text) {
  // SGR colors are rendered, every other escape sequence is dropped.
  const parts = text.split(/\x1b\[([0-9;?]*)([A-Za-z])/);
  for (let i = 0; i < parts.length; i += 3) {
    const chunk = parts[i].replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "");
    if (chunk) {
      if (!line) newLine();
      const span = document.createElement("span");
      span.textContent = chunk;
      if (ansi.fg) span.className = ansi.fg;
      if (ansi.bold) span.classList.add("font-bold");
      line.append(span);
    }
    if (parts[i + 2] === "m") {
      for (const c of (parts[i + 1] || "0").split(";").map(Number)) {
        if (c === 0) { ansi.fg = null; ansi.bold = false; }
        else if (c === 1) ansi.bold = true;
        else if (c === 39) ansi.fg = null;
        else if (FG[c]) ansi.fg = FG[c];
        else if (FG[c - 60]) ansi.fg = FG[c - 60];
      }
    }
  }
}
function writeOut(text) {
  text = (pendingCR ? "\r" : "") + text.replace(/\r\n/g, "\n");
  pendingCR = text.endsWith("\r");
  if (pendingCR) text = text.slice(0, -1);
  for (const part of text.split(/(\n|\r)/)) {
    if (part === "\n") { if (!line) newLine(); line = null; }
    else if (part === "\r") { if (line) line.textContent = ""; }
    else if (part) appendText(part);
  }
}
const PREFIX = { cmd: "$ ", in: "› ", sys: "• " };
function appendLog(ev) {
  if (ev.id <= lastId) return;
  lastId = ev.id;
  $("#term-empty")?.remove();
  if (ev.stream === "out") writeOut(ev.data);
  else {
    if (line && !line.textContent) line.remove();
    const el = document.createElement("div");
    el.className = `l-${ev.stream} whitespace-pre-wrap break-all`;
    el.textContent = PREFIX[ev.stream] + ev.data;
    if (ev.stream === "in" && ev.user) {
      const who = document.createElement("span");
      who.className = "ml-2 text-xs text-zinc-600 not-italic";
      who.textContent = `— ${ev.user}, ${new Date(ev.ts * 1000).toLocaleTimeString("de-DE")}`;
      el.append(who);
    }
    term.append(el);
    line = null;
  }
}
const scrollDown = () => { if (autoScroll) term.scrollTop = term.scrollHeight; };

function setActionState(status) {
  const active = !FINAL.includes(status);
  const waiting = status === "waiting_input";
  $$("#composer, #cancel-form").forEach((el) => el.classList.toggle("hidden", !active || el.hasAttribute("data-locked")));
  $("#terminal-wrap").classList.toggle("waiting", waiting);
  $("#waiting-hint").classList.toggle("hidden", !waiting);
  $("#waiting-hint").classList.toggle("flex", waiting);
  if (waiting) $("#composer-input").focus();
  setPill($("#action-pill"), RP.status[status]);
}

if (term) {
  $("#scroll-toggle").addEventListener("click", (e) => {
    autoScroll = !autoScroll;
    e.currentTarget.classList.toggle("text-amber-400", !autoScroll);
    e.currentTarget.lastElementChild.textContent = autoScroll ? "Auto-Scroll" : "Pausiert";
    scrollDown();
  });
  const send = async (text) => {
    const body = new FormData();
    body.set("text", text);
    const r = await fetch(`/actions/${RP.action}/input`, { method: "POST", body });
    if (!r.ok) toast("Die Aktion nimmt keine Eingaben mehr an.", "error");
  };
  $("#composer").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = $("#composer-input");
    send(input.value);
    input.value = "";
  });
  $$("[data-answer]").forEach((b) => b.addEventListener("click", () => send(b.dataset.answer)));
}

/* ---------- websocket ---------- */
function connect() {
  if (!RP.loggedIn) return;
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws${RP.action ? `?action=${RP.action}` : ""}`);
  ws.onmessage = (m) => {
    const ev = JSON.parse(m.data);
    if (ev.t === "backlog") {
      $(".skeleton-lines", term)?.remove();
      ev.items.forEach(appendLog);
      if (!ev.items.length && !term.childElementCount) term.innerHTML = '<div id="term-empty" class="text-zinc-600">Noch keine Ausgabe …</div>';
      if (ev.status) setActionState(ev.status);
      scrollDown();
    } else if (ev.t === "log") {
      appendLog(ev);
      scrollDown();
    } else if (ev.t === "status") onStatus(ev);
  };
  ws.onclose = (e) => { if (e.code !== 4401) setTimeout(connect, 2000); };
}
connect();

/* ---------- self-update: wait for the new version, then reload ---------- */
if ($("#update-progress")) {
  const before = $("#current-version").textContent.trim();
  let sawDown = false;
  setInterval(async () => {
    try {
      const r = await fetch("/api/version", { cache: "no-store" });
      const { version } = await r.json();
      if (version !== before || sawDown) location.href = "/system";
    } catch {
      sawDown = true;
      $("#update-status").textContent = "RootPulse startet neu …";
    }
  }, 3000);
}

/* ---------- tabs + client-side table filter ---------- */
/* command templates: show the placeholder inputs of the chosen template only */
$$("form").forEach((form) => {
  const blocks = $$("[data-tpl-for]", form);
  if (!blocks.length) return;
  const sync = () => {
    const kind = $('[name="kind"]:checked', form)?.value;
    blocks.forEach((b) => { b.hidden = b.dataset.tplFor !== kind; });
  };
  form.addEventListener("change", sync);
  sync();
});

$$("[data-tabs]").forEach((box) => {
  const filter = $("[data-filter]", box);
  const active = () => $("[data-panel]:not([hidden])", box);
  const apply = () => {
    const q = filter.value.trim().toLowerCase();
    const rows = $$("tr[data-row]", active());
    let shown = 0;
    rows.forEach((r) => { const hit = !q || r.dataset.row.includes(q); r.hidden = !hit; shown += hit; });
    $("[data-nomatch]", box).classList.toggle("hidden", !(q && rows.length && !shown));
  };
  $$("[data-tab]", box).forEach((t) => t.addEventListener("click", () => {
    $$("[data-tab]", box).forEach((x) => x.classList.toggle("active", x === t));
    $$("[data-panel]", box).forEach((p) => (p.hidden = p.dataset.panel !== t.dataset.tab));
    apply();
  }));
  filter.addEventListener("input", apply);
});

$$("[data-list-filter]").forEach((f) => f.addEventListener("input", () => {
  const q = f.value.trim().toLowerCase();
  $$("[data-filter-text]", $(f.dataset.listFilter)).forEach((el) => {
    el.hidden = Boolean(q) && !el.dataset.filterText.toLowerCase().includes(q);
  });
}));

/* ---------- mass action progress ---------- */
function renderBatch() {
  const states = Object.values(RP.batch);
  const count = (s) => states.filter((x) => x === s).length;
  $$("[data-batch-count]").forEach((el) => {
    const n = count(el.dataset.batchCount);
    el.lastElementChild.textContent = n;
    el.classList.toggle("hidden", !n);
  });
  const done = states.filter((s) => FINAL.includes(s)).length;
  $("#batch-done").textContent = done;
  $$("[data-bar]").forEach((el) => {
    const n = el.dataset.bar === "failed" ? count("failed") + count("interrupted") : count("success");
    el.style.width = `${(100 * n) / (states.length || 1)}%`;
  });
  $("#batch-cancel").classList.toggle("hidden", done === states.length);
}
if (RP.batch) renderBatch();
