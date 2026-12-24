/* Sentinel-QNX dashboard: read-only, polls dashd once per second.
 * All state text goes through textContent (never innerHTML): diagnostic frames
 * can carry attacker-controlled text and must stay data. */
"use strict";

const $ = (id) => document.getElementById(id);
let fails = 0;
let activeTab = "ids";

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v; else e.setAttribute(k, v);
  }
  for (const k of kids) if (k !== null && k !== undefined) e.append(k instanceof Node ? k : String(k));
  return e;
}
function fill(node, kids) { node.replaceChildren(...kids); }
function waiting(node, what) { fill(node, [el("span", { class: "waiting" }, `waiting for ${what}…`)]); }
function isEmpty(o) { return !o || (typeof o === "object" && !Array.isArray(o) && Object.keys(o).length === 0); }
function hhmmss(ts) { if (!ts) return ""; const d = new Date(ts); return isNaN(d) ? String(ts).slice(11, 19) : d.toLocaleTimeString([], { hour12: false }); }

async function get(path) {
  const r = await fetch(path, { cache: "no-store" });
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return r.json();
}
const snap = (n) => get(`/api/${n}`);
const events = (n, k = 50) => get(`/api/events/${n}?n=${k}`);

/* one line per step of a decision: which model (or the gate) said what. All of it is shown as text, never as markup. */
const cut = (s, n) => { s = String(s || ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; };
function jobLine(j) {
  const a = j.answer || {};
  if (j.status !== "ok") return `${j.job}: ${j.status === "rejected" ? "answer refused by the checks" : j.status}`;
  if (j.job === "triage") {
    const r = a.results || [], n = r.filter((x) => x.label === "escalate").length;
    return `sorted ${r.length} events, ${n} to escalate${a.wake && a.wake !== "none" ? `, asks for the ${a.wake}` : ""}`;
  }
  if (j.job === "incident" || j.job === "revise") return `${j.job === "revise" ? "looked again: " : "explains: "}${cut(a.hypothesis, 150)} (confidence ${a.confidence ?? "?"})`;
  if (j.job === "second-opinion") return `checks that: ${a.verdict || "?"}${a.reason ? `, ${cut(a.reason, 120)}` : ""}`;
  if (j.job === "attack-map") return `names techniques: ${(a.attack_techniques || []).map((t) => t.id).join(", ") || "none"}`;
  if (j.job === "sweep") return `second look: ${(a.concerns || []).length ? `raises ${a.concerns.map((c) => c.event_id).join(", ")}` : "nothing to raise"}`;
  return `${j.job}: done`;
}
function chain(jobs, gate, denied) {
  const badge = { watcher: "badge", analyst: "badge warn", specialist: "badge ok" };
  const steps = jobs.map((j) => ({ ts: j.ts, who: j.model_slot || "model", cls: badge[j.model_slot] || "badge", text: jobLine(j), bad: j.status !== "ok" }))
    .concat(gate.map((g) => ({ ts: g.ts, who: "gate", cls: "badge", text: `${g.kind}: ${cut(g.msg, 160)}`, bad: false })))
    .concat(denied.filter((c) => c.src === "gated").map((c) => ({ ts: c.ts, who: "gate", cls: "badge bad", text: cut(c.msg, 170), bad: true })));
  return steps.sort((x, y) => String(x.ts).localeCompare(String(y.ts))).slice(-12).reverse();
}

function eventRow(e) {
  const sev = e.sev || (e.kind && e.kind !== "OK" ? "high" : "info");
  return el("li", { class: `sev-${sev}` },
    el("span", { class: "t" }, hhmmss(e.ts)),
    el("span", {}, el("span", { class: "badge" }, e.src || e.rule || "?")),
    el("span", {}, el("b", {}, e.kind || ""), " ", e.msg || e.detail || "", e.attack ? el("span", { class: "badge", title: "mapped by rule, not by the model" }, e.attack) : ""));
}

function table(node, headers, rows) {
  const thead = el("tr", {}, ...headers.map((h) => el("th", {}, h)));
  fill(node, [thead, ...rows.map((r) => el("tr", {}, ...r.map((c) => el("td", {}, c))))]);
}

/* ---------- fixed panels ---------- */
function renderHealth(h) {
  const s = $("score");
  if (isEmpty(h)) { s.textContent = "--"; s.className = "score"; waiting($("factors"), "collectord"); $("health-meta").textContent = ""; return; }
  s.textContent = h.score;
  s.className = "score " + (h.score >= 80 ? "ok" : h.score >= 50 ? "warn" : "bad");
  const f = h.factors || {};
  fill($("factors"), [
    ["incidents (60 s)", f.incidents_60s], ["throttled", f.throttled], ["unexpected listener", f.unexpected_listener], ["integrity failure", f.integrity_fail],
  ].map(([k, v]) => el("li", {}, el("span", {}, k), el("b", {}, v ?? "-"))));
  const t = h.temp_c !== undefined ? `${h.temp_c} °C` : "";
  $("health-meta").textContent = [t, h.free_mb !== undefined ? `${h.free_mb} MB free` : "", h.uptime_s !== undefined ? `up ${Math.round(h.uptime_s / 60)} min` : ""].filter(Boolean).join(" · ");
}

function renderWall(list) {
  if (!list.length) return fill($("wall"), [el("li", { class: "sev-info" }, el("span", {}), el("span", {}), el("span", { class: "waiting" }, "no denials yet"))]);
  fill($("wall"), list.slice(-30).reverse().map(eventRow));
}

function renderCrypto(c) {
  const chans = (c && c.channels) || [];
  if (!chans.length) return waiting($("crypto"), "uplinkd");
  fill($("crypto"), chans.map((ch) => {
    const hybrid = ch.mode === "hybrid";
    return el("div", { class: `chan ${hybrid ? "hybrid" : "legacy"}` },
      el("div", {}, el("b", {}, ch.name || "channel"), " ",
        el("span", { class: `badge ${hybrid ? "ok" : "bad"}` }, hybrid ? "hybrid: quantum-resistant" : "legacy: quantum-vulnerable")),
      el("div", { class: "small muted" }, [ch.kem, ch.sig, ch.aead].filter(Boolean).join(" · ")),
      el("div", { class: "small" }, `${ch.frames ?? 0} frames · handshake ${hhmmss(ch.last_handshake) || "-"}`));
  }));
}

/* ---------- tabs ---------- */
const tabs = {
  async ids() {
    const [s, inc] = await Promise.all([snap("sentinel"), events("incidents", 50)]);
    if (isEmpty(s)) waiting($("ids-counters"), "sentineld");
    else fill($("ids-counters"), [
      el("span", { class: "counter" }, "accepted", el("b", {}, s.accepted)),
      el("span", { class: "counter" }, "dropped", el("b", {}, s.dropped)),
      ...Object.entries(s.by_kind || {}).filter(([, v]) => v > 0).map(([k, v]) => el("span", { class: "counter" }, k, el("b", {}, v)))]);
    table($("ids-signals"), ["signal", "value", "accepted", "dropped"],
      ((s && s.signals) || []).map((g) => [g.name, g.value, g.accepted, g.dropped]));
    if (!inc.length) waiting($("incidents"), "incidents"); else fill($("incidents"), inc.slice().reverse().map(eventRow));
  },
  async pf() {
    const p = await snap("pfban");
    $("pf-table").textContent = p.table ? `table <${p.table}>, ${p.bans_total ?? 0} bans total` : "";
    table($("pf"), ["ip", "reason", "expires in"], (p.active || []).map((b) => [b.ip, b.reason, `${b.expires_in_s} s`]));
  },
  async mem() {
    const m = await snap("memwatch");
    $("mem-sys").textContent = m.free_mb !== undefined ? `${m.free_mb}${m.total_mb ? ` of ${m.total_mb}` : ""} MB free, floor ${m.floor_mb} MB` : "";
    table($("mem"), ["process", "pid", "MB", "cap", "", "kills"], (m.procs || []).map((p) => {
      const pct = p.cap_mb ? Math.min(100, (100 * p.mb) / p.cap_mb) : 0;
      const fillBar = el("i"); fillBar.style.width = `${pct}%`;     // CSSOM, allowed under CSP (style attrs are not)
      return [p.name, p.pid, p.mb ?? "n/a", p.cap_mb || "-", el("div", { class: `bar ${pct >= 100 ? "over" : ""}` }, fillBar), p.kills];
    }));
  },
  async ota() {
    const [o, ev] = await Promise.all([snap("ota"), events("ota", 20)]);
    if (isEmpty(o)) { waiting($("ota-slots"), "otad"); waiting($("ota-last"), "otad"); }
    else {
      fill($("ota-slots"), ["A", "B"].map((k) => el("div", { class: `slot ${o.active === k ? "active" : ""}` },
        el("div", {}, el("b", {}, `slot ${k}`), o.active === k ? " (active)" : ""), el("div", { class: "muted" }, (o.slots && o.slots[k] && o.slots[k].version) || "empty"))));
      const l = o.last || {};
      const half = (name, v) => el("div", {}, `${name}: `, el("span", { class: `badge ${v === "OK" ? "ok" : "bad"}` }, v || "-"));
      fill($("ota-last"), [el("div", { class: "mono" }, l.bundle || "-"), half("Ed25519", l.ed25519), half("ML-DSA-65", l.mldsa65),
        el("div", {}, "verdict: ", el("b", {}, l.verdict || "-"))]);
    }
    fill($("ota-events"), ev.slice().reverse().map(eventRow));
  },
  async hsm() {
    const inv = await snap("inventory").catch(() => []);
    if ($("inventory") && Array.isArray(inv)) table($("inventory"), ["key or channel", "algorithm", "held by", "ability needed", "after Q-day"],
      inv.map((r) => [r.key, r.algorithm, r.owner, r.ability, r.quantum]));
    const h = await snap("hsm");
    $("hsm-holder").textContent = h.holder || "hsmd";
    table($("hsm"), ["key", "algorithm", "required ability", "purpose", "quantum", "ops", "denied"],
      (h.keys || []).map((k) => [k.name, k.alg, k.ability, k.purpose, k.quantum, k.ops, k.denied]));
  },
  async ai() {
    const [m, d, g, q, nt, jobs, gev, den] = await Promise.all([snap("models"), snap("detect"), snap("gate"), events("queue", 12), events("notify", 8), events("jobs", 10), events("gate", 10).catch(() => []), events("containment", 10).catch(() => [])]);
    $("ai-models-note").textContent = isEmpty(m) ? "modeld not running" : `${m.swaps ?? 0} swaps · ${m.last || ""}${m.throttled ? " · throttled" : ""}`;
    table($("ai-models"), ["role", "model file", "state", "threads"], (m.models || []).map((x) => [x.role, x.file, x.state, x.threads]));
    $("ai-detect").textContent = isEmpty(d) ? "detectd not running" : `${d.templates} log templates · baseline ${d.baseline_trained ? "learned and frozen" : `learning (${d.baseline_samples} samples)`} · ${d.anomalies} anomalies`;
    const rows = (node, list, fn, none) => list.length ? fill(node, list.slice().reverse().map(fn)) : waiting(node, none);
    rows($("ai-queue"), q, (e) => el("li", { class: `sev-${e.severity >= 70 ? "high" : "info"}` }, el("span", { class: "t" }, hhmmss(e.ts)), el("span", {}, el("span", { class: "badge" }, `${e.id} · ${e.severity}`)), el("span", {}, el("b", {}, e.reason || ""), " ", e.text || "")), "events");
    rows($("ai-notify"), nt, (e) => el("li", { class: "sev-high" }, el("span", { class: "t" }, hhmmss(e.ts)), el("span", {}, el("span", { class: "badge" }, e.id || "")), el("span", {}, el("b", {}, e.reason || ""), " ", e.text || "")), "notifications");
    $("ai-gate").textContent = isEmpty(g) ? "" : `${g.frozen ? "FROZEN · " : ""}${g.tier1 === "enabled" ? "tier 1 enabled" : "tier 1 in dry run"} · ${g.denied ?? 0} denied`;
    const steps = chain(jobs, gev, den);
    steps.length ? fill($("ai-chain"), steps.map((s) => el("li", { class: `sev-${s.bad ? "high" : "info"}` }, el("span", { class: "t" }, hhmmss(s.ts)), el("span", {}, el("span", { class: s.cls }, s.who)), el("span", {}, s.text)))) : waiting($("ai-chain"), "a decision");
    table($("ai-pending"), ["#", "action", "parameters", "why it was asked"], (g.pending || []).map((p) => [p.id, p.action, p.params, p.reason]));
    rows($("ai-jobs"), jobs, (j) => el("li", { class: `sev-${j.status === "ok" ? "info" : "high"}` }, el("span", { class: "t" }, hhmmss(j.ts)), el("span", {}, el("span", { class: "badge" }, `${j.use_case} ${j.job}`)),
      el("span", {}, el("b", {}, `${j.status} · ${j.model_slot} · ${Math.round((j.took_ms || 0) / 1000)} s `), j.answer ? JSON.stringify(j.answer).slice(0, 260) : j.why || "")), "model jobs");
  },
  async adv() {
    const [a, d, so] = await Promise.all([snap("advisor"), events("diag", 20), snap("second_opinion").catch(() => ({}))]);
    $("adv-mode").textContent = a.mode === "llm" ? "local model, no cloud" : a.mode === "canned" ? "fixed-form text, no model" : a.mode || "";
    $("adv-text").textContent = a.explanation || "No explanation yet.";
    const sx = $("adv-second");
    if (sx) sx.textContent = so && so.verdict ? `Second opinion (security-tuned model, advice only): ${so.verdict}. ${so.reason || ""} ${(so.techniques || []).map((t) => t.id + " " + t.why).join(" | ")}` : "";
    $("adv-action").textContent = a.action ? JSON.stringify({ request: a.action, gate: a.gate_reply }, null, 2) : "";
    fill($("diag"), d.slice().reverse().map((e) => el("li", {}, el("span", { class: "t" }, hhmmss(e.ts)), el("span", {}, el("span", { class: "badge" }, e.src || "")), el("span", {}, e.text || ""))));
  },
};

async function tick() {
  $("clock").textContent = new Date().toLocaleTimeString([], { hour12: false });
  try {
    const [h, w, aw, c] = await Promise.all([snap("health"), events("containment", 30), events("advisor_wall", 30), snap("crypto")]);
    // advisor_wall = what the sandboxed advisor reports about its own attempts (untrusted, labelled as such)
    const self = aw.map((e) => ({ ...e, src: "advisor (self-report)" }));
    renderHealth(h); renderWall(w.concat(self).sort((a, b) => String(a.ts).localeCompare(String(b.ts)))); renderCrypto(c);
    await tabs[activeTab]();
    fails = 0;
  } catch (e) {
    fails++;
    console.warn(e);
  }
  $("conn").className = "dot " + (fails >= 2 ? "bad" : "ok");
}

for (const b of document.querySelectorAll("#tabs button")) {
  b.addEventListener("click", () => {
    activeTab = b.dataset.tab;
    document.querySelectorAll("#tabs button").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === `tab-${activeTab}`));
    history.replaceState(null, "", `#${activeTab}`);
    tick();
  });
}
/* a link like /#hsm opens that tab */
const wanted = document.querySelector(`#tabs button[data-tab="${location.hash.slice(1).replace(/[^a-z]/g, "")}"]`);
if (wanted) wanted.click(); else tick();
setInterval(tick, 1000);
