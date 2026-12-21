"use strict";
// cascade-nids interactive explorer. Reads recorded results from data.json.

const $ = (sel, el = document) => el.querySelector(sel);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let DATA = null;
let FILTER = { tech: "ALL", q: "" };
let SELECTED = null;

function boot(d) { DATA = d; init(); }

if (typeof window !== "undefined" && window.__DEMO_DATA__) {
  boot(window.__DEMO_DATA__); // embedded: data is inlined
} else {
  fetch("data.json")
    .then((r) => { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
    .then(boot)
    .catch((e) => {
      $("#detail").innerHTML =
        `<div class="empty"><p>Could not load <code>data.json</code> (${esc(e.message)}).</p>
         <p class="muted">Serve this folder over HTTP (e.g. <code>python3 -m http.server</code>) rather than opening the file directly.</p></div>`;
    });
}

function init() {
  $("#aboutNote").textContent = DATA.about.note;
  $("#footerNote").textContent = DATA.about.sanitization;
  renderStats();
  renderFunnel();
  renderFeatured();
  renderTechFilter();
  renderList();
  $("#search").addEventListener("input", (e) => { FILTER.q = e.target.value.trim().toLowerCase(); renderList(); });
  if (DATA.featured && DATA.featured.length) select(DATA.featured[0].id);
  setupTabs();
  renderResults();
}

function setupTabs() {
  const tabs = Array.from(document.querySelectorAll(".tab"));
  if (!tabs.length) return;
  const views = { explorer: $("#view-explorer"), results: $("#view-results") };
  tabs.forEach((t) => t.addEventListener("click", () => {
    const v = t.dataset.view;
    tabs.forEach((x) => {
      const on = x === t;
      x.classList.toggle("active", on);
      x.setAttribute("aria-selected", on ? "true" : "false");
    });
    Object.entries(views).forEach(([k, el]) => { if (el) el.hidden = (k !== v); });
    window.scrollTo({ top: 0, behavior: "smooth" });
  }));
}
function renderStats() {
  const s = DATA.summary;
  const pctCleared = Math.round((s.cleared_stage1 / s.total) * 100);
  const cards = [
    { num: s.total, lbl: "Sessions" },
    { num: pctCleared + "%", lbl: "Cleared at Stage 1", accent: true },
    { num: s.escalated_stage2, lbl: "Escalated to LLM" },
    { num: s.malicious, lbl: "Malicious found" },
    { num: Object.keys(s.by_technique).length, lbl: "MITRE techniques" },
  ];
  $("#stats").innerHTML = cards.map((c) =>
    `<div class="stat ${c.accent ? "accent" : ""}"><div class="num">${esc(c.num)}</div><div class="lbl">${esc(c.lbl)}</div></div>`
  ).join("");
}

function renderFunnel() {
  const s = DATA.summary;
  const cleared = s.cleared_stage1;
  const mal = s.malicious;
  const escBenign = Math.max(0, s.escalated_stage2 - mal); // escalated but LLM cleared
  const seg = (n, cls, label) => `<div class="seg ${cls}" style="flex:${n}" title="${label}: ${n}"><span>${n}</span></div>`;
  $("#funnel").innerHTML = `
    <div class="funnel-bar">
      ${seg(cleared, "g", "Cleared at Stage 1 (benign)")}
      ${seg(escBenign, "t", "Escalated, LLM cleared")}
      ${seg(mal, "r", "Escalated, LLM flagged malicious")}
    </div>
    <div class="funnel-legend">
      <span><i class="sw g"></i>${cleared} cleared at the gate (microseconds)</span>
      <span><i class="sw t"></i>${escBenign} escalated → benign</span>
      <span><i class="sw r"></i>${mal} escalated → malicious</span>
    </div>`;
}

function renderFeatured() {
  $("#featured").innerHTML = DATA.featured.map((f) => {
    const s = sessionById(f.id);
    const label = f.label || (s && s.mitre ? s.mitre.id : (s ? s.verdict : f.id));
    return `<button class="chip" data-id="${esc(f.id)}" title="${esc(f.note)}">${esc(label)}</button>`;
  }).join("");
  $("#featured").querySelectorAll(".chip").forEach((b) =>
    b.addEventListener("click", () => select(b.dataset.id)));
}

function renderTechFilter() {
  const s = DATA.summary;
  const opts = [
    { key: "ALL", label: "All", count: s.total },
    { key: "BENIGN", label: "Benign", count: s.benign },
  ].concat(Object.keys(s.by_technique).sort().map((t) => ({ key: t, label: t, count: s.by_technique[t] })));
  $("#techFilter").innerHTML = opts.map((o) =>
    `<button class="chip ${o.key === FILTER.tech ? "active" : ""}" data-key="${esc(o.key)}">${esc(o.label)}<span class="c">${o.count}</span></button>`
  ).join("");
  $("#techFilter").querySelectorAll(".chip").forEach((b) =>
    b.addEventListener("click", () => { FILTER.tech = b.dataset.key; renderTechFilter(); renderList(); }));
}

function filtered() {
  return DATA.sessions.filter((s) => {
    if (FILTER.tech === "BENIGN" && s.verdict !== "BENIGN") return false;
    if (FILTER.tech !== "ALL" && FILTER.tech !== "BENIGN" && (!s.mitre || s.mitre.id !== FILTER.tech)) return false;
    if (FILTER.q) {
      const hay = (s.id + " " + s.host + " " + s.verdict + " " + (s.mitre ? s.mitre.id : "")).toLowerCase();
      if (!hay.includes(FILTER.q)) return false;
    }
    return true;
  });
}

function renderList() {
  const rows = filtered();
  $("#listCount").textContent = `(${rows.length})`;
  $("#sessionList").innerHTML = rows.map((s) => {
    const mal = s.verdict === "MALICIOUS";
    const stage = s.decided_by === "STAGE2" ? `<span class="tag s2">LLM</span>` : `<span class="tag">gate</span>`;
    return `<li data-id="${esc(s.id)}" class="${SELECTED === s.id ? "sel" : ""}">
      <span class="dot ${mal ? "m" : "b"}"></span>
      <span class="si-id">${esc(s.id.replace("win_", ""))}</span>
      <span class="si-meta">${esc(s.mitre ? s.mitre.id : "benign")} ${stage}</span>
    </li>`;
  }).join("");
  $("#sessionList").querySelectorAll("li").forEach((li) =>
    li.addEventListener("click", () => select(li.dataset.id)));
}

function sessionById(id) { return DATA.sessions.find((s) => s.id === id); }

function select(id) {
  SELECTED = id;
  renderList();
  renderDetail(sessionById(id));
  document.querySelector(".detail").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function pct(p) { return Math.round((p || 0) * 1000) / 10; }

function renderDetail(s) {
  if (!s) return;
  const mal = s.verdict === "MALICIOUS";
  const escalated = s.decided_by === "STAGE2";

  // Tier 0
  const sigs = Object.keys(s.suricata || {});
  const t0 = sigs.length
    ? `<div class="v">${sigs.map((k) => esc(k) + " ×" + s.suricata[k]).join("<br>")}</div>`
    : `<div class="k">No signature match<br><span class="muted">(expected: ET-Open rules target known commodity threats, not this traffic)</span></div>`;

  // Tier 1
  const p = pct(s.stage1_prob);
  const t1cls = escalated ? "on" : "cleared";
  const t1 = `
    <div class="prob"><i style="width:${Math.max(2, p)}%"></i></div>
    <div class="row"><span class="k">malicious probability</span> <b class="mono">${p}%</b></div>
    <div class="row verd">${escalated ? "⤴ Escalated to the LLM" : "✓ Cleared as benign"}</div>
    ${s.override ? `<div class="row k">heuristic override: <span class="mono">${esc(s.override)}</span></div>` : ""}`;

  // Tier 2
  let t2cls = "skip", t2;
  if (s.stage2) {
    t2cls = s.stage2.verdict === "MALICIOUS" ? "flag" : "cleared";
    const m = s.mitre;
    t2 = `
      <div class="row verd">${esc(s.stage2.verdict)}${s.stage2.severity ? ` <span class="sev">· ${esc(s.stage2.severity)}</span>` : ""}</div>
      ${m ? `<div class="row"><span class="k">MITRE</span> <a href="${esc(m.url)}" target="_blank" rel="noopener"><b class="mono">${esc(m.id)}</b></a> ${esc(m.name)} <span class="k">(${esc(m.tactic)})</span></div>` : `<div class="row k">no technique (benign)</div>`}
      ${s.stage2.evidence_flows && s.stage2.evidence_flows.length ? `<div class="row"><span class="k">evidence flows</span> <span class="mono">${esc(s.stage2.evidence_flows.join(", "))}</span></div>` : ""}`;
  } else {
    t2 = `<div class="k">Not escalated. The Stage-1 gate cleared this session, so the LLM never ran.</div>`;
  }

  const head = `
    <div class="d-head">
      <span class="badge ${mal ? "m" : "b"}">${esc(s.verdict)}</span>
      <span class="sev">severity ${esc(s.severity)} · ${esc(s.mitigation)}</span>
      <span class="id">${esc(s.id)}</span>
      <span class="host">analyst view: <b class="mono">${esc(s.host)}</b> · ${esc(s.time)} · ~${esc(s.latency_ms)} ms</span>
    </div>`;

  const arrow = `<div class="arrow" aria-hidden="true">→</div>`;
  const pipe = `
    <div class="pipe">
      <div class="tier ${sigs.length ? "flag" : ""}"><h4>Tier 0 · Suricata</h4>${t0}</div>${arrow}
      <div class="tier ${t1cls}"><h4>Tier 1 · LightGBM gate</h4>${t1}</div>${arrow}
      <div class="tier ${t2cls}"><h4>Tier 2 · LLM triage</h4>${t2}</div>
    </div>`;

  const reason = s.stage2 && s.stage2.reasoning
    ? `<div class="reason"><b>LLM reasoning:</b> ${esc(s.stage2.reasoning)}</div>` : "";

  const win = `
    <div class="winwrap">
      <h4>Model input (sanitized window)</h4>
      <div class="win">${highlightWindow(s.window_text, s.evidence_flows)}</div>
      <p class="legend"><span class="sw"></span> flows the LLM cited as evidence · identifiers are tokenized (INTERNAL_HOST_k, DOMAIN_k) before the model sees them</p>
    </div>`;

  const extra = [];
  const asArr = (v) => Array.isArray(v) ? v : (v == null || v === "" ? [] : [v]);
  const ow = asArr(s.owasp), cv = asArr(s.cve);
  if (ow.length) extra.push(`<span><b>OWASP:</b> ${esc(ow.join(", "))}</span>`);
  if (cv.length) extra.push(`<span><b>CVE:</b> ${esc(cv.join(", "))}</span>`);
  const meta = `<div class="meta"><span><b>decided by</b> ${escalated ? "Tier 2 (LLM)" : "Tier 1 (gate)"}</span>
    <span><b>flows</b> ${s.evidence_flows.length ? s.evidence_flows.length + " cited" : "—"}</span>${extra.join("")}</div>`;

  $("#detail").innerHTML = head + pipe + reason + win + meta;
}

function highlightWindow(text, evidence) {
  const ev = new Set((evidence || []).map(Number));
  return String(text || "").split("\n").map((line) => {
    const m = line.match(/^FLOW\s+(\d+)/);
    const safe = esc(line);
    return (m && ev.has(Number(m[1]))) ? `<span class="ev">${safe}</span>` : safe;
  }).join("\n");
}

// ---- Results & Evaluations tab ---------------------------------------------
// Renders DATA.evals (generated from demo/evals.json, which mirrors RESULTS.md
// and reports/*.json). All figures are from logged held-out runs.

function tiles(list, cls) {
  if (!list || !list.length) return "";
  const t = list.map((h) =>
    `<div class="stat"><div class="num">${esc(h.num)}</div><div class="lbl">${esc(h.lbl)}</div></div>`).join("");
  return `<div class="rstats ${cls || ""}">${t}</div>`;
}

function resultTable(t) {
  const hl = (typeof t.highlight === "number") ? t.highlight : -1;
  const cap = t.caption ? `<caption>${esc(t.caption)}</caption>` : "";
  const cell = (tag, c, i) =>
    `<${tag} class="${i === hl ? "hl" : ""}${i === 0 ? " lead" : ""}">${esc(c)}</${tag}>`;
  const head = `<tr>${t.columns.map((c, i) => cell("th", c, i)).join("")}</tr>`;
  const body = t.rows.map((r) => `<tr>${r.map((c, i) => cell("td", c, i)).join("")}</tr>`).join("");
  return `<div class="rtable-wrap"><table class="rtable">${cap}<thead>${head}</thead><tbody>${body}</tbody></table></div>`;
}

function fmtRatio(v) { return v.toFixed(3).replace(/0+$/, "").replace(/\.$/, ""); }

function barChart(c) {
  const raw = c.fmt === "raw";
  const max = c.max || Math.max.apply(null, c.bars.map((b) => b.value)) || 1;
  const label = (b) => {
    const pre = b.approx ? "~" : "";
    return raw ? pre + b.value.toLocaleString("en-US") + (c.suffix || "") : pre + fmtRatio(b.value);
  };
  const cap = c.caption ? `<div class="chart-cap">${esc(c.caption)}</div>` : "";
  const rows = c.bars.map((b) => {
    const w = Math.max(1.5, (b.value / max) * 100);
    const tone = ["good", "bad", "mid", "accent"].indexOf(b.tone) >= 0 ? b.tone : "accent";
    return `<div class="bar-row">
      <div class="bar-top"><span class="bl">${esc(b.label)}</span><span class="bv mono">${esc(label(b))}</span></div>
      <div class="bar-track"><i class="bar-fill ${tone}" style="width:${w}%"></i></div>
    </div>`;
  }).join("");
  return `<div class="chart">${cap}<div class="bars">${rows}</div></div>`;
}

function renderEvalSection(s) {
  const pill = s.tier ? `<span class="rpill">${esc(s.tier)}</span>` : "";
  const blurb = s.blurb ? `<p class="rblurb">${esc(s.blurb)}</p>` : "";
  const tbls = (s.tables || []).map(resultTable).join("");
  const chts = (s.charts || []).map(barChart).join("");
  const note = s.note ? `<p class="rnote">${esc(s.note)}</p>` : "";
  return `<section class="rcard" id="r-${esc(s.id)}">
    <div class="rcard-head">${pill}<h3>${esc(s.title)}</h3></div>
    ${blurb}${tiles(s.stats, "sm")}${tbls}${chts}${note}
  </section>`;
}

function renderResults() {
  const root = $("#results");
  if (!root) return;
  const E = DATA.evals;
  if (!E || !E.sections) {
    root.innerHTML = `<p class="empty">No evaluation data found in <code>data.json</code>.</p>`;
    return;
  }
  const head = `<div class="results-head">
      <h2>Results &amp; Evaluations</h2>
      <p class="results-src">${esc(E.source || "")}</p>
    </div>`;
  root.innerHTML = head + tiles(E.headline) + E.sections.map(renderEvalSection).join("");
}
