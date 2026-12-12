// Dependency Intelligence dashboard: no framework, no build step.
"use strict";

const $ = (selector) => document.querySelector(selector);

const escapeHTML = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch]));

async function getJSON(url, options) {
  const res = await fetch(url, options);
  let body = {};
  try {
    body = await res.json();
  } catch {
    // keep the status-based message
  }
  if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
  return body;
}

function ago(iso) {
  if (!iso) return "";
  const then = new Date(iso).getTime();
  if (!then) return "";
  const seconds = Math.max(0, (Date.now() - then) / 1000);
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function showError(message) {
  const box = $("#error");
  box.textContent = message;
  box.hidden = false;
}

function hideError() {
  $("#error").hidden = true;
}

/* ---------- startup ---------- */

async function init() {
  try {
    const [health, sources] = await Promise.all([getJSON("/api/health"), getJSON("/api/sources")]);
    const pill = $("#mode-pill");
    if (health.offline) {
      pill.textContent = "offline";
      pill.dataset.mode = "offline";
    } else if (sources.sources.some((source) => source.name === "fixture")) {
      pill.textContent = "demo";
      pill.dataset.mode = "demo";
    } else {
      pill.textContent = "live";
      pill.dataset.mode = "live";
    }
    renderSources(sources);
  } catch {
    $("#mode-pill").textContent = "API unreachable";
  }
}

function renderSources(sources) {
  const grid = $("#source-grid");
  grid.innerHTML = sources.sources.map((source) => `
    <article class="source glass">
      <div class="source-name">${escapeHTML(source.name)}</div>
      <p class="source-kinds">${escapeHTML((source.kinds || []).join(" · "))}</p>
      <p class="source-stats">${source.requests} requests · ${source.failures} failures</p>
    </article>`).join("");
  $("#sources").hidden = false;
}

/* ---------- enrich ---------- */

async function enrich() {
  const input = $("#input").value.trim();
  if (!input) {
    showError("Paste an SBOM or at least one PURL.");
    return;
  }
  const kinds = [...document.querySelectorAll(".chip.is-on")].map((chip) => chip.dataset.kind);
  if (!kinds.length) {
    showError("Select at least one signal.");
    return;
  }
  setLoading(true);
  hideError();
  try {
    const data = await getJSON("/api/enrich", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ input, kinds }),
    });
    render(data);
  } catch (err) {
    showError(err.message);
  } finally {
    setLoading(false);
  }
}

function setLoading(loading) {
  const button = $("#enrich-btn");
  button.disabled = loading;
  button.querySelector(".btn-label").textContent = loading ? "Enriching…" : "Enrich";
}

/* ---------- render ---------- */

function render(data) {
  const byPurl = new Map();
  for (const signal of data.signals || []) {
    if (!byPurl.has(signal.purl)) byPurl.set(signal.purl, []);
    byPurl.get(signal.purl).push(signal);
  }

  const all = data.signals || [];
  const count = (predicate) => all.filter(predicate).length;
  setStat("#stat-packages", data.purls.length, "good");
  setStat("#stat-outdated", count((s) => s.kind === "versions" && ["patch", "minor", "major"].includes(s.details?.distance)), "warn");
  setStat("#stat-eol", count((s) => s.kind === "eol" && (s.severity === "critical" || s.severity === "warning")), "bad");
  setStat("#stat-withdrawn", count((s) => s.kind === "publication" && (s.details?.deprecated || s.details?.yanked)), "warn");
  setStat("#stat-unknown", count((s) => s.state === "not_evaluated"), "muted");
  $("#summary").hidden = false;

  const results = $("#results");
  results.innerHTML = "";
  if (!byPurl.size) {
    results.innerHTML = `<div class="empty">No packages were found in that document.</div>`;
    return;
  }
  let index = 0;
  for (const [purl, signals] of byPurl) {
    results.appendChild(packageCard(purl, signals, index++));
  }
}

function setStat(selector, value, tone) {
  const el = $(selector);
  el.textContent = value;
  el.closest(".stat").dataset.tone = tone;
}

function packageCard(purl, signals, index) {
  const card = document.createElement("article");
  card.className = "pkg glass";
  card.style.animationDelay = `${Math.min(index * 45, 400)}ms`;

  const version = purl.includes("@") ? purl.split("@").pop() : "no version";
  card.innerHTML = `
    <button class="pkg-head" type="button" aria-expanded="false">
      <span class="pkg-name">
        <span class="pkg-purl">${escapeHTML(purl)}</span>
        <span class="pkg-meta">${escapeHTML(version)} · ${signals.length} signal${signals.length === 1 ? "" : "s"}</span>
      </span>
      <span class="pkg-badges">${badges(signals)}</span>
      <span class="chevron" aria-hidden="true">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="m6 9 6 6 6-6"/></svg>
      </span>
    </button>
    <div class="pkg-body"><div class="pkg-body-inner">${signals.map(signalRow).join("")}</div></div>`;

  const head = card.querySelector(".pkg-head");
  head.addEventListener("click", () => {
    const open = card.classList.toggle("is-open");
    head.setAttribute("aria-expanded", String(open));
  });
  return card;
}

function badges(signals) {
  const out = [];
  for (const signal of signals) {
    if (signal.kind === "versions") {
      const distance = signal.details?.distance;
      if (["major", "minor", "patch"].includes(distance)) {
        out.push(`<span class="badge" data-tone="${distance}">${distance === "major" ? "major behind" : distance + " behind"}</span>`);
      } else if (distance === "unknown") {
        out.push(`<span class="badge" data-tone="unknown">distance unknown</span>`);
      }
    }
    if (signal.kind === "eol") {
      if (signal.severity === "critical") out.push(`<span class="badge" data-tone="eol">EOL</span>`);
      else if (signal.severity === "warning") out.push(`<span class="badge" data-tone="warning">EOL soon</span>`);
      else if (signal.state === "not_evaluated") out.push(`<span class="badge" data-tone="unknown">EOL not evaluated</span>`);
    }
    if (signal.kind === "publication") {
      if (signal.details?.yanked) out.push(`<span class="badge" data-tone="warning">yanked</span>`);
      else if (signal.details?.deprecated) out.push(`<span class="badge" data-tone="warning">deprecated</span>`);
      else if (signal.state === "not_evaluated") out.push(`<span class="badge" data-tone="unknown">publication not evaluated</span>`);
    }
  }
  return out.length ? out.join("") : `<span class="badge" data-tone="ok">no findings</span>`;
}

function signalRow(signal) {
  const tone = signal.state === "not_evaluated" ? "unknown" : signal.severity;
  const provenance = (signal.provenance || [])[0] || {};
  const state = provenance.status === "negative"
    ? "no data"
    : provenance.status === "not_evaluated"
      ? "not evaluated"
      : "evaluated";
  return `
    <div class="signal">
      <span class="signal-dot" data-sev="${tone}"></span>
      <span>
        <span class="signal-title">${escapeHTML(signal.title)}</span>
        <div class="signal-summary">${escapeHTML(signal.summary)}</div>
      </span>
      <span class="provenance">
        <b>${escapeHTML(provenance.source || "none")}</b>
        <span>${state}${provenance.stale ? " · stale" : ""}</span>
        <span>${escapeHTML(ago(provenance.retrieved_at))}</span>
      </span>
    </div>`;
}

/* ---------- events ---------- */

$("#enrich-btn").addEventListener("click", enrich);
$("#demo-btn").addEventListener("click", async () => {
  hideError();
  try {
    const demo = await getJSON("/api/demo");
    $("#input").value = demo.input;
  } catch (err) {
    showError(err.message);
  }
});
document.querySelectorAll(".chip").forEach((chip) => {
  chip.addEventListener("click", () => chip.classList.toggle("is-on"));
});
// Ctrl/Cmd+Enter submits from the textarea.
$("#input").addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === "Enter") enrich();
});

init();
