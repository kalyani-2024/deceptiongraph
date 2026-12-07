"use strict";

/* DeceptionGraph web interface. Plain JS, no build step, talks to the API it is served by. */

const STAGES = ["RECONNAISSANCE", "INITIAL_ACCESS", "DISCOVERY", "LATERAL_MOVEMENT", "COLLECTION", "EXFILTRATION"];
const STAGE_SHORT = ["Recon", "Access", "Discover", "Lateral", "Collect", "Exfil"];
const LAYERS = ["Internet", "Exposed", "Internal", "Restricted"];
const KIND_GLYPH = { CREDENTIAL: "KEY", DOCUMENT: "DOC", NETWORK: "NET" };
const SVG_NS = "http://www.w3.org/2000/svg";

/* Plain-language explanations, so the screen makes sense to someone new to security. */
const STRATEGY_HINT = {
  "attack-path": "Puts traps on the attacker's most likely routes to the crown jewels, so they are caught early.",
  risk: "Guards the highest-risk computers. Best protection for the crown jewels, but attackers are caught later.",
  centrality: "Puts traps on the most connected computers. In testing this was no better than random.",
  random: "Places traps at random. This is the baseline every other strategy has to beat.",
  ml: "Uses a machine-learning model trained on real attacks (LANL) to choose where to put traps. Needs a trained model.",
};
const ADVERSARY_HINT = {
  naive: "Takes the best-looking route and never notices traps. The best case for the defender.",
  cautious: "May notice an unconvincing trap and avoid it.",
  learning: "Cautious, and also remembers traps from earlier attacks.",
};
const STAGE_HINT = {
  RECONNAISSANCE: "Looking at the network from outside, not inside yet.",
  INITIAL_ACCESS: "Has broken into one computer.",
  DISCOVERY: "Exploring inside the network to see what else is there.",
  LATERAL_MOVEMENT: "Jumping from computer to computer, usually with stolen passwords. Traps are placed one step ahead.",
  COLLECTION: "Has reached the valuable data and is gathering it. The target is flooded with fake files.",
  EXFILTRATION: "Trying to send data out of the network. Time for the security team to respond.",
};
const VECTOR_WORDS = {
  PERIMETER_ENTRY: "from the internet",
  NETWORK_EXPLOIT: "using a software vulnerability",
  CREDENTIAL_REUSE: "with a stolen password",
  TRUSTED_SESSION: "by hijacking a logged-in session",
};

const state = {
  network: null,
  graph: null,
  layout: null,       // { pos: Map(id -> {x, y}), width, height }
  layoutFor: null,
  selected: null,
  view: { x: 0, y: 0, k: 1 },
  adversary: "naive",
  evAdversary: "naive",
  animating: false,
  prevDeployed: new Map(), // decoy id -> decoy, as of the last refresh
  fresh: new Set(),        // decoy ids placed by the last adaptation
  trackChanges: false,     // set before a refresh whose decoy changes should be shown as moves
};

const $ = (id) => document.getElementById(id);
const fmtPct = (v) => (v == null ? "–" : `${Math.round(v * 100)}%`);
const fmtNum = (v, d = 2) => (v == null ? "–" : Number(v).toFixed(d));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const child of children.flat()) {
    if (child == null) continue;
    node.append(child instanceof Node ? child : document.createTextNode(child));
  }
  return node;
}

/** replaceChildren that skips null/false, so optional sections can be written inline. */
function put(node, ...kids) {
  node.replaceChildren(...kids.flat().filter((k) => k != null && k !== false));
}

function svg(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) node.setAttribute(k, v);
  return node;
}

/* -- API ----------------------------------------------------------------------- */

let pending = 0;
function setBusy(delta) {
  pending = Math.max(0, pending + delta);
  $("busy").hidden = pending === 0;
}

async function api(path, { method = "GET", body, network = true, quiet = false } = {}) {
  const url = new URL(path, window.location.origin);
  if (network && state.network) url.searchParams.set("network", state.network);
  setBusy(1);
  try {
    const response = await fetch(url, {
      method,
      headers: body ? { "content-type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      if (quiet) return null;
      throw new Error(data.detail ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : response.statusText);
    }
    return data;
  } finally {
    setBusy(-1);
  }
}

let toastTimer;
/** Turn known server errors into something a viewer can act on. */
function friendly(message) {
  if (/target ranker not found/i.test(message)) {
    return "The ml strategy needs a model trained on the LANL dataset (dgraph lanl train), which isn't installed here. Pick another strategy, such as attack-path.";
  }
  if (/failed to fetch|networkerror/i.test(message)) {
    return "Can't reach the DeceptionGraph server. Is 'dgraph serve' still running?";
  }
  return message;
}

function toast(message) {
  const t = $("toast");
  t.textContent = friendly(message);
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 5000);
}

async function guarded(fn) {
  try { return await fn(); } catch (err) { toast(err.message || String(err)); }
}

/* -- boot ------------------------------------------------------------------------ */

async function boot() {
  wireControls();
  const [health, networks] = await Promise.all([api("/health", { network: false }), api("/networks", { network: false })]);
  renderBackends(health.backends.status || {});
  const strategy = $("strategy");
  for (const name of health.strategies) {
    strategy.append(el("option", { value: name, text: name === "ml" ? "ml (needs a trained model)" : name }));
  }
  strategy.value = health.strategies.includes("attack-path") ? "attack-path" : health.strategies[0];
  updateHints();
  if (!localStorage.getItem("dg-toured")) $("guide-btn").classList.add("pulse-btn");

  const select = $("network");
  for (const n of networks.networks) select.append(el("option", { value: n.path, text: n.label }));
  const preferred = networks.networks.find((n) => n.label === "campus") || networks.networks.find((n) => n.default) || networks.networks[0];
  if (preferred) {
    select.value = preferred.path;
    state.network = preferred.path;
    await loadNetwork();
  }
}

function renderBackends(status) {
  const box = $("backends");
  put(box);
  const names = { neo4j: "Neo4j", postgresql: "Postgres", redis: "Redis" };
  const anyConfigured = Object.keys(names).some((k) => status[k] && status[k] !== "not configured");
  if (!anyConfigured) {
    box.append(el("span", { class: "backend mode" }, "In-memory mode",
      el("span", { class: "info", tabindex: "0", "data-tip": "Running without databases: everything is kept in memory. Neo4j, PostgreSQL and Redis are optional extras.", text: "i" })));
    return;
  }
  for (const [key, label] of Object.entries(names)) {
    const s = status[key] || "not configured";
    const cls = s === "live" ? "live" : s.startsWith("down") ? "down" : "";
    box.append(el("span", { class: `backend ${cls}`, title: `${label}: ${s}` }, el("i"), label));
  }
}

async function loadNetwork() {
  state.selected = null;
  $("inspector").hidden = true;
  $("run-card").hidden = true;
  $("story-card").hidden = true;
  $("profile-card").hidden = true;
  $("ev-card").hidden = true;
  await refresh({ relayout: true });
}

async function refresh({ relayout = false } = {}) {
  const graph = await api("/graph?max_edges=1500");
  // Only ask for what exists: no deployment yet means no coverage, no loop yet means no status.
  const [deception, status, timeline] = await Promise.all([
    graph.deployed ? api("/deception", { quiet: true }) : null,
    graph.live ? api("/status", { quiet: true }) : null,
    graph.live ? api("/timeline?limit=60", { quiet: true }) : null,
  ]);
  state.graph = graph;

  // Which decoys appeared and which were used up since last time: shown on the map as moves.
  const deployed = new Map(graph.decoys.filter((d) => d.state === "DEPLOYED").map((d) => [d.id, d]));
  let added = [], gone = [];
  if (state.trackChanges && !relayout) {
    added = [...deployed.values()].filter((d) => !state.prevDeployed.has(d.id));
    gone = [...state.prevDeployed.values()].filter((d) => !deployed.has(d.id));
  }
  state.fresh = new Set(added.map((d) => d.id));
  state.prevDeployed = deployed;
  state.trackChanges = false;

  if (relayout || state.layoutFor !== state.network) {
    state.layout = computeLayout(graph);
    state.layoutFor = state.network;
    renderGraph();
    fitView();
  } else {
    renderGraph();
  }
  renderTopStats(graph, status);
  renderDefend(deception, graph);
  renderAttack(status, timeline, graph);
  if (added.length || gone.length) animateAdaptation(added, gone);
  if (state.selected) selectHost(state.selected, { keepOpen: true });
}

/* -- layout ---------------------------------------------------------------------- */

function computeLayout(graph) {
  const layers = [[], [], [], []];
  for (const n of graph.nodes) layers[n.layer].push(n);
  const neighbours = new Map(graph.nodes.map((n) => [n.id, []]));
  for (const e of graph.edges) {
    neighbours.get(e.source)?.push(e.target);
    neighbours.get(e.target)?.push(e.source);
  }
  // Start by risk, then a few barycentre sweeps to untangle the edges.
  for (const layer of layers) layer.sort((a, b) => b.risk - a.risk || a.id.localeCompare(b.id));
  const rank = new Map();
  const assign = () => layers.forEach((layer) => layer.forEach((n, i) => rank.set(n.id, layer.length > 1 ? i / (layer.length - 1) : 0.5)));
  assign();
  for (let sweep = 0; sweep < 6; sweep++) {
    for (const layer of layers) {
      const bary = new Map();
      for (const n of layer) {
        const ns = neighbours.get(n.id).filter((m) => rank.has(m) && m !== n.id);
        bary.set(n.id, ns.length ? ns.reduce((s, m) => s + rank.get(m), 0) / ns.length : rank.get(n.id));
      }
      layer.sort((a, b) => bary.get(a.id) - bary.get(b.id));
    }
    assign();
  }

  // Crowded layers wrap into several sub-columns instead of one endless line,
  // so a 500-host twin stays about as tall as a 16-host one.
  const total = graph.nodes.length;
  const rowsMax = total > 120 ? 32 : 14;
  // Small twins get generous spacing so every label stays readable.
  const gapY = total > 120 ? 22 : total > 40 ? 46 : 66;
  const gapX = total > 120 ? 22 : 70;
  const shape = layers.map((l) => {
    const cols = Math.max(1, Math.ceil(l.length / rowsMax));
    return { cols, rows: Math.ceil(l.length / cols), w: (cols - 1) * gapX };
  });
  const maxRows = Math.max(...shape.map((s) => s.rows));
  const height = Math.max(620, maxRows * gapY + 140);
  const bandPad = 90;
  const used = shape.reduce((sum, s) => sum + s.w + bandPad * 2, 0);
  const gap = Math.max(120, (height * 1.45 - used) / 3);
  const colX = [], bandW = [];
  let cursor = 0;
  shape.forEach((s) => {
    colX.push(cursor + bandPad + s.w / 2);
    bandW.push(s.w + bandPad * 2 - 40);
    cursor += s.w + bandPad * 2 + gap;
  });
  const width = cursor - gap;
  const pos = new Map();
  layers.forEach((layer, li) => {
    const { cols, rows, w } = shape[li];
    const blockH = (rows - 1) * gapY;
    const top = 70 + (height - 130 - blockH) / 2;
    layer.forEach((n, i) => {
      const col = Math.floor(i / rows), row = i % rows;
      const x = colX[li] - w / 2 + col * gapX;
      const y = rows === 1 ? 70 + (height - 130) / 2 : top + row * gapY;
      pos.set(n.id, { x, y });
    });
  });
  return { pos, width, height, colX, bandW, layers: layers.map((l) => l.length) };
}

/* -- graph rendering ------------------------------------------------------------- */

function nodeRadius(n) {
  if (n.synthetic) return 13;
  const dense = state.graph.nodes.length > 120;
  return (dense ? 3.5 : 9) + n.criticality * (dense ? 5 : 11);
}

function edgePath(a, b) {
  const dx = b.x - a.x;
  const bend = Math.abs(dx) < 40 ? 60 : 0; // same-column edges arc outwards
  const c1x = a.x + dx * 0.45 + bend, c2x = b.x - dx * 0.45 + bend;
  return `M${a.x},${a.y} C${c1x},${a.y} ${c2x},${b.y} ${b.x},${b.y}`;
}

function renderGraph() {
  const { graph, layout } = state;
  const { pos } = layout;
  const bands = $("layer-bands"), edges = $("layer-edges"), worst = $("layer-worst"), nodes = $("layer-nodes");
  put(bands); put(edges); put(worst); put(nodes);

  layout.colX.forEach((x, i) => {
    if (!layout.layers[i]) return;
    const w = layout.bandW[i];
    bands.append(svg("rect", { class: "band", x: x - w / 2, y: 20, width: w, height: layout.height - 40, rx: 14 }));
    const label = svg("text", { class: "band-label", x, y: 46, "text-anchor": "middle" });
    label.textContent = LAYERS[i];
    bands.append(label);
  });

  const dense = graph.edges.length > 600;
  for (const e of graph.edges) {
    const a = pos.get(e.source), b = pos.get(e.target);
    if (!a || !b) continue;
    const path = svg("path", {
      class: `edge ${e.vector}`,
      d: edgePath(a, b),
      "stroke-width": (dense ? 0.6 : 1) + e.probability * (dense ? 1.2 : 2.6),
      "stroke-opacity": (dense ? 0.08 : 0.18) + e.probability * (dense ? 0.3 : 0.6),
      "data-s": e.source,
      "data-t": e.target,
    });
    edges.append(path);
  }

  const wp = graph.worst_path || [];
  for (let i = 0; i < wp.length - 1; i++) {
    const a = pos.get(wp[i]), b = pos.get(wp[i + 1]);
    if (a && b) worst.append(svg("path", { class: "worst", d: edgePath(a, b) }));
  }

  const decoysByHost = new Map();
  const freshHosts = new Set();
  for (const d of graph.decoys) {
    if (d.state === "DEPLOYED" || d.state === "STAGED") decoysByHost.set(d.host_id, (decoysByHost.get(d.host_id) || 0) + 1);
    if (state.fresh.has(d.id)) freshHosts.add(d.host_id);
  }
  const compromised = new Set(graph.compromised);
  const chokes = new Set(Object.keys(graph.choke_points || {}));
  const showLabels = graph.nodes.length <= 80;

  for (const n of graph.nodes) {
    const p = pos.get(n.id);
    const r = nodeRadius(n);
    const classes = ["node", n.synthetic ? "source" : n.exposure];
    if (compromised.has(n.id)) classes.push("compromised");
    if (chokes.has(n.id)) classes.push("choke");
    if (state.selected === n.id) classes.push("selected");
    const g = svg("g", { class: classes.join(" "), transform: `translate(${p.x},${p.y})`, "data-id": n.id });
    g.append(svg("circle", { class: "halo", r: r + 6 }));
    if (n.crown_jewel) g.append(svg("circle", { class: "jewel", r: r + 4 }));
    g.append(svg("circle", { class: "body", r }));
    const count = decoysByHost.get(n.id);
    if (count) {
      const s = Math.max(5, r * 0.55);
      g.append(svg("rect", { class: `decoy${freshHosts.has(n.id) ? " fresh" : ""}`, x: r * 0.55, y: -r - s * 0.6, width: s * 1.6, height: s * 1.6, rx: 2, transform: `rotate(45 ${r * 0.55 + s * 0.8} ${-r - s * 0.6 + s * 0.8})` }));
      if (count > 1) {
        const t = svg("text", { class: "decoy-count", x: r * 0.55 + s * 0.8, y: -r - s * 0.6 + s * 0.8 });
        t.textContent = count;
        g.append(t);
      }
    }
    if (showLabels || n.synthetic || n.crown_jewel) {
      const label = svg("text", { class: "label", y: r + 15 });
      label.textContent = n.synthetic ? "INTERNET" : n.id;
      g.append(label);
    }
    g.addEventListener("mouseenter", (ev) => hoverNode(n, ev));
    g.addEventListener("mousemove", moveTooltip);
    g.addEventListener("mouseleave", unhoverNode);
    g.addEventListener("click", (ev) => { ev.stopPropagation(); if (!n.synthetic) selectHost(n.id); });
    nodes.append(g);
  }
}

function hoverNode(n, ev) {
  const graphEl = $("graph");
  graphEl.classList.add("focus");
  const linked = new Set([n.id]);
  for (const path of $("layer-edges").children) {
    if (path.dataset.s === n.id || path.dataset.t === n.id) {
      path.classList.add("hl");
      linked.add(path.dataset.s); linked.add(path.dataset.t);
    }
  }
  for (const g of $("layer-nodes").children) if (linked.has(g.dataset.id)) g.classList.add("hl");
  const t = $("tooltip");
  const decoys = state.graph.decoys.filter((d) => d.host_id === n.id && d.state === "DEPLOYED").length;
  put(t, 
    el("b", { text: n.synthetic ? "INTERNET" : n.id }),
    n.synthetic
      ? el("div", { class: "k", text: "Where every attack starts" })
      : el("div", {}, el("span", { class: "k", text: "risk " }), fmtNum(n.risk), el("span", { class: "k", text: "  ·  chance an attacker reaches it " }), fmtPct(n.compromise)),
    n.crown_jewel ? el("div", { class: "k", text: "Crown jewel: what the attacker wants" }) : null,
    decoys ? el("div", { class: "k", text: `${decoys} trap${decoys > 1 ? "s" : ""} here` }) : null,
    n.synthetic ? null : el("div", { class: "k", text: "Click for details" }),
  );
  t.hidden = false;
  moveTooltip(ev);
}

function moveTooltip(ev) {
  const t = $("tooltip");
  const box = $("canvas").getBoundingClientRect();
  t.style.left = `${ev.clientX - box.left + 14}px`;
  t.style.top = `${ev.clientY - box.top + 14}px`;
}

function unhoverNode() {
  $("graph").classList.remove("focus");
  for (const x of document.querySelectorAll("#graph .hl")) x.classList.remove("hl");
  $("tooltip").hidden = true;
}

/* -- pan & zoom ------------------------------------------------------------------ */

function applyView() {
  const { x, y, k } = state.view;
  $("viewport").setAttribute("transform", `translate(${x},${y}) scale(${k})`);
}

function fitView() {
  const box = $("graph").getBoundingClientRect();
  const { width, height } = state.layout;
  const k = Math.min(box.width / width, (box.height - 40) / height) * 0.96;
  state.view = { k, x: (box.width - width * k) / 2, y: (box.height - 40 - height * k) / 2 };
  applyView();
}

function zoomAt(factor, cx, cy) {
  const v = state.view;
  const k = Math.min(6, Math.max(0.15, v.k * factor));
  v.x = cx - ((cx - v.x) * k) / v.k;
  v.y = cy - ((cy - v.y) * k) / v.k;
  v.k = k;
  applyView();
}

function wirePanZoom() {
  const graphEl = $("graph");
  let drag = null;
  graphEl.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    const box = graphEl.getBoundingClientRect();
    zoomAt(ev.deltaY < 0 ? 1.12 : 1 / 1.12, ev.clientX - box.left, ev.clientY - box.top);
  }, { passive: false });
  graphEl.addEventListener("mousedown", (ev) => {
    if (ev.target.closest(".node")) return;
    drag = { x: ev.clientX, y: ev.clientY, vx: state.view.x, vy: state.view.y, moved: false };
    graphEl.classList.add("panning");
  });
  window.addEventListener("mousemove", (ev) => {
    if (!drag) return;
    const dx = ev.clientX - drag.x, dy = ev.clientY - drag.y;
    if (Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
    state.view.x = drag.vx + dx;
    state.view.y = drag.vy + dy;
    applyView();
  });
  window.addEventListener("mouseup", () => {
    if (drag && !drag.moved) closeInspector();
    drag = null;
    graphEl.classList.remove("panning");
  });
  const center = () => { const b = graphEl.getBoundingClientRect(); return [b.width / 2, b.height / 2]; };
  $("zoom-in").onclick = () => zoomAt(1.25, ...center());
  $("zoom-out").onclick = () => zoomAt(0.8, ...center());
  $("zoom-fit").onclick = fitView;
  window.addEventListener("resize", () => state.layout && fitView());
}

/* -- inspector ------------------------------------------------------------------- */

async function selectHost(id, { keepOpen = false } = {}) {
  state.selected = id;
  for (const g of $("layer-nodes").children) g.classList.toggle("selected", g.dataset.id === id);
  const host = await guarded(() => api(`/hosts/${encodeURIComponent(id)}`));
  if (!host || state.selected !== id) return;
  $("insp-name").textContent = host.name === host.id ? host.id : `${host.name}`;
  const sub = $("insp-sub");
  put(sub, 
    el("span", { class: "pill subtle mono", text: host.id }),
    el("span", { class: "pill subtle", text: host.exposure }),
    host.crown_jewel ? el("span", { class: "pill warn", text: "Crown jewel" }) : null,
    host.decoys.length ? el("span", { class: "pill warn", text: `${host.decoys.length} decoy${host.decoys.length > 1 ? "s" : ""}` }) : null,
  );
  const r = host.risk;
  const body = $("insp-body");
  put(body, 
    el("div", { class: "insp-stats" },
      stat("Risk", fmtNum(r.score), "Overall risk score: how likely it is to be reached, times how much it matters. 0 to 1."),
      stat("Reachable", fmtPct(r.compromise_probability), "Chance an attacker from the internet gets this far."),
      stat("Importance", fmtNum(host.criticality), "How valuable this computer is to the organisation. 0 to 1."),
      stat("Patched", fmtPct(host.patch_level), "How up to date its software is. Higher is safer.")),
    r.best_path ? section("Easiest way in", el("div", { class: "hops" }, ...pathChips(r.best_path.nodes))) : null,
    host.next_hops.length ? section("If broken into, the attacker would go next to", ...host.next_hops.map((h) =>
      el("div", { class: "nexthop", onclick: () => selectHost(h.target) },
        el("span", { class: "mono", text: h.target }),
        el("div", { class: "track" }, el("i", { style: `width:${Math.round(h.probability * 100)}%` })),
        el("span", { class: "pct", text: fmtPct(h.probability) })))) : null,
    host.services.length ? section("Software running (with known vulnerabilities)", ...host.services.map((s) =>
      el("div", { class: "svc" },
        el("span", {}, el("span", { class: "mono", text: `${s.name}` }), el("span", { class: "muted", text: s.port ? ` :${s.port}` : "" })),
        el("div", { class: "cves" }, ...s.cves.map((c) => el("span", { class: `cve ${c.cvss >= 9 ? "crit" : c.cvss >= 7 ? "high" : c.cvss >= 4 ? "med" : ""}`, title: `CVSS ${c.cvss}`, text: c.id })))))) : null,
    host.credentials.length ? section("Passwords stored here (and what they unlock)", ...host.credentials.slice(0, 12).map((c) =>
      el("div", { class: "cred" },
        el("span", {}, el("span", { class: "mono", text: c.username }), el("span", { class: "muted", text: ` ${c.privilege}` })),
        el("span", { class: "to", text: `→ ${c.grants_access.slice(0, 4).join(", ")}${c.grants_access.length > 4 ? ` +${c.grants_access.length - 4}` : ""}` })))) : null,
    host.decoys.length ? section("Traps on this computer", ...host.decoys.map(decoyItem)) : null,
  );
  $("inspector").hidden = false;
  if (!keepOpen) body.scrollTop = 0;
}

function stat(label, value, tip) {
  return el("div", { class: "insp-stat" }, el("b", { text: value }),
    el("span", {}, label, tip ? el("span", { class: "info", tabindex: "0", "data-tip": tip, text: "i" }) : null));
}

function section(title, ...children) {
  return el("div", { class: "insp-section" }, el("h4", { text: title }), ...children);
}

function pathChips(nodes, classes = {}) {
  const out = [];
  nodes.forEach((n, i) => {
    if (i) out.push(el("span", { class: "arrow", text: "→" }));
    out.push(el("span", { class: `hop ${classes[i] || "ok"}`, text: n }));
  });
  return out;
}

function closeInspector() {
  state.selected = null;
  $("inspector").hidden = true;
  for (const g of $("layer-nodes").children) g.classList.remove("selected");
}

/* -- side panels ----------------------------------------------------------------- */

function renderTopStats(graph, status) {
  $("stat-hosts").textContent = graph.nodes.length - 1;
  $("stat-risk").textContent = fmtNum(graph.network_risk);
  $("stat-decoys").textContent = graph.decoys.filter((d) => d.state === "DEPLOYED").length;
  $("stat-incidents").textContent = status ? status.open_incidents.length : 0;
}

function renderDefend(deception, graph) {
  const coverage = deception ? deception.coverage : null;
  $("defend-empty").hidden = !!graph.deployed;
  $("next-attack").hidden = !graph.deployed;
  $("quick-deploy").textContent = `Deploy ${Number($("budget").value) || 3} decoys now`;
  renderKpiState(coverage);
  $("kpi-detect").textContent = coverage ? fmtPct(coverage.detection_probability) : "–";
  $("kpi-detect-bar").style.width = coverage ? `${coverage.detection_probability * 100}%` : "0";
  $("kpi-hops").textContent = coverage && coverage.mean_hops_to_detection != null ? fmtNum(coverage.mean_hops_to_detection, 1) : "–";
  $("kpi-jewels").textContent = coverage ? fmtPct(coverage.critical_asset_coverage) : "–";
  $("kpi-jewels-bar").style.width = coverage ? `${coverage.critical_asset_coverage * 100}%` : "0";
  $("kpi-residual").textContent = coverage ? fmtNum(coverage.undetected_crown_jewel_risk, 3) : "–";
  renderRoutes(coverage);

  const list = $("decoys");
  const decoys = graph.decoys;
  $("decoy-count").textContent = decoys.filter((d) => d.state === "DEPLOYED").length;
  put(list, ...(decoys.length ? decoys.map(decoyItem) : [el("li", { class: "empty", text: "No decoys deployed" })]));

  const trip = $("trip-decoy");
  const keep = trip.value;
  put(trip, ...decoys.filter((d) => d.state === "DEPLOYED").map((d) =>
    el("option", { value: d.token, text: `${d.host_id} · ${d.name}` })));
  if ([...trip.options].some((o) => o.value === keep)) trip.value = keep;
  $("trip").disabled = !trip.options.length;
}

/** Colour the headline tiles and say in one line why a number is what it is. */
function renderKpiState(coverage) {
  const detectTile = $("kpi-detect").closest(".kpi"), hopsTile = $("kpi-hops").closest(".kpi");
  const level = (p) => (p >= 0.4 ? "good" : p >= 0.15 ? "warn" : "bad");
  detectTile.classList.remove("good", "warn", "bad");
  hopsTile.classList.remove("good", "warn", "bad");
  const sub = $("kpi-detect-sub"), hopsSub = $("kpi-hops-sub");
  if (!coverage) { sub.textContent = ""; hopsSub.textContent = ""; return; }
  const p = coverage.detection_probability;
  detectTile.classList.add(level(p));
  const rows = coverage.interceptions || [];
  const weakest = rows.length ? rows.reduce((a, b) => (b.undetected_arrival > a.undetected_arrival ? b : a)) : null;
  sub.textContent = weakest && rows.length > 1
    ? `worst case, on the route to ${weakest.target}`
    : "on the most dangerous route";
  const hops = coverage.mean_hops_to_detection;
  if (hops == null) {
    hopsSub.textContent = "not caught on that route";
    hopsTile.classList.add("bad");
  } else {
    hopsSub.textContent = hops <= 1.5 ? "caught early" : hops <= 2.5 ? "caught mid-way" : "caught late";
    hopsTile.classList.add(hops <= 1.5 ? "good" : hops <= 2.5 ? "warn" : "bad");
  }
}

/** Per-crown-jewel breakdown, so a low headline Detection explains itself. */
function renderRoutes(coverage) {
  const card = $("routes-card");
  const rows = coverage ? coverage.interceptions || [] : [];
  if (!rows.length) { card.hidden = true; return; }
  card.hidden = false;
  const worst = rows.reduce((a, b) => (b.undetected_arrival > a.undetected_arrival ? b : a));
  // The API sends hop lists as arrays; accept a space-separated string too.
  const hopsOf = (v) => (Array.isArray(v) ? v : String(v || "").split(" ")).filter(Boolean);
  put($("routes"), ...rows.map((i) => {
    const covered = hopsOf(i.covered_hops);
    const p = i.detection_probability;
    return el("div", { class: `route${i === worst ? " weakest" : ""}`, onclick: () => selectHost(i.target) },
      el("div", { class: "route-top" },
        el("span", { class: "mono", text: i.target }),
        i === worst && rows.length > 1 ? el("span", { class: "pill subtle weak-pill", text: "weakest" }) : null,
        el("span", { class: "route-pct", text: fmtPct(p) })),
      el("div", { class: "track" }, el("i", { style: `width:${Math.round(p * 100)}%` })),
      el("div", { class: `route-sub${covered.length ? "" : " none"}`,
        text: covered.length ? `traps on ${covered.join(", ")}` : "no traps on this route" }));
  }));
  const bare = rows.filter((i) => !hopsOf(i.covered_hops).length);
  const warn = $("routes-warn");
  warn.hidden = !bare.length;
  if (bare.length) {
    warn.textContent = `${bare.map((i) => i.target).join(" and ")} ${bare.length > 1 ? "have" : "has"} no traps on ${bare.length > 1 ? "their routes" : "its route"}, so an attacker heading there is never caught. Add more decoys, or try the 'risk' strategy, which spreads traps across the crown jewels.`;
  }
}

function decoyItem(d) {
  return el("li", { class: "item", onclick: () => selectHost(d.host_id) },
    el("span", { class: `glyph ${d.kind}`, text: KIND_GLYPH[d.kind] || d.kind[0] }),
    el("div", {},
      el("div", { class: "title", text: d.name }),
      el("div", { class: "sub", text: `${d.host_id}${d.mimics ? `  ·  mimics ${d.mimics}` : ""}` })),
    state.fresh.has(d.id)
      ? el("span", { class: "pill new", text: "new", title: "Just placed by the adaptation loop" })
      : el("span", { class: `pill ${d.state}`, text: d.state.toLowerCase() }));
}

/** One plain-English sentence for a timeline event. */
function describeEvent(e) {
  const h = e.host_id || "a computer";
  const bait = (e.detail || "").replace(/^attacker accessed\s*/i, "");
  switch (e.type) {
    case "HOST_COMPROMISED": {
      const vector = (e.detail || "").match(/via (\w+)/);
      return `Attacker broke into ${h}${vector && VECTOR_WORDS[vector[1]] ? ` ${VECTOR_WORDS[vector[1]]}` : ""}`;
    }
    case "DECOY_TOUCHED": return `Attacker opened a trap on ${h}${bait ? ` (${bait})` : ""}: caught`;
    case "DECOY_AUTHENTICATED": return `Someone logged in with a fake password on ${h}: caught`;
    case "EXFIL_OBSERVED": return `Attacker tried to copy a fake file out of ${h}${bait ? ` (${bait})` : ""}: caught`;
    case "SCAN_OBSERVED": return `Scanning spotted on ${h}`;
    case "ALERT_RAISED": return `Alert raised for the security team${e.detail ? ` (${e.detail})` : ""}`;
    case "DECEPTION_ADAPTED": return `Traps moved: ${humanAdaptation(e.detail)}`;
    case "PROFILE_UPDATED": return `Attacker profile updated${e.detail ? `: ${e.detail}` : ""}`;
    case "STATE_CHANGED": return `Attack stage changed${e.detail ? `: ${e.detail}` : ""}`;
    default: return e.type.replaceAll("_", " ").toLowerCase();
  }
}

/** "+1 decoys on web-pub; retired 1 burned" -> "1 new trap on web-pub; 1 exposed trap replaced". */
function humanAdaptation(detail) {
  if (!detail) return "traps re-placed";
  const parts = [];
  const add = detail.match(/\+(\d+) decoys? on ([^;]+)/);
  if (add) parts.push(`${add[1]} new trap${add[1] === "1" ? "" : "s"} on ${add[2].trim()}`);
  const burned = detail.match(/retired (\d+) burned/);
  if (burned) parts.push(`${burned[1]} exposed trap${burned[1] === "1" ? "" : "s"} replaced`);
  return parts.length ? parts.join("; ") : detail;
}

function renderAttack(status, timeline, graph) {
  const incidents = status ? status.open_incidents : [];
  $("incident-count").textContent = incidents.length;
  put($("incidents"), ...(incidents.length ? incidents.slice().reverse().map((i) =>
    el("li", { class: "item", onclick: () => i.hosts.length && selectHost(i.hosts[i.hosts.length - 1]) },
      el("span", { class: `sev ${i.severity}` }),
      el("div", {},
        el("div", { class: "title", text: `${i.id} · ${i.actor_id}` }),
        el("div", { class: "sub", text: [i.stage && i.stage.charAt(0) + i.stage.slice(1).replaceAll("_", " ").toLowerCase(), i.objective && `heading for ${i.objective}`].filter(Boolean).join(", ") })),
      el("span", { class: "pill subtle", text: i.severity.toLowerCase() }))) : [el("li", { class: "empty", text: "No incidents" })]));

  const events = timeline ? timeline.events.slice().reverse() : [];
  $("event-count").textContent = events.length;
  put($("events"), ...(events.length ? events.map((e) =>
    el("li", { class: "item" },
      el("span", { class: "t", text: new Date(e.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) }),
      el("div", {},
        el("div", { class: `etype ${e.type}`, text: describeEvent(e) }),
        el("div", { class: "sub", text: [e.actor_id, e.type.replaceAll("_", " ").toLowerCase()].filter(Boolean).join(" · ") })))) : [el("li", { class: "empty", text: "No events yet. Launch an attack to see what the system observes." })]));

  const profile = (graph.profiles || []).slice().sort((a, b) => STAGES.indexOf(b.stage) - STAGES.indexOf(a.stage))[0];
  renderProfile(profile);
}

function renderProfile(profile) {
  const card = $("profile-card");
  if (!profile) { card.hidden = true; return; }
  card.hidden = false;
  $("prof-soph").textContent = `${profile.sophistication.toLowerCase()} sophistication`;
  const now = STAGES.indexOf(profile.stage);
  put($("prof-stages"), ...STAGES.map((s, i) =>
    el("div", { class: `stage ${i < now ? "done" : i === now ? "now" : ""}`, title: STAGE_HINT[s] }, el("i"), el("span", { text: STAGE_SHORT[i] }))));
  $("prof-stage-hint").textContent = `Stage ${now + 1} of 6, ${STAGE_SHORT[now]}: ${STAGE_HINT[profile.stage] || ""}`;
  $("prof-objective").textContent = profile.objective || "–";
  $("prof-next").textContent = profile.likely_next_target || "–";
  $("prof-conf").textContent = fmtPct(profile.confidence);
}

/* -- actions --------------------------------------------------------------------- */

async function deploy() {
  const budget = Number($("budget").value) || 3;
  await guarded(async () => {
    await api("/deception/deploy", { method: "POST", body: { budget, strategy: $("strategy").value } });
    $("run-card").hidden = true;
    await refresh();
  });
}

async function launch() {
  if (state.animating) return;
  state.animating = true;
  $("launch").disabled = true;
  try {
    if (!state.graph.decoys.length) {
      await api("/deception/deploy", { method: "POST", body: { budget: Number($("budget").value) || 3, strategy: $("strategy").value } });
      await refresh();
    }
    const run = await api("/simulate", { method: "POST", body: { adversary: state.adversary } });
    await animateRun(run);
    renderRun(run);
    renderStory(run);
    state.trackChanges = true;
    await refresh();
  } catch (err) {
    toast(err.message);
  } finally {
    state.animating = false;
    $("launch").disabled = false;
  }
}

async function animateRun(run) {
  const anim = $("layer-anim");
  put(anim);
  const { pos } = state.layout;
  const nodeEl = (id) => [...$("layer-nodes").children].find((g) => g.dataset.id === id);
  for (const step of run.steps) {
    const a = pos.get(step.source), b = pos.get(step.target);
    if (!a || !b) continue;
    const path = svg("path", { class: `anim-hop ${step.succeeded ? "ok" : "fail"}`, d: edgePath(a, b) });
    anim.append(path);
    const length = path.getTotalLength();
    path.style.strokeDasharray = step.succeeded ? `${length}` : "3 6";
    path.style.strokeDashoffset = step.succeeded ? `${length}` : "0";
    path.animate([{ strokeDashoffset: length }, { strokeDashoffset: 0 }], { duration: 520, easing: "ease-in-out", fill: "forwards" });
    await sleep(540);
    if (step.succeeded) {
      nodeEl(step.target)?.classList.add("compromised");
      anim.append(svg("circle", { class: `pulse ${step.detected ? "caught" : ""}`, cx: b.x, cy: b.y, r: 8 }));
    } else {
      path.style.opacity = "0.5";
    }
    await sleep(step.detected ? 700 : 260);
  }
  const r = run.result;
  showBanner(r.detected ? `Detected on ${r.detected_at} after ${r.hops_before_detection} hop${r.hops_before_detection === 1 ? "" : "s"}`
    : r.reached_objective ? `Objective ${r.objective} reached undetected`
    : r.hops ? "Attacker stalled undetected" : "No foothold gained",
    r.detected ? "good" : r.reached_objective ? "bad" : "neutral");
  setTimeout(() => put(anim), 2600);
}

function showBanner(text, kind) {
  const b = $("banner");
  b.textContent = text;
  b.className = `banner ${kind}`;
  b.hidden = false;
  clearTimeout(showBanner.timer);
  showBanner.timer = setTimeout(() => (b.hidden = true), 3800);
}

function renderRun(run) {
  const r = run.result;
  const outcome = $("run-outcome");
  outcome.textContent = r.detected ? "Detected" : r.reached_objective ? "Breached" : "Undetected";
  outcome.className = `pill ${r.detected ? "ok" : r.reached_objective ? "bad" : "warn"}`;
  $("run-actor").textContent = `${run.actor_id}${r.decoys_spotted ? ` · ${r.decoys_spotted} spotted` : ""}`;
  const chips = [el("span", { class: "hop ok", text: "INTERNET" })];
  for (const s of run.steps) {
    chips.push(el("span", { class: "arrow", text: s.succeeded ? "→" : "⇢" }));
    chips.push(el("span", { class: `hop ${s.detected ? "caught" : s.succeeded ? "ok" : "fail"}`, text: s.target }));
  }
  put($("run-path"), ...chips);
  $("run-card").hidden = false;
}

/** The last attack as a numbered, plain-English story. */
function renderStory(run) {
  const r = run.result;
  const b = (t) => el("b", { text: t });
  const line = (kind, ...parts) => el("li", { class: `story-${kind}` }, el("span", { class: "ico" }), el("span", {}, ...parts));
  const items = [line("start", "The attacker starts on the internet", r.objective ? [", aiming for ", b(r.objective), "."] : ".")];
  for (const s of run.steps) {
    if (!s.succeeded) items.push(line("fail", "Tried to break into ", b(s.target), " and failed."));
    else if (s.detected) items.push(line("caught", "Broke into ", b(s.target), " and touched a trap: ", b("caught"), "."));
    else items.push(line("hop", "Broke into ", b(s.target), "."));
    if (s.adaptation) items.push(line("adapt", "The system moved the traps: ", humanAdaptation(s.adaptation), "."));
  }
  if (r.decoys_spotted) items.push(line("fail", `Spotted ${r.decoys_spotted} trap${r.decoys_spotted > 1 ? "s" : ""} and avoided ${r.decoys_spotted > 1 ? "them" : "it"}.`));
  if (r.detected) {
    const n = r.hops_before_detection;
    items.push(line("good", b(`Caught after ${n} step${n === 1 ? "" : "s"}`), r.objective ? [", before reaching ", b(r.objective), "."] : "."));
    const note = run.profile && run.profile.posture && run.profile.posture.note;
    if (note) items.push(line("why", "Why the traps moved: ", note));
  } else if (r.reached_objective) {
    items.push(line("bad", b(`Reached ${r.objective} without being caught.`), " Try more decoys or another strategy."));
  } else if (r.hops) {
    items.push(line("neutral", "The attacker got stuck and gave up: not caught, but no damage done."));
  } else {
    items.push(line("neutral", "The attacker could not get in at all."));
  }
  put($("story"), ...items);
  $("story-card").hidden = false;
}

/** Show the adaptation on the map: used-up traps crossed out, new ones popping in, arrows between them. */
function animateAdaptation(added, gone) {
  const layer = $("layer-adapt");
  const { pos } = state.layout;
  put(layer);
  // Labels sit to the right of the computer so they never cover its name or a neighbour's.
  const label = (p, text, cls) => {
    const t = svg("text", { class: `adapt-label ${cls}`, x: p.x + 24, y: p.y, "text-anchor": "start", "dominant-baseline": "central" });
    t.textContent = text;
    layer.append(t);
  };
  gone.forEach((d, i) => {
    const from = pos.get(d.host_id);
    if (!from) return;
    const x = svg("text", { class: "adapt-x", x: from.x, y: from.y, "text-anchor": "middle", "dominant-baseline": "central" });
    x.textContent = "✕";
    layer.append(x);
    label({ x: from.x, y: from.y - (added.some((a) => a.host_id === d.host_id) ? 7 : 0) }, "TRAP USED", "used");
    const to = added[i] && pos.get(added[i].host_id);
    if (to && added[i].host_id !== d.host_id) {
      const path = svg("path", { class: "adapt-move", d: edgePath(from, to), "marker-end": "url(#arrow-decoy)" });
      layer.append(path);
      const len = path.getTotalLength();
      path.animate([{ strokeDashoffset: len }, { strokeDashoffset: 0 }], { duration: 900, easing: "ease-out", fill: "forwards" });
      path.style.strokeDasharray = `${len}`;
    }
  });
  const seen = new Set();
  for (const d of added) {
    const p = pos.get(d.host_id);
    if (!p || seen.has(d.host_id)) continue;
    seen.add(d.host_id);
    layer.append(svg("circle", { class: "pulse caught", cx: p.x, cy: p.y, r: 8 }));
    label({ x: p.x, y: p.y + (gone.some((g) => g.host_id === d.host_id) ? 7 : 0) }, "NEW TRAP", "new");
  }
  clearTimeout(animateAdaptation.timer);
  // Long enough for someone watching to find the markers and read them.
  animateAdaptation.timer = setTimeout(() => put(layer), 8000);
}

async function reset() {
  await guarded(async () => {
    await api("/deception/deploy", { method: "POST", body: { budget: Number($("budget").value) || 3, strategy: $("strategy").value } });
    $("run-card").hidden = true;
    $("story-card").hidden = true;
    await refresh();
  });
}

async function tripDecoy() {
  const token = $("trip-decoy").value;
  if (!token) return;
  await guarded(async () => {
    const reaction = await api("/events", { method: "POST", body: { type: "DECOY_AUTHENTICATED", actor_id: "operator", token } });
    const host = reaction.event.host_id;
    if (host && state.layout.pos.has(host)) {
      const p = state.layout.pos.get(host);
      $("layer-anim").append(svg("circle", { class: "pulse caught", cx: p.x, cy: p.y, r: 8 }));
      setTimeout(() => put($("layer-anim")), 1200);
    }
    if (reaction.incident) showBanner(`Trap tripped${host ? ` on ${host}` : ""}: alert ${reaction.incident.id} (${reaction.incident.severity.toLowerCase()})`, "good");
    state.trackChanges = true;
    await refresh();
  });
}

async function runExperiment() {
  const button = $("ev-run");
  button.disabled = true;
  const trials = Math.max(10, Number($("ev-trials").value) || 200);
  const budget = Math.max(1, Number($("ev-budget").value) || 3);
  await guarded(async () => {
    const report = await api("/experiments", { method: "POST", body: { trials, budget, seed: 2024, adversary: state.evAdversary } });
    renderExperiment(report);
  });
  button.disabled = false;
}

function renderExperiment(report) {
  $("ev-card").hidden = false;
  $("ev-meta").textContent = `${report.trials} trials · ${report.budget} decoys · ${report.adversary}`;
  $("ev-meta").title = "Every strategy faces the same attacks (same random seed), so differences come from trap placement, not luck.";
  const arms = report.arms;
  const winners = new Set(report.significant_winners);
  renderVerdict(arms, winners);
  const max = Math.max(0.05, ...arms.map((a) => a.metrics.detection_rate + a.metrics.detection_ci95));
  put($("ev-bars"), ...arms.map((a, i) => {
    const m = a.metrics;
    const pct = (v) => `${Math.max(0, Math.min(100, (v / max) * 100))}%`;
    const cls = ["bar", i === 0 ? "best" : "", a.label === "random" ? "control" : ""].join(" ");
    return el("div", { class: cls, title: winners.has(a.label) ? "Beats random outside the 95% interval" : "" },
      el("span", { class: "name", text: a.label }),
      el("div", { class: "track" },
        el("div", { class: "fill", style: `width:${pct(m.detection_rate)}` }),
        el("div", { class: "ci", style: `left:${pct(m.detection_rate - m.detection_ci95)};width:calc(${pct(2 * m.detection_ci95)})` })),
      el("span", { class: "val", text: fmtPct(m.detection_rate) }));
  }));
  const tbody = $("ev-table").querySelector("tbody");
  put(tbody, ...arms.map((a) => {
    const m = a.metrics;
    return el("tr", {},
      el("td", { text: a.label }),
      el("td", { text: m.mean_time_to_detection == null ? "–" : fmtNum(m.mean_time_to_detection) }),
      el("td", { text: m.decoys_used }),
      el("td", { text: fmtNum(m.false_alerts_per_day) }),
      el("td", { text: fmtPct(m.critical_asset_coverage) }));
  }));
}

/** One sentence that says what the experiment found. */
function renderVerdict(arms, winners) {
  const box = $("ev-verdict");
  const best = arms.reduce((a, b) => (b.metrics.detection_rate > a.metrics.detection_rate ? b : a));
  const random = arms.find((a) => a.label === "random");
  const b = (t) => el("b", { text: t });
  if (!random || best === random) {
    put(box, "No strategy caught more attacks than placing traps at random in this run.");
    box.className = "verdict neutral";
    return;
  }
  const bestRate = best.metrics.detection_rate, randRate = random.metrics.detection_rate;
  const ratio = randRate > 0 ? bestRate / randRate : null;
  put(box,
    b(best.label), ` caught `, b(fmtPct(bestRate)), ` of attacks`,
    ratio ? [", ", b(`${ratio.toFixed(1)}×`), " as many as placing traps at random"] : "",
    ` (${fmtPct(randRate)}). `,
    winners.has(best.label)
      ? "The gap is bigger than the margin of error, so it is a real difference."
      : "The gap is within the margin of error: try more trials.");
  if (state.evAdversary === "naive") {
    box.append(el("span", { class: "verdict-note", text: " Naive attacker = best case. Try Cautious or Learning for a harder test." }));
  }
  box.className = `verdict ${winners.has(best.label) ? "good" : "neutral"}`;
}

/* -- hints, info tips and the guided tour ---------------------------------------- */

function updateHints() {
  $("strategy-hint").textContent = STRATEGY_HINT[$("strategy").value] || "";
  $("adversary-hint").textContent = ADVERSARY_HINT[state.adversary] || "";
}

function showTab(name) {
  for (const t of document.querySelectorAll(".tab")) t.classList.toggle("active", t.dataset.tab === name);
  for (const p of document.querySelectorAll(".panel")) p.classList.toggle("active", p.dataset.panel === name);
}

function wireInfoTips() {
  const tip = $("tip");
  const show = (target) => {
    tip.textContent = target.dataset.tip;
    tip.hidden = false;
    const r = target.getBoundingClientRect();
    const w = tip.offsetWidth, h = tip.offsetHeight;
    let x = r.left + r.width / 2 - w / 2;
    x = Math.max(8, Math.min(window.innerWidth - w - 8, x));
    const y = r.bottom + 8 + h > window.innerHeight ? r.top - h - 8 : r.bottom + 8;
    tip.style.left = `${x}px`;
    tip.style.top = `${y}px`;
  };
  const hide = () => (tip.hidden = true);
  document.addEventListener("mouseover", (ev) => { const t = ev.target.closest(".info"); if (t) show(t); });
  document.addEventListener("mouseout", (ev) => { if (ev.target.closest(".info")) hide(); });
  document.addEventListener("focusin", (ev) => { const t = ev.target.closest(".info"); if (t) show(t); });
  document.addEventListener("focusout", (ev) => { if (ev.target.closest(".info")) hide(); });
  // Clicking an info icon inside a <label> must not toggle the control.
  document.addEventListener("click", (ev) => { if (ev.target.closest(".info")) ev.preventDefault(); });
}

const TOUR = [
  { title: "Welcome to DeceptionGraph",
    text: "This system protects a company network with traps (decoys): fake passwords, fake files and fake servers that only an attacker would ever touch. It predicts where a hacker will go, puts traps there, and moves them during an attack. This tour takes about a minute." },
  { sel: "#canvas", title: "The network map",
    text: "Each circle is a computer. Each line is a way an attacker could move from one computer to the next. The columns go from the internet on the left to the most protected computers on the right." },
  { sel: ".legend", title: "Reading the map",
    text: "Colours show how exposed a computer is. A gold ring marks a crown jewel, the computer the attacker really wants. An orange diamond is a trap. The dashed red line is the single most dangerous attack route." },
  { sel: ".topstats", title: "The summary",
    text: "How many computers there are, the overall risk, how many traps are live, and how many alerts have been raised. Hover over any ⓘ on the screen for an explanation." },
  { sel: "#network", title: "Choose a network",
    text: "'enterprise' is a small 5-computer network, easy to explain. 'campus' has 16 computers and makes a better attack demo." },
  { tab: "defend", sel: '.panel[data-panel="defend"] .card', title: "1 · Defend: place the traps",
    text: "Pick a strategy (how traps are placed) and how many traps to use, then click Deploy decoys. 'attack-path' puts them on the routes the attacker is most likely to take." },
  { tab: "defend", sel: ".kpis", title: "How good is this placement?",
    text: "Detection is the worst case: the chance of catching an attacker on their easiest route to a crown jewel. Hops to detect is how early they are caught (lower is better). Crown jewels covered is the share of valuable computers whose route passes a trap. The 'Each crown jewel' card below breaks this down route by route." },
  { tab: "attack", sel: '.panel[data-panel="attack"] .card', title: "2 · Attack: play the hacker",
    text: "Choose an attacker and click Launch attack. Watch the map: red computers are broken into. When a trap is touched, the system works out what the attacker wants and moves the traps in front of them. Crossed-out traps were used up; 'NEW TRAP' marks the replacements." },
  { tab: "attack", sel: ["#story-card", "#launch"], title: "What just happened",
    text: "After each attack, this card tells the story step by step in plain words, including how the traps moved and why." },
  { tab: "attack", sel: ["#profile-card", '.panel[data-panel="attack"]'], title: "The attacker profile",
    text: "From the traps they touch, the system works out the attacker's stage (Recon → Access → Discover → Lateral → Collect → Exfil), their likely objective, and their next target. The traps follow the attacker's stage." },
  { tab: "evaluate", sel: '.panel[data-panel="evaluate"] .card', title: "3 · Evaluate: does it really work?",
    text: "One attack proves nothing. Run experiment launches hundreds of simulated attacks against every strategy and compares how many each catches. Random placement is the baseline to beat." },
  { sel: "#faq-btn", title: "Method & limits",
    text: "How every number is measured, what is simulated and what is real, and what this project cannot show. Open it when someone asks a hard question." },
  { title: "You're ready",
    text: "A good demo: choose 'campus', click Deploy decoys, launch a few attacks and watch the traps move, then run the experiment to show the adaptive approach catching about twice as many attacks as random placement." },
];

const tour = { i: 0 };

function startTour() {
  localStorage.setItem("dg-toured", "1");
  $("guide-btn").classList.remove("pulse-btn");
  closeInspector();
  tour.i = 0;
  $("tour").hidden = false;
  showTourStep();
}

function endTour() {
  $("tour").hidden = true;
}

function tourTarget(step) {
  const sels = step.sel ? [].concat(step.sel) : [];
  for (const s of sels) {
    const node = document.querySelector(s);
    if (node && node.getClientRects().length) return node;
  }
  return null;
}

function showTourStep() {
  const step = TOUR[tour.i];
  if (step.tab) showTab(step.tab);
  $("tour-step").textContent = `Step ${tour.i + 1} of ${TOUR.length}`;
  $("tour-title").textContent = step.title;
  $("tour-text").textContent = step.text;
  $("tour-back").disabled = tour.i === 0;
  $("tour-next").textContent = tour.i === TOUR.length - 1 ? "Finish" : "Next";
  requestAnimationFrame(() => placeTour(tourTarget(step)));
}

function placeTour(target) {
  const hl = $("tour-hl"), card = $("tour-card"), shade = $("tour-shade");
  const vw = window.innerWidth, vh = window.innerHeight;
  if (!target) {
    hl.hidden = true;
    shade.hidden = false;
    card.style.left = `${(vw - card.offsetWidth) / 2}px`;
    card.style.top = `${(vh - card.offsetHeight) / 2}px`;
    return;
  }
  target.scrollIntoView({ block: "nearest" });
  const r = target.getBoundingClientRect();
  const pad = 6;
  const box = { left: Math.max(4, r.left - pad), top: Math.max(4, r.top - pad) };
  box.width = Math.min(vw - 8, r.right + pad) - box.left;
  box.height = Math.min(vh - 8, r.bottom + pad) - box.top;
  Object.assign(hl.style, { left: `${box.left}px`, top: `${box.top}px`, width: `${box.width}px`, height: `${box.height}px` });
  hl.hidden = false;
  shade.hidden = true;
  // Put the card beside the highlight where it fits: left, right, below, above, else inside.
  const cw = card.offsetWidth, ch = card.offsetHeight, gap = 16;
  const clampY = (y) => Math.max(12, Math.min(vh - ch - 12, y));
  const clampX = (x) => Math.max(12, Math.min(vw - cw - 12, x));
  let x, y;
  if (box.left - cw - gap > 12) { x = box.left - cw - gap; y = clampY(box.top); }
  else if (box.left + box.width + cw + gap < vw - 12) { x = box.left + box.width + gap; y = clampY(box.top); }
  else if (box.top + box.height + ch + gap < vh - 12) { x = clampX(box.left); y = box.top + box.height + gap; }
  else if (box.top - ch - gap > 12) { x = clampX(box.left); y = box.top - ch - gap; }
  else { x = clampX(box.left + box.width - cw - 24); y = clampY(box.top + box.height - ch - 24); }
  card.style.left = `${x}px`;
  card.style.top = `${y}px`;
}

function wireTheme() {
  const btn = $("theme-btn");
  const label = () => (btn.textContent = document.documentElement.dataset.theme === "light" ? "☾ Dark" : "☀ Light");
  label();
  btn.onclick = () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("dg-theme", next);
    label();
  };
}

function wireFaq() {
  const faq = $("faq");
  const open = () => { endTour(); faq.hidden = false; };
  const close = () => (faq.hidden = true);
  $("faq-btn").onclick = open;
  $("faq-close").onclick = close;
  faq.addEventListener("click", (ev) => { if (ev.target === faq) close(); });
  window.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && !faq.hidden) close(); });
  $("goto-eval").addEventListener("click", (ev) => { ev.preventDefault(); showTab("evaluate"); });
}

function wireTour() {
  $("guide-btn").onclick = startTour;
  $("tour-skip").onclick = endTour;
  $("tour-back").onclick = () => { if (tour.i > 0) { tour.i--; showTourStep(); } };
  $("tour-next").onclick = () => { if (tour.i < TOUR.length - 1) { tour.i++; showTourStep(); } else endTour(); };
  window.addEventListener("keydown", (ev) => {
    if ($("tour").hidden) return;
    if (ev.key === "Escape") endTour();
    else if (ev.key === "ArrowRight") $("tour-next").click();
    else if (ev.key === "ArrowLeft") $("tour-back").click();
  });
  window.addEventListener("resize", () => { if (!$("tour").hidden) placeTour(tourTarget(TOUR[tour.i])); });
}

/* -- wiring ---------------------------------------------------------------------- */

function wireSegmented(id, key) {
  const box = $(id);
  box.addEventListener("click", (ev) => {
    const b = ev.target.closest("button");
    if (!b) return;
    for (const x of box.children) x.classList.toggle("on", x === b);
    state[key] = b.dataset.value;
    updateHints();
  });
}

function wireControls() {
  for (const tab of document.querySelectorAll(".tab")) {
    tab.addEventListener("click", () => showTab(tab.dataset.tab));
  }
  $("strategy").addEventListener("change", updateHints);
  $("quick-deploy").onclick = deploy;
  $("next-attack").onclick = () => showTab("attack");
  $("next-eval").onclick = () => showTab("evaluate");
  wireTheme();
  wireInfoTips();
  wireTour();
  wireFaq();
  $("network").addEventListener("change", async (ev) => {
    state.network = ev.target.value;
    await guarded(loadNetwork);
  });
  const budget = $("budget"), range = $("budget-range");
  budget.addEventListener("input", () => (range.value = budget.value));
  range.addEventListener("input", () => (budget.value = range.value));
  $("deploy").onclick = deploy;
  $("launch").onclick = launch;
  $("reset").onclick = reset;
  $("trip").onclick = tripDecoy;
  $("ev-run").onclick = runExperiment;
  $("insp-close").onclick = closeInspector;
  wireSegmented("adversary", "adversary");
  wireSegmented("ev-adversary", "evAdversary");
  wirePanZoom();
  window.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeInspector(); });
}

boot().catch((err) => toast(err.message || String(err)));
