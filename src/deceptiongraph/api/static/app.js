"use strict";

/* DeceptionGraph web interface. Plain JS, no build step, talks to the API it is served by. */

const STAGES = ["RECONNAISSANCE", "INITIAL_ACCESS", "DISCOVERY", "LATERAL_MOVEMENT", "COLLECTION", "EXFILTRATION"];
const STAGE_SHORT = ["Recon", "Access", "Discover", "Lateral", "Collect", "Exfil"];
const LAYERS = ["Internet", "Exposed", "Internal", "Restricted"];
const KIND_GLYPH = { CREDENTIAL: "KEY", DOCUMENT: "DOC", NETWORK: "NET" };
const SVG_NS = "http://www.w3.org/2000/svg";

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
function toast(message) {
  const t = $("toast");
  t.textContent = message;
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
  for (const name of health.strategies) strategy.append(el("option", { value: name, text: name }));
  strategy.value = health.strategies.includes("attack-path") ? "attack-path" : health.strategies[0];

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
  const gapY = total > 120 ? 22 : 46;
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
  return (dense ? 3.5 : 7) + n.criticality * (dense ? 5 : 10);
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
  for (const d of graph.decoys) if (d.state === "DEPLOYED" || d.state === "STAGED") decoysByHost.set(d.host_id, (decoysByHost.get(d.host_id) || 0) + 1);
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
      g.append(svg("rect", { class: "decoy", x: r * 0.55, y: -r - s * 0.6, width: s * 1.6, height: s * 1.6, rx: 2, transform: `rotate(45 ${r * 0.55 + s * 0.8} ${-r - s * 0.6 + s * 0.8})` }));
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
    n.synthetic ? null : el("div", {}, el("span", { class: "k", text: "risk " }), fmtNum(n.risk), el("span", { class: "k", text: "  ·  P(compromise) " }), fmtPct(n.compromise)),
    decoys ? el("div", { class: "k", text: `${decoys} decoy${decoys > 1 ? "s" : ""}` }) : null,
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
      stat("Risk", fmtNum(r.score)), stat("Reach", fmtPct(r.compromise_probability)),
      stat("Value", fmtNum(host.criticality)), stat("Patched", fmtPct(host.patch_level))),
    r.best_path ? section("Best route in", el("div", { class: "hops" }, ...pathChips(r.best_path.nodes))) : null,
    host.next_hops.length ? section("Likely next", ...host.next_hops.map((h) =>
      el("div", { class: "nexthop", onclick: () => selectHost(h.target) },
        el("span", { class: "mono", text: h.target }),
        el("div", { class: "track" }, el("i", { style: `width:${Math.round(h.probability * 100)}%` })),
        el("span", { class: "pct", text: fmtPct(h.probability) })))) : null,
    host.services.length ? section("Services", ...host.services.map((s) =>
      el("div", { class: "svc" },
        el("span", {}, el("span", { class: "mono", text: `${s.name}` }), el("span", { class: "muted", text: s.port ? ` :${s.port}` : "" })),
        el("div", { class: "cves" }, ...s.cves.map((c) => el("span", { class: `cve ${c.cvss >= 9 ? "crit" : c.cvss >= 7 ? "high" : c.cvss >= 4 ? "med" : ""}`, title: `CVSS ${c.cvss}`, text: c.id })))))) : null,
    host.credentials.length ? section("Credentials", ...host.credentials.slice(0, 12).map((c) =>
      el("div", { class: "cred" },
        el("span", {}, el("span", { class: "mono", text: c.username }), el("span", { class: "muted", text: ` ${c.privilege}` })),
        el("span", { class: "to", text: `→ ${c.grants_access.slice(0, 4).join(", ")}${c.grants_access.length > 4 ? ` +${c.grants_access.length - 4}` : ""}` })))) : null,
    host.decoys.length ? section("Decoys", ...host.decoys.map(decoyItem)) : null,
  );
  $("inspector").hidden = false;
  if (!keepOpen) body.scrollTop = 0;
}

function stat(label, value) {
  return el("div", { class: "insp-stat" }, el("b", { text: value }), el("span", { text: label }));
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
  $("kpi-detect").textContent = coverage ? fmtPct(coverage.detection_probability) : "–";
  $("kpi-detect-bar").style.width = coverage ? `${coverage.detection_probability * 100}%` : "0";
  $("kpi-hops").textContent = coverage && coverage.mean_hops_to_detection != null ? fmtNum(coverage.mean_hops_to_detection, 1) : "–";
  $("kpi-jewels").textContent = coverage ? fmtPct(coverage.critical_asset_coverage) : "–";
  $("kpi-jewels-bar").style.width = coverage ? `${coverage.critical_asset_coverage * 100}%` : "0";
  $("kpi-residual").textContent = coverage ? fmtNum(coverage.undetected_crown_jewel_risk, 3) : "–";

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

function decoyItem(d) {
  return el("li", { class: "item", onclick: () => selectHost(d.host_id) },
    el("span", { class: `glyph ${d.kind}`, text: KIND_GLYPH[d.kind] || d.kind[0] }),
    el("div", {},
      el("div", { class: "title", text: d.name }),
      el("div", { class: "sub", text: `${d.host_id}${d.mimics ? `  ·  mimics ${d.mimics}` : ""}` })),
    el("span", { class: `pill ${d.state}`, text: d.state.toLowerCase() }));
}

function renderAttack(status, timeline, graph) {
  const incidents = status ? status.open_incidents : [];
  $("incident-count").textContent = incidents.length;
  put($("incidents"), ...(incidents.length ? incidents.slice().reverse().map((i) =>
    el("li", { class: "item", onclick: () => i.hosts.length && selectHost(i.hosts[i.hosts.length - 1]) },
      el("span", { class: `sev ${i.severity}` }),
      el("div", {},
        el("div", { class: "title", text: `${i.id} · ${i.actor_id}` }),
        el("div", { class: "sub", text: [i.stage, i.objective && `→ ${i.objective}`].filter(Boolean).join("  ") })),
      el("span", { class: "pill subtle", text: i.severity.toLowerCase() }))) : [el("li", { class: "empty", text: "No incidents" })]));

  const events = timeline ? timeline.events.slice().reverse() : [];
  $("event-count").textContent = events.length;
  put($("events"), ...(events.length ? events.map((e) =>
    el("li", { class: "item" },
      el("span", { class: "t", text: new Date(e.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) }),
      el("div", {},
        el("div", { class: `etype ${e.type}`, text: e.type.replaceAll("_", " ").toLowerCase() }),
        el("div", { class: "sub", text: [e.host_id, e.detail].filter(Boolean).join(" · ") })))) : [el("li", { class: "empty", text: "No events" })]));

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
    el("div", { class: `stage ${i < now ? "done" : i === now ? "now" : ""}` }, el("i"), el("span", { text: STAGE_SHORT[i] }))));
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

async function reset() {
  await guarded(async () => {
    await api("/deception/deploy", { method: "POST", body: { budget: Number($("budget").value) || 3, strategy: $("strategy").value } });
    $("run-card").hidden = true;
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
    if (reaction.incident) showBanner(`${reaction.incident.id} · ${reaction.incident.severity}`, "good");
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
  const arms = report.arms;
  const winners = new Set(report.significant_winners);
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

/* -- wiring ---------------------------------------------------------------------- */

function wireSegmented(id, key) {
  const box = $(id);
  box.addEventListener("click", (ev) => {
    const b = ev.target.closest("button");
    if (!b) return;
    for (const x of box.children) x.classList.toggle("on", x === b);
    state[key] = b.dataset.value;
  });
}

function wireControls() {
  for (const tab of document.querySelectorAll(".tab")) {
    tab.addEventListener("click", () => {
      for (const t of document.querySelectorAll(".tab")) t.classList.toggle("active", t === tab);
      for (const p of document.querySelectorAll(".panel")) p.classList.toggle("active", p.dataset.panel === tab.dataset.tab);
    });
  }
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
