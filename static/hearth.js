const summary = document.querySelector("#summary");
const clock = document.querySelector("#clock");
const ago = document.querySelector("#ago");

// Sign-in. With HEARTH_ADMIN_PASSWORD set, the server answers changes with 401 and
// X-Hearth-Login. Ask for the password once, then repeat the request.
const rawFetch = window.fetch.bind(window);
let loginPending = null;

function askLogin() {
  if (loginPending) return loginPending;
  loginPending = new Promise((resolve) => {
    const field = el("input", { type: "password", autocomplete: "current-password", "aria-label": "Admin password", placeholder: "Admin password" });
    const error = el("p", { class: "error", role: "alert" });
    const go = el("button", { type: "submit" }, ["Sign in"]);
    const cancel = el("button", { type: "button", class: "ghost" }, ["Cancel"]);
    const form = el("form", { class: "ap-card login-card", role: "dialog", "aria-modal": "true", "aria-label": "Sign in" }, [
      el("h2", {}, ["Sign in"]),
      el("p", { class: "host" }, ["Changes need the admin password."]),
      el("div", { class: "ap-tools" }, [field, go, cancel]),
      error,
    ]);
    const back = el("div", { class: "ap-back login-back" }, [form]);
    const finish = (ok) => {
      back.remove();
      document.removeEventListener("keydown", onKey);
      loginPending = null;
      resolve(ok);
    };
    const onKey = (event) => { if (event.key === "Escape") finish(false); };
    document.addEventListener("keydown", onKey);
    cancel.addEventListener("click", () => finish(false));
    back.addEventListener("click", (event) => { if (event.target === back) finish(false); });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      go.disabled = true;
      error.textContent = "";
      try {
        const response = await rawFetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password: field.value }) });
        if (response.ok) return finish(true);
        const body = await response.json().catch(() => ({}));
        error.textContent = body.error || "Could not sign in";
      } catch (err) {
        error.textContent = "Hearth did not answer";
      }
      go.disabled = false;
      field.select();
    });
    document.body.append(back);
    field.focus();
  });
  return loginPending;
}

window.fetch = async (input, init) => {
  const response = await rawFetch(input, init);
  if (response.status !== 401 || response.headers.get("X-Hearth-Login") !== "required") return response;
  return (await askLogin()) ? rawFetch(input, init) : response;
};
const fresh = document.querySelector("#fresh");
const page = document.querySelector("#page");
let updated = null;
let adminReady = false;
let statusData = null;
const apDialog = { id: "", query: "", error: "", notice: "", confirm: false, pending: false, focus: false };

function restoreApFilter() {
  if (!apDialog.focus) return;
  apDialog.focus = false;
  const field = page.querySelector("[data-ap-filter]");
  if (!field) return;
  field.focus();
  const end = field.value.length;
  field.setSelectionRange(end, end);
}

function redraw() {
  if (!statusData || location.pathname === "/admin") return;
  hidePortTip();
  page.replaceChildren(activeDraw()(statusData));
  restoreApFilter();
}

function el(tag, attrs, children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) node.setAttribute(key, value);
  for (const child of children || []) {
    if (child == null || child === "") continue;
    node.append(child.nodeType ? child : document.createTextNode(child));
  }
  return node;
}

function tickClock() {
  clock.textContent = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  if (!updated) return;
  const seconds = Math.max(0, Math.round((Date.now() - updated) / 1000));
  ago.textContent = seconds < 5 ? "updated just now" : seconds < 60 ? "updated " + seconds + "s ago" : "updated " + Math.round(seconds / 60) + "m ago";
}

function pageName() {
  const path = location.pathname;
  if (path === "/" || path === "/index.html") return "/overview";
  return path;
}

function markNav() {
  const current = pageName();
  document.querySelectorAll("nav a").forEach((link) => {
    const on = link.getAttribute("href") === current;
    link.classList.toggle("on", on);
    if (on) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
}

function group(src, title) {
  return ((src && src.groups) || []).find((item) => item.title === title) || { rows: [] };
}

function toneOf(src) {
  return src && src.configured ? src.tone : "idle";
}

function figure(title, value, tone, unit, emphasis) {
  return el("article", { class: "figure" + (emphasis ? " emph" : "") }, [
    el("h2", {}, [title]),
    el("p", { class: "num " + tone }, [value || "–"]),
    unit ? el("p", { class: "unit" }, [unit]) : "",
  ]);
}

function reading(title, value, tone, unit, emphasis) {
  return el("div", { class: "read" + (emphasis ? " emph" : "") }, [
    el("h2", {}, [title]),
    el("p", { class: "num " + (tone || "idle") }, [value || "–"]),
    unit ? el("p", { class: "unit" }, [unit]) : "",
  ]);
}

function heroCard(items) {
  return el("article", { class: "figure hero-card", "aria-label": items.map((item) => item.label).join(", ") }, [
    el("div", { class: "hero-row" }, items.map((item) => reading(item.label, item.value, item.tone || "ok", item.unit, item.emphasis))),
  ]);
}

function securityHeroes(figures) {
  const groups = [
    ["Gateways", "CPU", "Memory"],
    ["Disk", "Uptime", "Load"],
    ["States", "HA"],
  ];
  const used = new Set();
  const bundled = groups.map((labels) => {
    const items = [];
    for (const label of labels) {
      const item = figures.find((row) => row.label === label);
      if (!item) continue;
      used.add(item.label);
      items.push(item);
    }
    return items;
  });
  for (const item of figures) {
    if (!used.has(item.label)) bundled[0].push(item);
  }
  return bundled.filter((items) => items.length).map(heroCard);
}

function fillPanel(title, rows, empty, notes, warning, extra, paint) {
  const head = el("div", { class: "panel-head" }, [el("h2", {}, [title])]);
  for (const note of notes || []) {
    if (note) head.append(el("p", { class: "host" }, [note]));
  }
  if (warning) head.append(el("p", { class: "warning" }, [warning]));
  if (extra) head.append(extra);
  const body = el("div", { class: "rows" });
  if (!rows.length) body.append(el("p", { class: "empty" }, [empty]));
  for (const row of rows) {
    const kind = paint ? (row.tone === "bad" ? " block" : row.tone === "ok" ? " pass" : "") : "";
    body.append(el("div", { class: "row" + kind }, [
      el("div", {}, [
        el("div", { class: "nm" }, [row.name]),
        row.meta ? el("div", { class: "meta" }, [row.meta]) : "",
      ]),
      el("div", { class: "state " + (row.tone || "idle") }, [row.state || ""]),
    ]));
  }
  return el("section", { class: "panel column" }, [head, body]);
}

function svg(tag, attrs, children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs || {})) node.setAttribute(key, String(value));
  for (const child of children || []) if (child) node.append(child);
  return node;
}

function smoothPath(points) {
  const n = (v) => v.toFixed(1);
  if (points.length < 2) return "";
  let d = "M " + n(points[0].x) + " " + n(points[0].y);
  if (points.length === 2) return d + " L " + n(points[1].x) + " " + n(points[1].y);
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[Math.max(0, i - 1)];
    const p1 = points[i];
    const p2 = points[i + 1];
    const p3 = points[Math.min(points.length - 1, i + 2)];
    const c1x = p1.x + (p2.x - p0.x) / 6;
    const c1y = p1.y + (p2.y - p0.y) / 6;
    const c2x = p2.x - (p3.x - p1.x) / 6;
    const c2y = p2.y - (p3.y - p1.y) / 6;
    d += " C " + n(c1x) + " " + n(c1y) + ", " + n(c2x) + " " + n(c2y) + ", " + n(p2.x) + " " + n(p2.y);
  }
  return d;
}

function plotted(values) {
  const series = Array.isArray(values) ? values : [];
  let start = 0;
  while (start < series.length && typeof series[start] !== "number") start++;
  return series.slice(start);
}

// 3-point moving average so one noisy sample doesn't spike the line; gaps (non-numbers) stay gaps
function softened(values) {
  return values.map((v, i) => {
    if (typeof v !== "number") return v;
    const near = [values[i - 1], v, values[i + 1]].filter((x) => typeof x === "number");
    return near.reduce((a, b) => a + b, 0) / near.length;
  });
}

// round a scale up to 1/2/5 x 10^n so it holds still while the window slides
function steady(peak) {
  const pow = Math.pow(10, Math.floor(Math.log10(peak)));
  return [1, 2, 5, 10].map((k) => k * pow).find((v) => v >= peak);
}

function linePath(points) {
  const n = (v) => v.toFixed(1);
  if (!points.length) return "";
  let d = "M " + n(points[0].x) + " " + n(points[0].y);
  for (let i = 1; i < points.length; i++) d += " L " + n(points[i].x) + " " + n(points[i].y);
  return d;
}

// round marks for a left axis in Mbps, about four of them; the unit is drawn once at the top
function axisTicksMbps(max) {
  const raw = max / 4;
  const pow = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 2.5, 5, 10].map((k) => k * pow).find((v) => v >= raw);
  const ticks = [];
  for (let k = 1; k * step <= max; k++) ticks.push({ value: k * step, label: String(+(k * step).toFixed(3)) });
  return ticks;
}

function trendChart(series, yMax, label, box) {
  const wide = box && box.w;
  const w = wide ? box.w : 320;
  const h = box && box.h ? box.h : 112;
  const padX = wide ? 16 : 8;
  const padL = box && box.axis ? 58 : padX;
  const padY = wide ? 18 : 12;
  const lone = wide ? 5 : 3.5;
  const halo = wide ? 14 : 9;
  const endDot = wide ? 4.2 : 3.2;
  const drawn = series.map((item) => softened(box && box.keepGaps ? (item.values || []) : plotted(item.values)));
  const count = Math.max(1, ...drawn.map((values) => values.length));
  const peak = yMax > 0 ? yMax : 1;
  const xOf = (i) => (count <= 1 ? w / 2 : padL + ((w - padL - padX) * i) / (count - 1));
  const yOf = (v) => padY + (h - padY * 2) * (1 - Math.max(0, Math.min(peak, v)) / peak);
  const base = h - padY;
  const runs = [];
  drawn.forEach((values, index) => {
    let current = [];
    const flush = () => {
      if (current.length) runs.push({ spec: series[index], points: current });
      current = [];
    };
    values.forEach((value, i) => {
      if (typeof value !== "number" || !Number.isFinite(value)) flush();
      else current.push({ x: xOf(i), y: yOf(value) });
    });
    flush();
  });
  const defs = [];
  const areas = [];
  const strokes = [];
  const slug = label.replace(/[^a-z0-9]/gi, "");
  runs.forEach((run, index) => {
    const color = run.spec.color;
    if (run.points.length === 1) {
      const point = run.points[0];
      strokes.push(svg("circle", { cx: point.x.toFixed(1), cy: point.y.toFixed(1), r: halo, fill: color, "fill-opacity": 0.18 }));
      strokes.push(svg("circle", { cx: point.x.toFixed(1), cy: point.y.toFixed(1), r: lone, fill: color }));
      return;
    }
    const d = box && box.straight ? linePath(run.points) : smoothPath(run.points);
    const last = run.points[run.points.length - 1];
    const first = run.points[0];
    if (run.spec.fill) {
      const id = "area" + slug + index;
      defs.push(svg("linearGradient", { id: id, x1: "0", y1: "0", x2: "0", y2: "1" }, [
        svg("stop", { offset: "0%", "stop-color": color, "stop-opacity": "0.4" }),
        svg("stop", { offset: "100%", "stop-color": color, "stop-opacity": "0" }),
      ]));
      const area = d + " L " + last.x.toFixed(1) + " " + base.toFixed(1) + " L " + first.x.toFixed(1) + " " + base.toFixed(1) + " Z";
      areas.push(svg("path", { d: area, fill: "url(#" + id + ")", stroke: "none" }));
    }
    strokes.push(svg("path", { d: d, fill: "none", stroke: color, "stroke-width": 7, "stroke-opacity": 0.14, "stroke-linecap": "round", "stroke-linejoin": "round", "vector-effect": "non-scaling-stroke" }));
    strokes.push(svg("path", { d: d, class: "line", fill: "none", stroke: color, "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", "vector-effect": "non-scaling-stroke" }));
    strokes.push(svg("circle", { cx: last.x.toFixed(1), cy: last.y.toFixed(1), r: endDot, fill: color }));
  });
  const nodes = [];
  if (defs.length) nodes.push(svg("defs", {}, defs));
  if (box && box.axis) {
    // left axis: faint gridlines with the bandwidth at each, so the scale can be read
    const marks = [{ value: 0, label: "0" }].concat(axisTicksMbps(peak));
    marks.forEach((tick) => {
      const y = yOf(tick.value);
      if (tick.value > 0) nodes.push(svg("line", { x1: padL, y1: y.toFixed(1), x2: w - padX, y2: y.toFixed(1), stroke: "var(--axis)", "stroke-width": 1, "stroke-dasharray": "2 4", "vector-effect": "non-scaling-stroke" }));
      const text = svg("text", { x: padL - 6, y: (y + 3).toFixed(1), class: "ax", "text-anchor": "end" });
      text.textContent = tick.label;
      nodes.push(text);
    });
    const unit = svg("text", { x: padL - 6, y: 9, class: "ax", "text-anchor": "end" });
    unit.textContent = "Mbps";
    nodes.push(unit);
    // clock along the bottom: five marks, each the time of the sample drawn at that x
    const times = (box.times || []).slice(-count);
    if (times.length === count && count > 4) {
      const days = times[count - 1] - times[0] > 2 * 86400;
      for (let k = 0; k <= 4; k++) {
        const i = Math.round((k * (count - 1)) / 4);
        const when = new Date(times[i] * 1000);
        const text = svg("text", { x: xOf(i).toFixed(1), y: h - 4, class: "ax", "text-anchor": k === 0 ? "start" : k === 4 ? "end" : "middle" });
        text.textContent = (days ? when.toLocaleDateString("en-GB", { weekday: "short" }) + " " : "") + when.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
        nodes.push(text);
      }
    }
    nodes.push(svg("line", { x1: padL, y1: padY, x2: padL, y2: base, stroke: "var(--axis)", "stroke-width": 1, "vector-effect": "non-scaling-stroke" }));
  }
  nodes.push(svg("line", { x1: padL, y1: base, x2: w - padX, y2: base, stroke: "var(--axis)", "stroke-width": 1, "vector-effect": "non-scaling-stroke" }));
  nodes.push(...areas, ...strokes);
  return svg("svg", { viewBox: "0 0 " + w + " " + h, class: "spark", preserveAspectRatio: wide && !(box && box.axis) ? "none" : "xMidYMid meet", role: "img", "aria-label": label }, nodes);
}

function percentScale(values) {
  const nums = plotted(values).filter((value) => typeof value === "number");
  const peak = nums.reduce((max, value) => Math.max(max, value), 0);
  if (peak <= 0) return 100;
  return Math.min(100, Math.max(16, steady(peak * 1.3)));
}

function rateScale(series) {
  const nums = series.flatMap((item) => plotted(item.values).filter((value) => typeof value === "number"));
  const peak = nums.reduce((max, value) => Math.max(max, value), 0);
  return peak > 0 ? steady(peak * 1.3) : 1;
}

// the highest point as drawn (after smoothing), so an axis card's peak touches the top
function drawnPeak(series) {
  return series.flatMap((item) => softened(plotted(item.values))).reduce((max, v) => (typeof v === "number" ? Math.max(max, v) : max), 0);
}

function meterText(src, label) {
  const item = ((src && src.meters) || []).find((row) => row.label === label);
  return item && item.text ? item.text : "–";
}

function chartCard(title, value, values) {
  const series = Array.isArray(values) ? values : [];
  const known = series.filter((value) => typeof value === "number").length;
  return el("section", { class: "panel meter" }, [
    el("div", { class: "meter-top" }, [
      el("h2", {}, [title]),
      el("b", { class: "meter-val" }, [value]),
    ]),
    trendChart([{ values: series, color: "var(--cyan)", fill: true }], percentScale(series), title + ", " + known + (known === 1 ? " sample" : " samples")),
  ]);
}

// Range switch: "live" is the recent window in /api/status, the rest come from /api/history.
// The page redraws every poll, so the choice and the fetched data live out here and drawing stays synchronous.
const RANGE_LABELS = { live: "Live", "1h": "1h", "24h": "24h", "7d": "7d" };
const RANGE_NOTES = { "1h": "Last hour · 15 s samples", "24h": "Last 24 hours · 1 min samples", "7d": "Last 7 days · 15 min samples" };
let histRange = "live";
try { histRange = localStorage.getItem("hearth.range") || "live"; } catch (err) { histRange = "live"; }
if (!RANGE_LABELS[histRange]) histRange = "live";
const histCache = {};

function historyFor(name) {
  if (histRange === "live") return null;
  const key = name + "/" + histRange;
  const hit = histCache[key] || (histCache[key] = { data: null, at: 0, busy: false });
  if (!hit.busy && Date.now() - hit.at > 30000) {
    hit.busy = true;
    fetch("/api/history?name=" + name + "&range=" + histRange, { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => { if (d) hit.data = d; })
      .catch(() => {})
      .finally(() => { hit.busy = false; hit.at = Date.now(); if (statusData) render(statusData); });
  }
  return hit.data;
}

function rangeBar() {
  const bar = el("div", { class: "theme range", role: "group", "aria-label": "Time range" });
  for (const key of Object.keys(RANGE_LABELS)) {
    const b = el("button", { type: "button", class: key === histRange ? "on" : "", "aria-pressed": key === histRange ? "true" : "false" }, [RANGE_LABELS[key]]);
    b.addEventListener("click", () => {
      histRange = key;
      try { localStorage.setItem("hearth.range", key); } catch (err) { /* still applies this visit */ }
      if (statusData) render(statusData);
    });
    bar.append(b);
  }
  return bar;
}

function throughputCard(chart, options) {
  options = options || {};
  if (!chart) {
    return el("section", { class: "panel meter" }, [
      el("div", { class: "meter-top" }, [el("h2", {}, ["Throughput"])]),
      el("p", { class: "empty" }, ["No interface counters"]),
    ]);
  }
  const device = chart.device && chart.device !== chart.name ? chart.device : "";
  // axis cards are drawn in megabits per second; the data arrives as bytes per second
  const mbit = !!options.axis;
  const toMbps = (list) => (list || []).map((v) => (typeof v === "number" ? (v * 8) / 1e6 : v));
  const incoming = mbit ? toMbps(chart.in) : chart.in || [];
  const outgoing = mbit ? toMbps(chart.out) : chart.out || [];
  const lastOf = (list) => { for (let i = list.length - 1; i >= 0; i--) if (typeof list[i] === "number") return list[i]; return null; };
  const mbpsText = (v) => (v == null ? "–" : (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + " Mbps");
  const inText = mbit ? mbpsText(lastOf(incoming)) : chart.in_text;
  const outText = mbit ? mbpsText(lastOf(outgoing)) : chart.out_text;
  const rates = incoming.concat(outgoing).some((value) => typeof value === "number");
  const pair = [
    { values: outgoing, color: "var(--out)", fill: true },
    { values: incoming, color: "var(--cyan)", fill: true },
  ];
  // ponytail: live samples carry no timestamps, so assume one per 15 s poll ending now
  const times = chart.t || incoming.map((_, i) => Date.now() / 1000 - (incoming.length - 1 - i) * 15);
  const heading = [
    el("h2", {}, [chart.name || "Throughput"]),
    device ? el("span", { class: "unit" }, [device]) : "",
  ];
  const choices = options.choices || [];
  const top = el("div", { class: "meter-top" }, choices.length ? [el("div", { class: "meter-name" }, heading)] : heading);
  if (options.range) top.append(rangeBar());
  if (choices.length) {
    const select = el("select", { class: "iface", "aria-label": "Interface" });
    for (const item of choices) {
      const opt = el("option", { value: item.id }, [item.name || item.id]);
      if (item.id === options.selected) opt.setAttribute("selected", "selected");
      select.append(opt);
    }
    select.addEventListener("change", () => {
      try { localStorage.setItem(options.storeKey || "hearth.security.iface", select.value); } catch (err) { /* the chart still redraws */ }
      if (options.onChange) options.onChange(select.value);
    });
    top.append(select);
  }
  const card = el("section", { class: "panel meter" }, [
    top,
    el("p", { class: "legend" }, [
      el("span", { class: "in" }, ["In " + (inText || "–")]),
      el("span", { class: "out" }, ["Out " + (outText || "–")]),
      chart.speed ? el("span", {}, ["Link " + (chart.speed >= 1000 ? chart.speed / 1000 + " Gbps" : chart.speed + " Mbps")]) : "",
    ]),
    rates
      ? trendChart(pair, options.axis ? Math.min(chart.speed || Infinity, Math.max((4096 * 8) / 1e6, drawnPeak(pair))) : rateScale(pair), (chart.name || "Interface") + " throughput", options.axis ? { w: 600, h: 170, axis: true, times } : options.wide ? { w: 1200, h: 200 } : null)
      : el("p", { class: "empty" }, [histRange === "live" ? "Rate starts on the next poll" : "Not enough history for this range yet"]),
  ]);
  const note = options.note || (options.ranged && RANGE_NOTES[histRange]);
  if (note) card.append(el("p", { class: "host" }, [note]));
  return card;
}

function familyCard(charts) {
  charts = charts || {};
  const found = historyFor("firewall");
  const hist = found && found.families ? found : null;
  const fam = (hist ? hist.families : charts.families) || {};
  const ipv4 = fam.ipv4 || [];
  const ipv6 = fam.ipv6 || [];
  const known = ipv4.concat(ipv6).some((value) => typeof value === "number");
  const times = (hist && hist.t) || ipv4.map((_, i) => Date.now() / 1000 - (ipv4.length - 1 - i) * 15);
  const pair = [
    { values: ipv4, color: "var(--cyan)", fill: true },
    { values: ipv6, color: "var(--warn)", fill: true },
  ];
  const card = el("section", { class: "panel meter" }, [
    el("div", { class: "meter-top" }, [el("h2", {}, ["IPv4 and IPv6"])]),
    el("p", { class: "legend" }, [
      el("span", { class: "in" }, ["IPv4 " + (fam.ipv4_text || "–")]),
      el("span", { class: "v6" }, ["IPv6 " + (fam.ipv6_text || "–")]),
    ]),
    known
      ? trendChart(pair, rateScale(pair), "IPv4 and IPv6 byte rate", { w: 1200, h: 200, times, keepGaps: true })
      : el("p", { class: "empty" }, [charts.family_note || (histRange === "live" ? "Rate starts on the next poll" : "Not enough history for this range yet")]),
  ]);
  const note = charts.family_note || (hist ? RANGE_NOTES[histRange] : "Forwarded bytes over the last 5 minutes");
  if (known && note) card.append(el("p", { class: "host" }, [note]));
  return card;
}

function rememberedIface(charts, list) {
  let saved = "";
  try { saved = localStorage.getItem("hearth.security.iface") || ""; } catch (err) { saved = ""; }
  if (saved && list.some((item) => item.id === saved)) return saved;
  if (charts.wan && list.some((item) => item.id === charts.wan)) return charts.wan;
  if (charts.throughput && charts.throughput.id && list.some((item) => item.id === charts.throughput.id)) return charts.throughput.id;
  return list.length ? list[0].id : "";
}

function firewallThroughput(charts) {
  charts = charts || {};
  const found = historyFor("firewall");
  const hist = found && Array.isArray(found.interfaces) && found.interfaces.length ? found : null;
  if (hist) charts = Object.assign({}, charts, { interfaces: hist.interfaces, throughput: null });
  const list = Array.isArray(charts.interfaces) && charts.interfaces.length
    ? charts.interfaces.slice()
    : (charts.throughput ? [charts.throughput] : []);
  if (!list.length) return throughputCard(null);
  const mount = el("div", { class: "firewall-throughput" });
  const draw = (id) => {
    const chart = list.find((item) => item.id === id) || charts.throughput || list[0];
    const fallback = !charts.wan && charts.note && charts.throughput && chart.id === charts.throughput.id;
    mount.replaceChildren(throughputCard(chart, {
      choices: list,
      selected: chart.id,
      note: fallback ? charts.note : "",
      wide: true,
      range: true,
      ranged: !!hist,
      onChange: draw,
    }));
  };
  draw(rememberedIface(charts, list));
  return mount;
}

function logMix(pass, block) {
  const bar = el("div", { class: "stack", role: "img", "aria-label": pass + " pass, " + block + " block" });
  if (pass) bar.append(el("i", { class: "pass", style: "flex:" + pass }));
  if (block) bar.append(el("i", { class: "block", style: "flex:" + block }));
  return el("div", { class: "log-count" }, [
    bar,
    el("p", { class: "meta" }, [pass + " pass · " + block + " block"]),
  ]);
}

function statGrid(src) {
  const box = el("div", { class: "stats" });
  for (const item of (src && src.stats) || []) {
    box.append(el("div", { class: "stat" }, [el("span", {}, [item.label]), el("b", {}, [item.value])]));
  }
  return box;
}

function listPanel(title, rows, empty) {
  const panel = el("section", { class: "panel" }, [el("h2", {}, [title])]);
  if (!rows.length) panel.append(el("p", { class: "empty" }, [empty]));
  for (const row of rows) {
    panel.append(el("div", { class: "row" }, [
      el("div", {}, [
        el("div", { class: "nm" }, [row.name]),
        row.meta ? el("div", { class: "meta" }, [row.meta]) : "",
      ]),
      el("div", { class: "state " + (row.tone || "idle") }, [row.state || ""]),
    ]));
  }
  return panel;
}

function idlePanel(src, title) {
  const panel = el("section", { class: "panel" }, [
    el("h2", {}, [title]),
    el("p", { class: "state " + toneOf(src) }, [src.status_label || "Not set"]),
  ]);
  if (src.host) panel.append(el("p", { class: "host" }, [src.host]));
  if (src.hint) panel.append(el("p", { class: "hint" }, [src.hint]));
  if (src.warning) panel.append(el("p", { class: "warning" }, [src.warning]));
  return panel;
}

function ndGauge(label, text, pct) {
  const r = 34;
  const c = 2 * Math.PI * r;
  const tone = pct == null ? "idle" : loadTone(pct);
  const arc = pct == null ? 0 : Math.max(2, (pct / 100) * c);
  return el("div", { class: "nd-gauge " + tone, role: "img", "aria-label": label + " " + (text || "unknown") }, [
    svg("svg", { viewBox: "0 0 80 80", "aria-hidden": "true" }, [
      svg("circle", { class: "ticks", cx: 40, cy: 40, r: 38.5, "stroke-dasharray": "1.2 3.6" }),
      svg("circle", { class: "back", cx: 40, cy: 40, r }),
      svg("circle", { class: "arc", cx: 40, cy: 40, r, "stroke-dasharray": arc.toFixed(1) + " " + c.toFixed(1) }),
    ]),
    el("div", { class: "nd-gv" }, [el("b", {}, [text || "–"])]),
    el("span", { class: "nd-gl" }, [label]),
  ]);
}

function ndTile(label, value, unit, extra) {
  return el("div", { class: "nd-tile" }, [el("i", {}, [label]), el("b", {}, [value || "–"]), unit ? el("p", { class: "unit" }, [unit]) : "", extra || ""]);
}

function ndNumber(text) {
  const n = parseInt(String(text == null ? "" : text).replace(/[^\d]/g, ""), 10);
  return Number.isFinite(n) ? n : null;
}

function ndStrip(nodes) {
  const live = nodes.filter((n) => n && n.ok);
  const masters = live.filter((n) => String(n.role || "").toLowerCase() === "master");
  const backups = live.filter((n) => String(n.role || "").toLowerCase() === "backup");
  const down = nodes.length - live.length;
  let tone = "ok";
  let text = live.length + (live.length === 1 ? " firewall online" : " firewalls online");
  if (down) { tone = "bad"; text = down + (down === 1 ? " firewall not answering" : " firewalls not answering"); }
  else if (nodes.length > 1) {
    if (masters.length === 1 && backups.length >= 1) text = "HA pair healthy";
    else { tone = "warn"; text = "HA roles need a look"; }
  }
  const kids = [el("span", { class: "nd-pulse " + tone }, [el("i", { class: "ov-dot " + tone }), text])];
  if (masters.length === 1 && nodes.length > 1) kids.push(el("span", { class: "nd-stat" }, ["Active", el("b", {}, [masters[0].name || masters[0].address || "—"])]));
  const states = live.map((n) => ndNumber(n.states)).filter((n) => n != null);
  if (states.length) kids.push(el("span", { class: "nd-stat" }, ["States", el("b", {}, [states.reduce((a, b) => a + b, 0).toLocaleString()])]));
  const gw = live.map((n) => /^(\d+)\s*\/\s*(\d+)/.exec(String(n.gateways || ""))).filter(Boolean);
  if (gw.length) kids.push(el("span", { class: "nd-stat" }, ["Gateways up", el("b", {}, [gw.reduce((a, m) => a + Number(m[1]), 0) + "/" + gw.reduce((a, m) => a + Number(m[2]), 0)])]));
  return el("div", { class: "nd-strip" }, kids);
}

function nodeCard(node) {
  const notes = [];
  if (node.address && node.name && node.address !== node.name) notes.push(node.address);
  if (node.version) notes.push(node.version);
  const title = [el("h2", {}, [node.label || "Firewall"]), el("p", { class: "node-name" }, [node.name || node.address || "—"])];
  if (notes.length) title.push(el("p", { class: "host" }, [notes.join(" · ")]));
  if (!node.ok) {
    return el("article", { class: "panel node caution" }, [...title, el("p", { class: "warning" }, [node.hint || "No answer"])]);
  }
  const role = el("span", { class: "nd-role " + (node.role ? (node.role_tone || "ok") : "idle") }, [
    el("i", { class: "ov-dot " + (node.role ? (node.role_tone || "ok") : "idle") }),
    node.role || "–",
  ]);
  const gauges = el("div", { class: "nd-gauges" }, [
    ndGauge("CPU", node.cpu, pctOf(node.cpu)),
    ndGauge("Memory", node.memory, pctOf(node.memory)),
    ndGauge("Disk", node.disk, pctOf(node.disk)),
  ]);
  const gw = /^(\d+)\s*\/\s*(\d+)/.exec(String(node.gateways || ""));
  let pips = "";
  if (gw) {
    pips = el("div", { class: "nd-pips" }, Array.from({ length: Math.min(12, Number(gw[2])) }, (_, i) => el("s", { class: i < Number(gw[1]) ? "on" : "" })));
  }
  const used = ndNumber(node.states);
  const cap = ndNumber(String(node.states_unit || "").replace(/^.*?of\s*/i, ""));
  const statesBar = used != null && cap ? el("div", { class: "nd-bar", role: "img", "aria-label": used + " of " + cap + " states" }, [el("em", { style: "width:" + Math.min(100, (used / cap) * 100).toFixed(2) + "%" })]) : "";
  const loadMatch = /5m\s*([\d.]+).*?15m\s*([\d.]+)/.exec(String(node.load_unit || ""));
  let loadBars = "";
  if (loadMatch && Number.isFinite(parseFloat(node.load))) {
    const vals = [parseFloat(node.load), parseFloat(loadMatch[1]), parseFloat(loadMatch[2])];
    const top = Math.max(0.1, ...vals);
    loadBars = el("div", { class: "nd-load", title: "1m, 5m, 15m load" }, vals.map((v) => el("s", { style: "height:" + Math.max(12, (v / top) * 100) + "%" })));
  }
  const tiles = el("div", { class: "nd-tiles" }, [
    ndTile("Gateways", node.gateways, node.gateways_unit, pips),
    ndTile("Uptime", node.uptime, ""),
    ndTile("Load", node.load, loadMatch ? "5m " + loadMatch[1] + " · 15m " + loadMatch[2] : node.load_unit, loadBars),
    ndTile("States", used != null ? used.toLocaleString() : node.states, cap ? "of " + cap.toLocaleString() : node.states_unit, statesBar),
  ]);
  return el("article", { class: "panel node" }, [
    el("div", { class: "nd-top" }, [el("div", {}, title), role]),
    el("div", { class: "nd-body" }, [gauges, tiles]),
  ]);
}

function sxHead(title, right) {
  return el("div", { class: "sx-head" }, [el("h2", {}, [title]), right ? el("span", {}, right) : ""]);
}

function sxHa(src) {
  const rows = group(src, "High availability").rows || [];
  const panel = el("section", { class: "panel" });
  if (!rows.length) {
    panel.append(sxHead("High availability"), el("p", { class: "empty" }, [src.ha_note || "HA not enabled"]));
    return panel;
  }
  const tally = new Map();
  rows.forEach((r) => tally.set(r.state || "?", (tally.get(r.state || "?") || 0) + 1));
  const toneOfState = (state) => (rows.find((r) => (r.state || "?") === state) || {}).tone || "idle";
  const summary = Array.from(tally.entries()).map(([state, n], i) => [i ? " · " : "", el("b", {}, [String(n)]), " " + state]).flat();
  panel.append(sxHead("High availability", [rows.length + " VIPs · ", ...summary]));
  const bar = el("div", { class: "sx-roles", role: "img", "aria-label": Array.from(tally.entries()).map(([s, n]) => n + " " + s).join(", ") });
  tally.forEach((n, state) => bar.append(el("i", { class: toneOfState(state), style: "flex:" + n })));
  panel.append(bar);
  const grid = el("div", { class: "sx-vips" });
  rows.forEach((r) => {
    const parts = String(r.meta || "").split(" · ");
    const vhid = /VHID\s*(\d+)/i.exec(r.name || "");
    const address = parts.find((p) => /^[\d.:a-f]+(\/\d+)?$/i.test(p) && /[.:]/.test(p)) || "";
    const label = parts.filter((p) => p !== address).join(" · ");
    grid.append(el("div", { class: "sx-vip " + (r.tone || "idle"), title: r.name + " · " + r.state }, [
      el("i", {}, [vhid ? "VHID" : r.state || "VIP"]),
      el("b", {}, [vhid ? vhid[1] : r.name]),
      address ? el("span", {}, [address]) : "",
      label ? el("small", {}, [label]) : "",
    ]));
  });
  panel.append(grid);
  return panel;
}

function sxInterfaces(src, charts) {
  const rows = group(src, "Interfaces").rows || [];
  const panel = el("section", { class: "panel" });
  if (!rows.length) {
    panel.append(sxHead("Interfaces"), el("p", { class: "empty" }, ["No interfaces reported"]));
    return panel;
  }
  const live = new Map();
  (charts.interfaces || []).forEach((item) => {
    [item.name, item.device, item.id].forEach((key) => { if (key) live.set(String(key).toLowerCase(), item); });
  });
  const up = rows.filter((r) => r.tone === "ok").length;
  panel.append(sxHead("Traffic by interface", [el("b", {}, [up + "/" + rows.length]), " up"]));
  const grid = el("div", { class: "sx-ifs" });
  rows.slice(0, 24).forEach((row) => {
    const bits = String(row.meta || "").split(" · ");
    const device = bits.length && !/\b(in|out)$/.test(bits[0]) ? bits[0] : "";
    const chart = live.get(String(row.name).toLowerCase()) || (device ? live.get(device.toLowerCase()) : null);
    const totals = /([\d.]+\s*\w+)\s+in\s*·\s*([\d.]+\s*\w+)\s+out/.exec(row.meta || "");
    const spark = chart ? ovSpark([chart.in, chart.out]) : null;
    const tile = el("div", { class: "sx-if" + (row.tone === "bad" ? " bad" : "") }, [
      el("div", { class: "sx-if-top" }, [
        el("i", { class: "ov-dot " + (row.tone || "idle") }),
        el("span", { class: "nm" }, [row.name]),
        el("small", {}, [device || (row.state || "")]),
      ]),
      spark || el("div", { class: "none" }),
    ]);
    if (chart && (chart.in_text || chart.out_text)) {
      tile.append(el("div", { class: "sx-rate" }, [
        el("span", {}, ["↓ ", el("b", {}, [chart.in_text || "–"])]),
        el("span", {}, ["↑ ", el("b", {}, [chart.out_text || "–"])]),
      ]));
    }
    if (totals) tile.append(el("div", { class: "sx-tot" }, ["Total ↓ " + totals[1] + " · ↑ " + totals[2]]));
    grid.append(tile);
  });
  panel.append(grid);
  return panel;
}

function renderSecurity(data) {
  const src = data.sources.opnsense;
  if (!src.configured || !src.ok) return idlePanel(src, "Security · OPNsense");
  const board = el("div", { class: "board" });
  const nodes = Array.isArray(src.nodes) && src.nodes.length ? src.nodes : [];
  if (nodes.length) {
    board.append(ndStrip(nodes));
    board.append(el("div", { class: "nodes" }, nodes.map(nodeCard)));
  }
  const charts = src.charts || {};
  const meters = el("div", { class: "meters" });
  meters.append(firewallThroughput(charts));
  meters.append(familyCard(charts));
  board.append(meters);
  const top = el("div", { class: "sections sx-one" }, [sxHa(src)]);
  board.append(top, sxInterfaces(src, charts));
  const logRows = group(src, "Firewall log").rows;
  const sections = el("div", { class: "sections sx-one" });
  sections.append(fillPanel("Firewall log", logRows, src.log_note || "No firewall log lines", [], "", logRows.length ? logMix(src.log_pass || 0, src.log_block || 0) : "", true));
  board.append(sections);
  return board;
}

function clipText(text, max) {
  text = String(text || "");
  if (text.length <= max) return text;
  return text.slice(0, Math.max(1, max - 1)) + "…";
}

function toneColor(tone) {
  if (tone === "bad") return "var(--bad)";
  if (tone === "warn") return "var(--warn)";
  if (tone === "ok") return "var(--cyan)";
  return "var(--idle)";
}

function nodeWidth(node) {
  const ports = (node.strip || []).length;
  const note = String(node.uplink_note || "");
  const name = String(node.name || "");
  const noteW = note ? Math.min(340, 28 + note.length * 5.7) : 0;
  const nameW = 28 + name.length * 7.2 + 72;
  return Math.max(200, 22 + ports * 9, noteW, nameW);
}

function topologyLabel(sw) {
  const nodes = sw.nodes || [];
  const edges = sw.edges || [];
  if (!nodes.length) return "No switches";
  const byId = new Map(nodes.map((node) => [node.id, node.name]));
  return nodes.map((node) => {
    const kids = edges.filter((edge) => edge.from === node.id).map((edge) => byId.get(edge.to) || "switch");
    if (kids.length) return node.name + " feeds " + kids.join(", ");
    return node.name + (node.uplink_note ? ": " + node.uplink_note : "");
  }).join(". ");
}

const shortNode = (node) => node.kind === "gateway" || node.kind === "device";

function topologySvg(sw) {
  const nodes = sw.nodes || [];
  const edges = sw.edges || [];
  if (!nodes.length) return el("p", { class: "empty" }, ["No UniFi switches reported"]);
  const byId = new Map(nodes.map((node) => [node.id, node]));
  const children = new Map(nodes.map((node) => [node.id, []]));
  const childIds = new Set();
  const sides = new Map(); // devices on fast links sit beside their switch, not below it
  const sideGap = 104;
  edges.forEach((edge) => {
    if (!byId.has(edge.from) || !byId.has(edge.to) || edge.from === edge.to) return;
    if (byId.get(edge.to).kind === "device") {
      sides.set(edge.from, (sides.get(edge.from) || []).concat(edge.to));
      childIds.add(edge.to);
      return;
    }
    children.get(edge.from).push(edge.to);
    childIds.add(edge.to);
  });
  children.forEach((kids) => kids.sort((a, b) => String(byId.get(a).name).localeCompare(String(byId.get(b).name))));
  const roots = nodes.filter((node) => !childIds.has(node.id)).map((node) => node.id);
  const sideWidth = (id) => (sides.get(id) || []).reduce((sum, d) => sum + sideGap + nodeWidth(byId.get(d)), 0);
  roots.sort((a, b) => {
    const rank = (id) => (children.get(id).length ? 0 : 1);
    if (rank(a) !== rank(b)) return rank(a) - rank(b);
    return String(byId.get(a).name).localeCompare(String(byId.get(b).name));
  });
  const widthOf = new Map();
  const gap = 36;
  const rowH = 168;
  const nodeH = 112;
  function subtree(id) {
    if (widthOf.has(id)) return widthOf.get(id);
    const kids = children.get(id) || [];
    const own = nodeWidth(byId.get(id));
    const side = sideWidth(id);
    const inner = kids.length ? kids.reduce((sum, kid) => sum + subtree(kid), 0) + gap * (kids.length - 1) : 0;
    const width = Math.max(own + side, inner, kids.length ? (inner + own) / 2 + side : 0);
    widthOf.set(id, width);
    return width;
  }
  const pos = new Map();
  function place(id, left, depth) {
    const kids = children.get(id) || [];
    const own = nodeWidth(byId.get(id));
    const kidsWidth = kids.length ? kids.reduce((sum, kid) => sum + subtree(kid), 0) + gap * (kids.length - 1) : 0;
    let cursor = left + Math.max(0, (own - kidsWidth) / 2);
    kids.forEach((kid) => {
      place(kid, cursor, depth + 1);
      cursor += subtree(kid) + gap;
    });
    // centre a switch over its children's boxes; side devices don't count, so branches stay close
    const mid = (kid) => pos.get(kid).x + pos.get(kid).w / 2;
    const x = kids.length ? Math.max(left, (mid(kids[0]) + mid(kids[kids.length - 1])) / 2 - own / 2) : left;
    const h = shortNode(byId.get(id)) ? 58 : nodeH;
    pos.set(id, { x, y: depth * rowH, w: own, h });
    let beside = x + own;
    (sides.get(id) || []).forEach((d) => {
      const w = nodeWidth(byId.get(d));
      pos.set(d, { x: beside + sideGap, y: depth * rowH + (h - 58) / 2, w, h: 58 });
      beside += sideGap + w;
    });
  }
  let left = 0;
  roots.forEach((id) => {
    subtree(id);
    place(id, left, 0);
    left += subtree(id) + gap;
  });
  nodes.forEach((node) => {
    if (pos.has(node.id)) return;
    const own = nodeWidth(node);
    pos.set(node.id, { x: left, y: 0, w: own, h: shortNode(node) ? 58 : nodeH });
    left += own + gap;
  });
  // the HA partner sits close to the primary, not out past the whole tree
  (sw.links || []).forEach((link) => {
    const a = pos.get(link.from);
    const b = pos.get(link.to);
    if (link.ha && a && b) b.x = a.x + a.w + 120;
  });
  let maxX = 0;
  let maxY = 0;
  pos.forEach((item) => {
    maxX = Math.max(maxX, item.x + item.w);
    maxY = Math.max(maxY, item.y + item.h);
  });
  const pad = 18;
  const parts = [];
  edges.forEach((edge) => {
    const parent = pos.get(edge.from);
    const childBox = pos.get(edge.to);
    if (!parent || !childBox) return;
    const child = byId.get(edge.to);
    let color = edge.hue || toneColor("ok");
    if (child && (child.tone === "bad" || child.tone === "warn")) color = toneColor(child.tone);
    else if (edge.down) color = toneColor("warn");
    if (child.kind === "device") {
      const xa = pad + parent.x + parent.w;
      const xb = pad + childBox.x;
      const y = pad + childBox.y + childBox.h / 2;
      const cx = (xa + xb) / 2;
      const text = (t, dy) => svg("text", { x: cx.toFixed(1), y: (y + dy).toFixed(1), fill: "var(--muted)", "font-size": 10, "text-anchor": "middle" }, [t]);
      parts.push(svg("path", { d: "M " + xa.toFixed(1) + " " + y.toFixed(1) + " L " + xb.toFixed(1) + " " + y.toFixed(1), fill: "none", stroke: color, "stroke-width": 4, style: "filter: drop-shadow(0 0 3px " + color + ")" }));
      parts.push(svg("rect", { x: (cx - 33).toFixed(1), y: (y - 9).toFixed(1), width: 66, height: 17, rx: 2, fill: "var(--node)", stroke: color, "stroke-width": 1 }));
      parts.push(svg("text", { x: cx.toFixed(1), y: (y + 3.5).toFixed(1), fill: color, "font-size": 11, "font-weight": 600, "letter-spacing": "0.08em", "text-anchor": "middle" }, [edge.speed / 1000 + " GbE"]));
      if (edge.port) parts.push(text("port " + edge.port, 23));
      return;
    }
    const x2 = pad + childBox.x + childBox.w / 2;
    const y2 = pad + childBox.y;
    // start each branch a little toward its child, so sibling links don't pile up on one point
    const centre = pad + parent.x + parent.w / 2;
    const x1 = centre + Math.max(-45, Math.min(45, (x2 - centre) * 0.35));
    const y1 = pad + parent.y + parent.h;
    const leftward = x2 < centre - 1;
    const mid = (y1 + y2) / 2;
    const lag = Number(edge.lag) > 1 ? Number(edge.lag) : 1;
    for (let k = 0; k < lag; k++) {
      const off = (k - (lag - 1) / 2) * 7;
      parts.push(svg("path", {
        d: "M " + (x1 + off).toFixed(1) + " " + y1.toFixed(1) + " C " + (x1 + off).toFixed(1) + " " + mid.toFixed(1) + ", " + (x2 + off).toFixed(1) + " " + mid.toFixed(1) + ", " + (x2 + off).toFixed(1) + " " + y2.toFixed(1),
        fill: "none",
        stroke: color,
        "stroke-width": edge.speed >= 10000 ? 4 : lag > 1 ? 2.2 : 1.6,
        style: "filter: drop-shadow(0 0 3px " + color + ")",
      }));
    }
    const bits = [];
    if (Array.isArray(edge.text)) bits.push(...edge.text);
    else if (edge.text != null) bits.push(edge.text);
    if (edge.text == null && edge.via === "last_uplink") bits.push("last");
    if (edge.text == null && edge.port) bits.push("port " + edge.port);
    if (edge.text == null && typeof edge.speed === "number") bits.push(edge.speed >= 1000 ? edge.speed / 1000 + " Gb/s" : edge.speed + " Mb/s");
    const lx = (x1 + x2) / 2;
    if (lag > 1) {
      const label = "LAG ×" + lag;
      const w = 62;
      parts.push(svg("rect", { x: (lx - w / 2).toFixed(1), y: (mid - 11).toFixed(1), width: w, height: 17, rx: 2, fill: "var(--node)", stroke: color, "stroke-width": 1 }));
      parts.push(svg("text", { x: lx.toFixed(1), y: (mid + 1.5).toFixed(1), fill: color, "font-size": 11, "font-weight": 600, "letter-spacing": "0.08em", "text-anchor": "middle" }, [label]));
      const ends = (edge.far_members && edge.far_members.length ? edge.far_members.join("+") : edge.port || "?") + " ↔ " + (edge.members && edge.members.length ? edge.members.join("+") : "?");
      parts.push(svg("text", { x: (leftward ? lx - w / 2 - 8 : lx + w / 2 + 8).toFixed(1), "text-anchor": leftward ? "end" : "start", y: (mid + 1.5).toFixed(1), fill: "var(--muted)", "font-size": 10, stroke: "var(--node)", "stroke-width": 4, "paint-order": "stroke" }, ["ports " + ends + (bits.length ? " · " + bits.filter((b) => !/^port /.test(b)).join(" · ") : "")]));
    } else if (bits.length) {
      const stack = Array.isArray(edge.text);
      (stack ? bits : [bits.join(" · ")]).forEach((line, li, all) => parts.push(svg("text", {
        x: (stack ? lx - 8 : lx).toFixed(1),
        y: (stack ? mid - 4 + (li - (all.length - 1) / 2) * 12 : mid - 6).toFixed(1),
        fill: "var(--muted)",
        "font-size": 10,
        "text-anchor": stack ? "end" : "middle",
        stroke: "var(--node)", "stroke-width": 4, "paint-order": "stroke",
      }, [line])));
    }
  });
  nodes.forEach((node) => {
    const item = pos.get(node.id);
    if (!item) return;
    const x = pad + item.x;
    const y = pad + item.y;
    const color = toneColor(node.tone);
    const group = [svg("rect", {
      x: x.toFixed(1),
      y: y.toFixed(1),
      width: item.w.toFixed(1),
      height: item.h.toFixed(1),
      rx: 2,
      fill: "var(--node)",
      stroke: color,
      "stroke-width": node.tone === "ok" ? 1 : 1.6,
    })];
    group.push(svg("title", {}, [[node.name, node.model, node.state, node.uplink_note].filter(Boolean).join(" · ")]));
    group.push(svg("text", { x: x + 10, y: y + 20, fill: "var(--ink)", "font-size": 13 }, [clipText(node.name, 32)]));
    group.push(svg("text", { x: x + item.w - 10, y: y + 20, fill: color, "font-size": 10, "text-anchor": "end" }, [node.state || ""]));
    const model = node.model || (node.kind === "gateway" ? "Gateway" : "");
    if (model) group.push(svg("text", { x: x + 10, y: y + 36, fill: "var(--muted)", "font-size": 10 }, [clipText(model, 36)]));
    const stats = [];
    if (typeof node.ports === "number") stats.push(node.ports_up + "/" + node.ports + " up");
    if (typeof node.clients === "number") stats.push(node.clients + (node.clients === 1 ? " client" : " clients"));
    if (stats.length) group.push(svg("text", { x: x + 10, y: y + 52, fill: "var(--ice)", "font-size": 11 }, [stats.join(" · ")]));
    (node.strip || []).forEach((up, index) => {
      group.push(svg("rect", {
        x: (x + 10 + index * 9).toFixed(1),
        y: y + 62,
        width: 6,
        height: 12,
        fill: up ? "var(--cyan)" : "var(--port-dim)",
      }));
    });
    if (node.uplink_note) {
      const maxChars = Math.max(16, Math.floor((item.w - 20) / 5.6));
      group.push(svg("text", { x: x + 10, y: y + 96, fill: "var(--faint)", "font-size": 10 }, [clipText(node.uplink_note, maxChars)]));
    }
    parts.push(svg("g", {}, group));
  });
  const perTarget = new Map();
  (sw.links || []).forEach((link) => {
    const from = pos.get(link.from);
    const to = pos.get(link.to);
    if (!from || !to) return;
    const dash = { fill: "none", stroke: "var(--ice)", "stroke-width": 1.4, "stroke-dasharray": "5 4" };
    if (link.ha) {
      const left = from.x < to.x ? from : to;
      const right = left === from ? to : from;
      const y = pad + left.y + left.h / 2;
      const xa = pad + left.x + left.w;
      const xb = pad + right.x;
      parts.push(svg("path", Object.assign({ d: "M " + xa.toFixed(1) + " " + y.toFixed(1) + " L " + xb.toFixed(1) + " " + y.toFixed(1) }, dash, { stroke: "var(--cyan)" })));
      parts.push(svg("text", { x: ((xa + xb) / 2).toFixed(1), y: (y - 6).toFixed(1), fill: "var(--cyan)", "font-size": 10, "font-weight": 600, "letter-spacing": "0.1em", "text-anchor": "middle" }, [link.text]));
      return;
    }
    const x1 = pad + from.x + from.w / 2 + 22;
    const y1 = pad + from.y + from.h;
    const k = perTarget.get(link.to) || 0;
    perTarget.set(link.to, k + 1);
    const x2 = pad + to.x + to.w / 2 + 40 + k * 90;
    const y2 = pad + to.y;
    const mid = (y1 + y2) / 2;
    parts.push(svg("path", Object.assign({ d: "M " + x1.toFixed(1) + " " + y1.toFixed(1) + " C " + x1.toFixed(1) + " " + mid.toFixed(1) + ", " + x2.toFixed(1) + " " + mid.toFixed(1) + ", " + x2.toFixed(1) + " " + y2.toFixed(1) }, dash)));
    [].concat(link.text).forEach((line, li) => parts.push(svg("text", { x: (x1 + (x2 - x1) * 0.22 + 6).toFixed(1), y: (y1 + (y2 - y1) * 0.2 + li * 12).toFixed(1), fill: "var(--muted)", "font-size": 10, "text-anchor": "start", stroke: "var(--node)", "stroke-width": 4, "paint-order": "stroke" }, [line])));
  });
  const zoom = 1.45;
  return svg("svg", {
    viewBox: "0 0 " + Math.max(320, Math.ceil((maxX + pad * 2) * zoom)) + " " + Math.max(150, Math.ceil((maxY + pad * 2) * zoom)),
    class: "topo",
    role: "img",
    "aria-label": topologyLabel(sw),
    "font-family": "Segoe UI, Avenir Next, sans-serif",
  }, [svg("g", { transform: "scale(" + zoom + ")" }, parts)]);
}

function portStrip(flags, label) {
  const bar = el("div", { class: "ports", role: "img", "aria-label": label });
  flags.forEach((up) => bar.append(el("i", up ? { class: "on" } : {})));
  return bar;
}

function swStrip(sw, rows) {
  const online = rows.filter((r) => r.tone === "ok").length;
  const tone = rows.length && online === rows.length ? "ok" : online ? "warn" : "bad";
  const text = !rows.length ? "No switches" : online === rows.length ? "All switches online" : (rows.length - online) + " of " + rows.length + " switches down";
  const kids = [el("span", { class: "nd-pulse " + tone }, [el("i", { class: "ov-dot " + tone }), text])];
  kids.push(el("span", { class: "nd-stat" }, ["Switches", el("b", {}, [online + "/" + rows.length])]));
  if (sw.ports) kids.push(el("span", { class: "nd-stat" }, ["Ports up", el("b", {}, [sw.ports_up + "/" + sw.ports])]));
  if (typeof sw.clients === "number") kids.push(el("span", { class: "nd-stat" }, ["Clients", el("b", {}, [String(sw.clients)])]));
  const t = sw.throughput;
  if (t && t.name) kids.push(el("span", { class: "nd-stat" }, ["Total", el("b", { class: "sw-rate" }, ["↓ " + (t.in_text || "–") + "  ↑ " + (t.out_text || "–")])]));
  return el("div", { class: "nd-strip" }, kids);
}

// ponytail: six hues, repeating after six links
const LINK_HUES = ["#f59e0b", "#a78bfa", "#34d399", "#f472b6", "#60a5fa", "#eab308"];
const rateText = (m) => (m ? (m >= 1000 ? m / 1000 + " Gb/s" : m + " Mb/s") : "");

// one colour per link, shared by the ports at both ends and the line in the topology
function withLinkHues(sw) {
  const name = new Map((sw.nodes || []).map((n) => [n.id, n.name]));
  const order = (sw.edges || []).slice().sort((a, b) => String(name.get(a.to)).localeCompare(String(name.get(b.to))));
  return Object.assign({}, sw, { edges: (sw.edges || []).map((e) => Object.assign({}, e, { hue: LINK_HUES[order.indexOf(e) % LINK_HUES.length] })) });
}

function swLinks(node, sw) {
  const byId = new Map((sw.nodes || []).map((n) => [n.id, n]));
  const own = (/port\s+(\d+)/i.exec(node.uplink_note || "") || [])[1];
  const links = [];
  (sw.edges || []).forEach((e) => {
    const up = e.to === node.id;
    if (!up && e.from !== node.id) return;
    const other = byId.get(up ? e.from : e.to);
    const many = up ? e.members : e.far_members;
    const one = up ? own : e.port;
    const ports = many && many.length ? many.map(String) : one ? [String(one)] : [];
    if (!other || !ports.length) return;
    links.push({ up, ports, hue: e.hue, name: other.name.replace(/^Switch-/, "").split(".")[0], speed: rateText(e.speed), lag: e.lag > 1 ? e.lag : 0 });
  });
  return links.sort((a, b) => (b.up - a.up) || (a.ports[0] - b.ports[0]));
}

// one floating card, outside the page, so a redraw cannot strand it
var portTip = el("div", { class: "port-tip", role: "tooltip", hidden: "" });
document.body.append(portTip);
window.addEventListener("scroll", () => hidePortTip(), { passive: true });

function hidePortTip() {
  if (!portTip) return;
  portTip.classList.remove("show");
  portTip.hidden = true;
}

function tipFacts(pairs) {
  const dl = el("dl");
  pairs.forEach(([k, v]) => {
    if (v == null || v === "") return;
    dl.append(el("dt", {}, [k]), el("dd", {}, [String(v)]));
  });
  return dl.childElementCount ? dl : null;
}

// last ~7 minutes of one port, in and out on a shared scale
function portSpark(series) {
  if (!series) return null;
  const ins = series.in || [];
  const outs = series.out || [];
  const n = Math.max(ins.length, outs.length);
  const top = Math.max(1, ...ins.filter((v) => v != null), ...outs.filter((v) => v != null));
  if (n < 2) return null;
  const w = 270, h = 38;
  const path = (vals) => {
    let d = "", pen = false;
    vals.forEach((v, i) => {
      if (v == null) { pen = false; return; }
      const x = (i / (n - 1)) * w, y = h - 2 - (v / top) * (h - 4);
      d += (pen ? " L " : " M ") + x.toFixed(1) + " " + y.toFixed(1);
      pen = true;
    });
    return d;
  };
  const ns = "http://www.w3.org/2000/svg";
  const make = (tag, attrs) => { const node = document.createElementNS(ns, tag); Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, v)); return node; };
  const svgEl = make("svg", { viewBox: "0 0 " + w + " " + h, class: "pt-spark", "aria-hidden": "true" });
  svgEl.append(make("path", { d: path(ins), class: "in" }), make("path", { d: path(outs), class: "out" }));
  return el("div", { class: "pt-spark-wrap" }, [svgEl, el("p", {}, [el("b", { class: "in" }, ["↓"]), " ", el("b", { class: "out" }, ["↑"]), " · peak " + rateTextBytes(top) + " · last " + Math.round((n * 15) / 60) + " min"])]);
}

function rateTextBytes(v) {
  const units = ["B/s", "KB/s", "MB/s", "GB/s"];
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (i ? v.toFixed(1) : Math.round(v)) + " " + units[i];
}

function showPortTip(cell, p) {
  const info = p.info || {};
  const state = info.disabled ? "Disabled" : p.on ? "Up" : "Down";
  const kids = [el("div", { class: "pt-head" }, [el("b", {}, ["Port " + p.port]), el("span", { class: info.disabled ? "off" : p.on ? "on" : "" }, [state])])];
  const label = info.name && !/^(sfp\+?\s*\d+|disabled)$/i.test(info.name) ? info.name : "";
  if (label && !(p.hits || []).some((h) => h.name === label)) kids.push(el("p", { class: "pt-name" }, [label]));
  const linkText = info.speed ? rateText(info.speed) + (info.duplex ? " " + info.duplex + " duplex" : "") : "";
  const facts = tipFacts([
    ["Link", linkText],
    ["Media", info.media && info.media !== "GE" ? info.media : ""],
    ["PoE", info.poe],
    ["Now", info.rate ? info.rate + (info.load != null ? " · " + Math.round(info.load * 100) + "%" : "") : ""],
    ["Total", info.rx || info.tx ? "↓ " + (info.rx || "–") + "  ↑ " + (info.tx || "–") : ""],
    ["STP", info.stp && !/^(forwarding|disabled)$/i.test(info.stp) ? info.stp : ""],
  ]);
  if (facts) kids.push(facts);
  const spark = portSpark(info.series);
  if (spark) kids.push(spark);
  const hits = p.hits || [];
  if (p.link || hits.length || p.on) kids.push(el("h4", {}, [hits.length > 1 ? "Connected · " + hits.length : "Connected"]));
  if (p.link) {
    kids.push(el("div", { class: "pt-dev" }, [
      el("strong", { class: "pt-link" }, [(p.link.up ? "▲ Uplink to " : "▼ Feeds ") + p.link.name]),
      el("p", {}, [[p.link.speed, p.link.lag ? "LAG ×" + p.link.lag + " (ports " + p.link.ports.join("+") + ")" : ""].filter(Boolean).join(" · ") || "Switch link"]),
    ]));
  }
  hits.slice(0, 5).forEach((h) => {
    if (p.link && h.name === p.link.name) return;
    const lines = [
      [h.ip, h.mac].filter(Boolean).join(" · "),
      [h.vendor, h.host].filter(Boolean).join(" · "),
      [h.network, h.vlan ? "VLAN " + h.vlan : ""].filter(Boolean).join(" · "),
      h.up_for ? "Connected " + h.up_for : "",
    ].filter(Boolean);
    kids.push(el("div", { class: "pt-dev" }, [el("strong", {}, [h.name || h.host || h.mac || "Unnamed client"])].concat(lines.map((t) => el("p", {}, [t])))));
  });
  if (hits.length > 5) kids.push(el("p", { class: "pt-empty" }, ["+" + (hits.length - 5) + " more on this port"]));
  if (!p.link && !hits.length && p.on) kids.push(el("p", { class: "pt-empty" }, ["No client reported on this port"]));
  portTip.replaceChildren(...kids);
  const hue = cell.style.getPropertyValue("--hue");
  if (hue) portTip.style.setProperty("--hue", hue);
  else portTip.style.removeProperty("--hue");
  portTip.hidden = false;
  const r = cell.getBoundingClientRect();
  const w = portTip.offsetWidth;
  const h = portTip.offsetHeight;
  const left = Math.min(Math.max(8, r.left + r.width / 2 - w / 2), window.innerWidth - w - 8);
  const top = r.top - h - 10 >= 8 ? r.top - h - 10 : r.bottom + 10;
  portTip.style.left = left + "px";
  portTip.style.top = top + "px";
  requestAnimationFrame(() => portTip.classList.add("show"));
}

function swCard(node, sw) {
  const links = swLinks(node, sw);
  const flags = node.strip || [];
  const total = node.ports || flags.length;
  const up = node.ports_up != null ? node.ports_up : flags.filter(Boolean).length;
  const gauge = ndGauge("Ports", up + "/" + total, total ? (up / total) * 100 : null);
  gauge.classList.remove("warn", "bad", "idle");
  gauge.classList.add(node.tone === "ok" ? "ok" : node.tone || "idle");
  const grid = el("div", { class: "sw-ports", role: "img", "aria-label": up + " of " + total + " ports up" });
  const attached = (sw.attachments || []).filter((a) => a.sw === node.id);
  flags.forEach((on, i) => {
    const info = (node.port_info || [])[i] || {};
    const port = String(info.idx || i + 1);
    const link = links.find((l) => l.ports.includes(port));
    const hits = attached.filter((a) => String(a.port) === port);
    const bits = ["Port " + port + (on ? " up" : " down")];
    if (link) bits.push((link.up ? "uplink to " : "feeds ") + link.name + (link.speed ? " at " + link.speed : ""));
    else if (hits.length) bits.push([hits[0].name, hits[0].ip].filter(Boolean).join(" "));
    const cell = el("i", { class: (on ? "on" : "") + (link ? " link" : ""), tabindex: "0", "aria-label": bits.join(", ") }, [port]);
    if (link) cell.style.setProperty("--hue", link.hue);
    if (info.load) {
      cell.style.setProperty("--load", Math.max(0.06, info.load));
      if (info.load >= 0.5) cell.classList.add("busy");
    }
    const show = () => showPortTip(cell, { port, on, info, link, hits });
    cell.addEventListener("pointerenter", show);
    cell.addEventListener("focus", show);
    cell.addEventListener("pointerleave", hidePortTip);
    cell.addEventListener("blur", hidePortTip);
    grid.append(cell);
  });
  const list = el("div", { class: "sw-links" }, links.map((l) => {
    const row = el("div", { class: "sw-link" }, [
      el("b", {}, [(l.up ? "▲ " : "▼ ") + "Port " + l.ports.join("+")]),
      el("span", {}, [(l.up ? "uplink to " : "to ") + l.name]),
      el("em", {}, [(l.speed || "–") + (l.lag ? " · LAG ×" + l.lag : "")]),
    ]);
    row.style.setProperty("--hue", l.hue);
    return row;
  }));
  const tiles = [
    ndTile("Clients", node.clients != null ? String(node.clients) : "–", node.clients === 1 ? "client" : "clients"),
  ];
  return el("article", { class: "panel node sw-card" + (node.tone === "bad" ? " caution" : "") }, [
    el("div", { class: "nd-top" }, [
      el("div", {}, [el("h2", {}, [node.model || "Switch"]), el("p", { class: "node-name" }, [node.name])]),
      el("span", { class: "nd-role " + (node.tone || "idle") }, [el("i", { class: "ov-dot " + (node.tone || "idle") }), node.state || "–"]),
    ]),
    el("div", { class: "nd-body" }, [el("div", { class: "nd-gauges" }, [gauge]), el("div", { class: "nd-tiles" }, tiles)]),
    grid,
    list,
  ]);
}

function withFirewall(sw, fw) {
  if (!fw || !fw.configured || !Array.isArray(fw.nodes) || !fw.nodes.length) return sw;
  const squash = (t) => String(t || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  const attach = sw.attachments || [];
  const speedOf = (n) => Number((/(\d+)\s*Mb\/s/.exec(n.uplink_note || "") || [])[1]) || undefined;
  const gbs = (m) => (m ? (m >= 1000 ? m / 1000 + " Gb/s" : m + " Mb/s") : "");
  const fws = fw.nodes.map((n, i) => ({
    src: n,
    id: "fw:" + i,
    kind: "gateway",
    name: n.name || n.address || "OPNsense",
    model: "OPNsense" + (n.role ? " · " + n.role : ""),
    state: n.ok ? "Online" : "Down",
    tone: n.ok ? "ok" : "bad",
    clients: null, ports: null, strip: [], uplink_note: "",
    master: String(n.role || "").toLowerCase() === "master",
  }));
  const primary = fws.find((f) => f.master) || fws[0];
  const edges = (sw.edges || []).slice();
  const links = [];
  const orphans = (sw.nodes || []).filter((n) => n.kind === "switch" && /upstream not listed/.test(n.uplink_note || ""));
  const orphanIds = new Set(orphans.map((n) => n.id));
  orphans.forEach((n) => edges.push({ from: primary.id, to: n.id, speed: speedOf(n), text: gbs(speedOf(n)) }));
  // ports and wired clients named like the firewall ("FW - Outside - Pri") show which switch ports it uses
  fws.forEach((f) => {
    const short = String(f.name).split(".")[0];
    const words = (t) => String(t || "").split(/[\s\-_]+/).filter(Boolean);
    const tag = words(short).pop().toLowerCase();
    const addr = f.src.address || "";
    // the firewall's own interface MACs are the sure match; names and addresses are the fallback
    const macs = new Map((f.src.macs || []).map((m) => [String(m.mac).toLowerCase(), m.name || m.device || ""]));
    const byTarget = new Map();
    const portsBy = new Map();
    attach.forEach((a) => {
      const w = words(a.name).map((x) => x.toLowerCase());
      const byMac = a.mac && macs.has(String(a.mac).toLowerCase());
      if (byMac || (tag && w.includes(tag) && w.includes("fw")) || (addr && a.ip === addr)) {
        const named = words(a.name).filter((x) => !["fw", tag].includes(x.toLowerCase())).join(" ");
        const iface = byMac ? macs.get(String(a.mac).toLowerCase()) || named : named;
        const list = byTarget.get(a.sw) || [];
        const line = "port " + a.port + (iface ? " " + iface : "");
        const seenPorts = portsBy.get(a.sw) || new Map();
        seenPorts.set(String(a.port), iface || seenPorts.get(String(a.port)) || "");
        portsBy.set(a.sw, seenPorts);
        if (!list.some((l) => l.startsWith("port " + a.port + " ") || l === "port " + a.port)) list.push(line);
        else if (iface) list[list.findIndex((l) => l.startsWith("port " + a.port))] = line;
        byTarget.set(a.sw, list);
      }
    });
    byTarget.forEach((lines, sw_id) => {
      lines.sort((x, y) => parseInt(x.slice(5), 10) - parseInt(y.slice(5), 10));
      const tree = edges.find((e) => e.from === f.id && e.to === sw_id);
      const ports = Array.from(portsBy.get(sw_id) || []).map(([port, label]) => ({ port, label })).sort((x, y) => x.port - y.port);
      if (tree) { tree.text = lines.concat(tree.text ? [tree.text] : []); tree.ports = ports; }
      else links.push({ from: f.id, to: sw_id, text: lines, ports });
    });
  });
  if (fws.length > 1) links.push({ from: primary.id, to: fws.find((f) => f !== primary).id, ha: true, text: "HA" });
  const fixed = (sw.nodes || []).map((n) => (orphanIds.has(n.id) ? Object.assign({}, n, { uplink_note: n.uplink_note.replace(/ · upstream not listed/, "").replace(/( · \d+ Mb\/s)?$/, "$1 → " + primary.name) }) : n));
  return Object.assign({}, sw, { nodes: fws.concat(fixed), edges, links });
}

function withNas(sw, nas) {
  if (!nas || !nas.ok) return sw;
  const nodes = (sw.nodes || []).map((n) => (n.kind === "device" && /unas/i.test(n.name)
    ? Object.assign({}, n, { model: nas.product + (nas.headline ? " · " + nas.headline + nas.unit : ""), tone: nas.tone, state: nas.status_label })
    : n));
  return Object.assign({}, sw, { nodes });
}

// Uplink graphs: the busiest links in the lab, each drawn from the switch port at one end of it
function sumSeries(lists) {
  const n = Math.max(0, ...lists.map((l) => l.length));
  const out = [];
  for (let i = 0; i < n; i++) {
    const vals = lists.map((l) => l[i]).filter((v) => typeof v === "number");
    out.push(vals.length ? vals.reduce((a, b) => a + b, 0) : null);
  }
  return out;
}

function uplinkChart(graph, switchId, ports, name, device, hist) {
  const node = (graph.nodes || []).find((n) => n.id === switchId);
  const infos = ports.map((p) => (node && node.port_info || []).find((i) => String(i.idx) === String(p))).filter(Boolean);
  const hp = hist && hist.ports ? hist.ports[switchId] || {} : null;
  const seriesOf = (i) => (hp ? hp[String(i.idx)] : i.series) || {};
  const ins = sumSeries(infos.map((i) => seriesOf(i).in || []));
  const outs = sumSeries(infos.map((i) => seriesOf(i).out || []));
  const last = (list) => { for (let i = list.length - 1; i >= 0; i--) if (typeof list[i] === "number") return list[i]; return null; };
  const text = (v) => (v == null ? "–" : rateTextBytes(v));
  // link speed in Mb/s (summed across a LAG), unknown if any member has none
  const speed = infos.every((i) => i.speed > 0) ? infos.reduce((sum, i) => sum + i.speed, 0) : 0;
  return { name, device, speed, t: hp ? hist.t : null, in: ins, out: outs, in_text: text(last(ins)), out_text: text(last(outs)) };
}

function uplinkEntries(graph) {
  const byId = new Map((graph.nodes || []).map((n) => [n.id, n]));
  const short = (n) => String(n.name).replace(/^Switch-/, "").split(".")[0];
  const groups = { fw: [], sw: [], nas: [] };
  (graph.edges || []).concat(graph.links || []).forEach((e) => {
    const from = byId.get(e.from), to = byId.get(e.to);
    if (!from || !to || e.ha) return;
    if (to.kind === "switch" && from.kind !== "switch") {
      // the firewall's internal side only: ports labelled internal, else the switch's own uplink port to that firewall
      let ports = (e.ports || []).filter((p) => /\b(internal|lan)\b/i.test(p.label || ""));
      if (!ports.length) {
        const up = swLinks(to, graph).find((l) => l.up && l.name === short(from));
        ports = up ? up.ports.map((port) => ({ port, label: "" })) : [];
      }
      if (ports.length) groups.fw.push({ switch: to, other: from, ports: ports.map((p) => String(p.port)), labels: [] });
    } else if (to.kind === "switch" && from.kind === "switch") {
      const own = (/port\s+(\d+)/i.exec(to.uplink_note || "") || [])[1];
      const ports = e.members && e.members.length ? e.members.map(String) : own ? [own] : [];
      if (ports.length) groups.sw.push({ switch: to, other: from, ports, labels: [] });
    } else if (from.kind === "switch" && to.kind === "device" && /nas/i.test(to.name) && e.port != null) {
      groups.nas.push({ switch: from, other: to, ports: [String(e.port)], labels: [] });
    }
  });
  return { groups, short };
}

// VPN throughput, read by the poller from cAdvisor (see hearth/vpn.py): one card per container, each with a
// selector when that container has several tunnel interfaces. They join the firewall links.
function vpnCards() {
  const src = statusData && statusData.sources && statusData.sources.vpn;
  if (!src || !src.configured) return [];
  if (!src.ok) {
    // keep the card in place so a broken reading is seen, not just missed
    return [el("section", { class: "panel meter vpn-card" }, [
      el("div", { class: "meter-top" }, [el("h2", {}, ["VPN"]), src.host ? el("span", { class: "unit" }, [src.host]) : ""]),
      el("p", { class: "empty" }, [(src.status_label || "Unreachable") + (src.hint ? ": " + src.hint : "")]),
    ])];
  }
  const staleSince = new Map((src.stale || []).map((s) => [s.device, s.since]));
  const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const found = historyFor("vpn");
  const hist = found && found.interfaces && found.interfaces.length ? found : null;
  const groups = new Map();
  ((hist ? hist.interfaces : src.charts && src.charts.interfaces) || []).forEach((item) => {
    const device = item.device || "";
    if (!groups.has(device)) groups.set(device, []);
    groups.get(device).push(Object.assign({}, item, { name: "VPN · " + item.name }));
  });
  return [...groups.entries()].map(([device, list]) => {
    const storeKey = "hearth.vpn.iface." + device;
    let saved = "";
    try { saved = localStorage.getItem(storeKey) || ""; } catch (err) { saved = ""; }
    const mount = el("div", { class: "vpn-card" });
    const draw = (id) => {
      const chart = Object.assign({ t: hist ? hist.t : null }, list.find((i) => i.id === id) || list[0]);
      mount.replaceChildren(throughputCard(chart, {
        axis: true,
        choices: list.length > 1 ? list : [],
        selected: chart.id,
        storeKey,
        ranged: !!hist,
        note: staleSince.has(device)
          ? "cAdvisor has not refreshed this container since " + clock(staleSince.get(device)) + ". Rates stay blank until it does."
          : hist ? "" : "In is received through the tunnel, Out is sent into it.",
        onChange: draw,
      }));
    };
    draw(saved);
    return mount;
  });
}

function uplinkSection(graph) {
  const { groups, short } = uplinkEntries(graph);
  const defs = [
    { key: "fw", title: "Firewall to switch", empty: "No firewall link found" },
    { key: "sw", title: "Switch to switch", empty: "No switch uplinks found" },
    { key: "nas", title: "Switch to NAS", empty: "No NAS link found" },
  ];
  const hist = historyFor("switching");
  const kids = [el("div", { class: "panel-head" }, [el("h2", {}, ["Uplink ports"]), el("p", { class: "host" }, ["Traffic on the switch port at each link. In arrives at the switch, Out leaves it." + (hist ? " " + RANGE_NOTES[histRange] + "." : "")]), rangeBar()])];
  defs.forEach((d) => {
    const list = groups[d.key];
    const cards = list.map((u) => {
      const ports = u.ports.join("+");
      const title = d.key === "sw" ? short(u.switch) + " → " + short(u.other) : d.key === "nas" ? short(u.switch) + " → " + short(u.other) : short(u.other) + " internal";
      const chart = uplinkChart(graph, u.switch.id, u.ports, title, "port " + ports + " on " + short(u.switch) + (u.labels.length ? " · " + u.labels.join(", ") : "") + (u.ports.length > 1 ? " · summed" : ""), hist);
      return throughputCard(chart, { axis: true });
    });
    if (d.key === "fw") {
      cards.push(...vpnCards());
    }
    kids.push(el("h3", { class: "uplink-group" }, [d.title]));
    kids.push(cards.length ? el("div", { class: "uplink-grid" }, cards) : el("p", { class: "empty" }, [d.empty]));
  });
  return el("section", { class: "uplink-graphs" }, kids);
}

function renderSwitching(data) {
  const src = data.sources.unifi;
  if (!src.configured || !src.ok) return idlePanel(src, "Switching · UniFi");
  const sw = src.switching || {};
  const rows = sw.rows || group(src, "Switches").rows;
  const board = el("div", { class: "board switch-board" });
  board.append(swStrip(sw, rows));
  // ponytail: hand-picked card order by name, unlisted switches follow; make it a setting if it keeps changing
  const order = ["living-room", "garage", "office", "conservatory"];
  const rank = (n) => { const i = order.findIndex((key) => String(n.name).toLowerCase().includes(key)); return i < 0 ? order.length : i; };
  const nodes = (sw.nodes || []).filter((n) => n && n.kind === "switch").sort((a, b) => rank(a) - rank(b));
  const graph = withLinkHues(withFirewall(withNas(sw, data.sources.unas), data.sources.opnsense));
  if (nodes.length) board.append(el("div", { class: "sw-cards" }, nodes.map((n) => swCard(graph.nodes.find((g) => g.id === n.id) || n, graph))));
  else board.append(fillPanel("Switches", rows, "No UniFi switches reported"));
  if (nodes.length) board.append(uplinkSection(graph));
  if (sw.throughput) {
    const hist = historyFor("switching");
    const ranged = !!(hist && hist.throughput);
    const card = throughputCard(ranged ? hist.throughput : sw.throughput, { wide: true, ranged });
    const note = el("p", { class: "host" }, ["Summed over every switch, from byte counters. Traffic crossing an uplink counts at both ends."]);
    const legend = card.querySelector(".legend");
    if (legend) card.insertBefore(note, legend);
    board.append(el("div", { class: "firewall-throughput" }, [card]));
  }
  board.append(el("section", { class: "panel topology" }, [
    el("div", { class: "panel-head" }, [el("h2", {}, ["Topology"]), el("p", { class: "host" }, ["Uplink edges the controller reported"])]),
    topologySvg(graph),
  ]));
  return board;
}

function closeAp() {
  apDialog.id = "";
  apDialog.query = "";
  apDialog.error = "";
  apDialog.notice = "";
  apDialog.confirm = false;
  apDialog.pending = false;
  apDialog.focus = false;
  redraw();
}

const AP_PHOTO = {
  U7PG2: "https://cdn.ecomm.ui.com/products/28be41e3-da0e-4aae-98ce-5978cc61726c/8cc6250e-6c3b-4da2-8217-ae6422a5e153.png",
  UAL6: "https://cdn.ecomm.ui.com/products/259686b4-ae75-411c-90bc-e4040e38ca56/3dac99a9-6352-44f3-ac8b-ade89c707831.png",
};

function apPanel(rows) {
  const body = el("div", { class: "rows" });
  if (!rows.length) body.append(el("p", { class: "empty" }, ["No access points reported"]));
  for (const row of rows) {
    const block = el("button", { type: "button", class: "ap-block" }, [
      el("div", { class: "meter-top" }, [
        el("span", { class: "nm" }, [row.name]),
        el("span", { class: "state " + (row.tone || "idle") }, [row.state || ""]),
      ]),
    ]);
    if (row.model) block.append(el("p", { class: "host" }, [row.model]));
    if (row.channel) block.append(el("p", { class: "meta" }, [row.channel]));
    if (row.clients) block.append(el("p", { class: "meta" }, [row.clients]));
    if (row.uplink) block.append(el("p", { class: "meta" }, [row.uplink]));
    const photo = AP_PHOTO[String(row.model || "").trim().toUpperCase()];
    if (photo) {
      const img = el("img", { class: "ap-photo", alt: "", src: photo });
      img.addEventListener("error", () => img.remove());
      block.append(img);
    }
    block.addEventListener("click", () => {
      apDialog.id = row.id || "";
      apDialog.query = "";
      apDialog.error = "";
      apDialog.notice = "";
      apDialog.confirm = false;
      apDialog.pending = false;
      redraw();
    });
    body.append(block);
  }
  return el("section", { class: "panel column quiet" }, [
    el("div", { class: "panel-head" }, [el("h2", {}, ["Access points"])]),
    body,
  ]);
}

function apFact(label, value) {
  if (value == null || value === "") return null;
  return el("div", { class: "row" }, [
    el("span", { class: "meta" }, [label]),
    el("span", { class: "nm" }, [String(value)]),
  ]);
}

function apModal(wl) {
  if (!apDialog.id) return null;
  const detail = (wl.details || []).find((item) => item.id === apDialog.id);
  const back = el("div", { class: "ap-back" });
  back.addEventListener("click", (event) => {
    if (event.target === back) closeAp();
  });
  const card = el("div", { class: "ap-card", role: "dialog", "aria-modal": "true" });
  if (!detail) {
    card.append(el("h2", {}, ["Access point"]));
    card.append(el("p", { class: "empty" }, ["This access point is not in the snapshot"]));
    back.append(card);
    return back;
  }
  card.setAttribute("aria-label", detail.name || "Access point");
  card.append(el("div", { class: "meter-top" }, [
    el("h2", {}, [detail.name || "Access point"]),
    el("span", { class: "state " + (detail.tone || "idle") }, [detail.state || ""]),
  ]));
  [["Model", detail.model], ["Firmware", detail.firmware], ["IP", detail.ip], ["MAC", detail.mac], ["Uptime", detail.uptime], ["CPU", detail.cpu], ["Memory", detail.memory]].forEach((pair) => {
    const row = apFact(pair[0], pair[1]);
    if (row) card.append(row);
  });
  (detail.radios || []).forEach((radio) => {
    card.append(el("h3", {}, [radio.band || "Radio"]));
    [["Channel", radio.channel], ["Width", radio.width], ["TX power", radio.tx_power], ["Utilization", radio.utilization], ["Clients", radio.clients]].forEach((pair) => {
      const row = apFact(pair[0], pair[1]);
      if (row) card.append(row);
    });
  });
  const uplink = apFact("Uplink", detail.uplink);
  if (uplink) {
    card.append(el("h3", {}, ["Uplink"]));
    card.append(uplink);
  }
  const clients = detail.clients || [];
  const total = detail.clients_total || clients.length;
  const shown = clients.filter((row) => !apDialog.query || [row.hostname, row.signal].filter(Boolean).join(" ").toLowerCase().includes(apDialog.query.toLowerCase()));
  const head = el("h3", {}, ["Clients"]);
  card.append(head);
  if (total > clients.length) card.append(el("p", { class: "host" }, [clients.length + " of " + total]));
  if (clients.length > 8) {
    const tools = el("div", { class: "ap-tools" }, [
      el("input", { type: "search", value: apDialog.query, placeholder: "Filter clients", "aria-label": "Filter clients", "data-ap-filter": "1" }),
    ]);
    card.append(tools);
    tools.querySelector("input").addEventListener("input", (event) => {
      apDialog.query = event.target.value;
      apDialog.focus = true;
      redraw();
    });
  }
  if (!clients.length) card.append(el("p", { class: "empty" }, ["No clients in the snapshot"]));
  else if (!shown.length) card.append(el("p", { class: "empty" }, ["No matching clients"]));
  else shown.forEach((row) => {
    const line = row.hostname ? apFact(row.hostname, row.signal) : apFact("Signal", row.signal);
    if (line) card.append(line);
    else if (row.hostname) card.append(el("div", { class: "row" }, [el("span", { class: "nm" }, [row.hostname])]));
  });
  card.append(el("h3", {}, ["Restart"]));
  const error = el("p", { class: "error" }, [apDialog.error || apDialog.notice || ""]);
  card.append(error);
  const tools = el("div", { class: "ap-tools" });
  if (!apDialog.confirm) {
    const ask = el("button", { type: "button" }, ["Restart"]);
    ask.disabled = apDialog.pending;
    ask.addEventListener("click", () => {
      apDialog.confirm = true;
      apDialog.error = "";
      apDialog.notice = "";
      redraw();
    });
    tools.append(ask);
  } else {
    tools.append(el("span", { class: "meta" }, ["Restart this access point?"]));
    const go = el("button", { type: "button" }, ["Restart"]);
    go.disabled = apDialog.pending;
    go.addEventListener("click", async () => {
      apDialog.pending = true;
      apDialog.error = "";
      redraw();
      try {
        const response = await fetch("/api/wireless/ap/" + encodeURIComponent(apDialog.id), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ confirm: true }),
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.error || "Could not restart");
        apDialog.notice = "Restart sent";
        apDialog.confirm = false;
      } catch (err) {
        apDialog.error = err.message || "Could not restart";
      } finally {
        apDialog.pending = false;
        redraw();
      }
    });
    const cancel = el("button", { type: "button", class: "ghost" }, ["Cancel"]);
    cancel.addEventListener("click", () => {
      apDialog.confirm = false;
      redraw();
    });
    tools.append(go, cancel);
  }
  card.append(tools);
  back.append(card);
  return back;
}

function experienceColumns(experience) {
  const keys = ["excellent", "good", "fair", "poor"];
  const src = experience || {};
  const length = Math.max(0, ...keys.map((key) => ((src[key] || []).length)));
  if (!length) return [];
  const columns = [];
  for (let i = 0; i < length; i++) {
    const column = {};
    keys.forEach((key) => {
      const value = Number(src[key] && src[key][i]);
      column[key] = Number.isFinite(value) ? value : 0;
    });
    columns.push(column);
  }
  return columns;
}

function experienceChart(columns) {
  const keys = ["excellent", "good", "fair", "poor"];
  const colors = { excellent: "var(--cyan)", good: "var(--ice)", fair: "var(--warn)", poor: "var(--bad)" };
  const names = { excellent: "Excellent", good: "Good", fair: "Fair", poor: "Poor" };
  const w = 640;
  const h = 96;
  const padX = 8;
  const padY = 2;
  const capacity = 30;
  const slot = (w - padX * 2) / capacity;
  const barW = Math.max(3, slot * 0.72);
  const base = h - padY;
  const plotH = h - padY * 2;
  const peak = Math.max(1, ...columns.map((col) => keys.reduce((sum, key) => sum + col[key], 0)));
  const parts = [svg("line", { x1: padX, y1: base, x2: w - padX, y2: base, stroke: "var(--axis)", "stroke-width": 1 })];
  columns.forEach((col, index) => {
    let y = base;
    const x = padX + index * slot + (slot - barW) / 2;
    keys.forEach((key) => {
      if (!col[key]) return;
      const bh = (col[key] / peak) * plotH;
      y -= bh;
      parts.push(svg("rect", {
        x: x.toFixed(1),
        y: y.toFixed(1),
        width: barW.toFixed(1),
        height: Math.max(1.5, bh).toFixed(1),
        fill: colors[key],
      }));
    });
  });
  const latest = columns[columns.length - 1];
  return svg("svg", {
    viewBox: "0 0 " + w + " " + h,
    class: "spark experience-plot",
    preserveAspectRatio: "none",
    role: "img",
    "aria-label": "Network experience, " + keys.map((key) => names[key] + " " + latest[key]).join(", "),
  }, parts);
}

// the chart has 30 slots, so longer ranges are averaged down into 30 columns
function condensed(columns, slots) {
  if (columns.length <= slots) return columns;
  const keys = ["excellent", "good", "fair", "poor"];
  return Array.from({ length: slots }, (_, i) => {
    const part = columns.slice(Math.floor((i * columns.length) / slots), Math.floor(((i + 1) * columns.length) / slots));
    const out = {};
    keys.forEach((key) => { out[key] = Math.round(part.reduce((sum, col) => sum + col[key], 0) / part.length); });
    return out;
  });
}

function experiencePanel(wl) {
  const found = historyFor("experience");
  const ranged = !!(found && found.excellent && found.excellent.length);
  const columns = condensed(experienceColumns(ranged ? found : wl.experience), 30);
  const latest = columns.length ? columns[columns.length - 1] : null;
  const scored = latest ? latest.excellent + latest.good + latest.fair + latest.poor : 0;
  const any = columns.some((col) => col.excellent + col.good + col.fair + col.poor > 0);
  const panel = el("section", { class: "panel experience" }, [
    el("div", { class: "panel-head" }, [
      el("h2", {}, ["Network experience"]),
      el("p", { class: "host" }, [
        scored ? scored + (scored === 1 ? " client with a signal" : " clients with a signal") : "No signal reported",
      ]),
      rangeBar(),
    ]),
  ]);
  if (any) {
    panel.append(experienceChart(columns));
    const key = el("div", { class: "exp-key" });
    [["excellent", "Excellent"], ["good", "Good"], ["fair", "Fair"], ["poor", "Poor"]].forEach((item) => {
      key.append(el("span", { class: item[0] }, [el("b", {}, [String(latest[item[0]])]), item[1]]));
    });
    key.append(el("span", { class: "samples" }, [ranged ? RANGE_NOTES[histRange] : columns.length + (columns.length === 1 ? " sample" : " samples")]));
    panel.append(key);
  }
  return panel;
}

function wlPct(text) {
  const n = parseFloat(String(text == null ? "" : text));
  return Number.isFinite(n) ? n : null;
}

function wlSig(text) {
  const dbm = parseFloat(String(text || ""));
  if (!Number.isFinite(dbm)) return { pct: 0, tone: "idle", dbm: null };
  return { pct: Math.max(4, Math.min(100, ((dbm + 90) / 60) * 100)), tone: dbm >= -60 ? "ok" : dbm >= -70 ? "warn" : "bad", dbm };
}

function wlStrip(wl) {
  const total = typeof wl.aps === "number" ? wl.aps : 0;
  const online = typeof wl.online === "number" ? wl.online : 0;
  const tone = !total ? "idle" : online === total ? "ok" : online ? "warn" : "bad";
  const text = !total ? "No access points" : online === total ? "All access points online" : (total - online) + " of " + total + " access points down";
  const kids = [el("span", { class: "nd-pulse " + tone }, [el("i", { class: "ov-dot " + tone }), text])];
  kids.push(el("span", { class: "nd-stat" }, ["Access points", el("b", {}, [online + "/" + total])]));
  if (wl.clients != null) kids.push(el("span", { class: "nd-stat" }, ["Clients", el("b", {}, [String(wl.clients)])]));
  const latest = experienceLatest(wl.experience);
  if (latest) {
    const sum = latest.excellent + latest.good + latest.fair + latest.poor;
    if (sum) kids.push(el("span", { class: "nd-stat" }, ["Good or better", el("b", {}, [Math.round(((latest.excellent + latest.good) / sum) * 100) + "%"])]));
  }
  return el("div", { class: "nd-strip" }, kids);
}

function wlCard(row, detail, totalClients) {
  const d = detail || {};
  const radios = Array.isArray(d.radios) ? d.radios : [];
  const clients = Array.isArray(d.clients) ? d.clients : [];
  const n = clients.length || Number(String(row.clients || "").replace(/\D/g, "")) || 0;
  const gauge = ndGauge("Clients", String(n), totalClients ? (n / totalClients) * 100 : null);
  gauge.classList.remove("warn", "bad", "idle");
  gauge.classList.add(row.tone === "ok" ? "ok" : row.tone || "idle");
  const meters = [ovMeter("CPU", wlPct(d.cpu), d.cpu), ovMeter("MEM", wlPct(d.memory), d.memory)].filter(Boolean);
  const tiles = [
    ndTile("Uptime", d.uptime || "–", d.firmware ? "fw " + d.firmware : ""),
    ndTile("Uplink", (/port\s+(\d+)/i.exec(row.uplink || "") || [])[0] || (row.uplink ? "Mesh" : "–"), (/→\s*(.+?)(?:\s+port|$)/.exec(row.uplink || "") || [])[1] || ""),
  ];
  const radioRows = radios.map((r) => {
    const u = wlPct(r.utilization);
    return el("div", { class: "wl-radio" }, [
      el("b", {}, [r.band || "–"]),
      el("span", { class: "wl-ch" }, ["ch " + (r.channel || "–") + (r.width ? " · " + r.width : "")]),
      el("span", { class: "ov-m-track" }, [el("i", { style: "width:" + Math.max(2, u || 0) + "%" })]),
      el("span", { class: "wl-u", title: "Channel utilization" }, [r.utilization || "–"]),
      el("span", { class: "wl-n", title: "Clients on this radio" }, [String(r.clients == null ? "–" : r.clients)]),
    ]);
  });
  const sig = el("div", { class: "wl-sig", role: "img", "aria-label": "Client signal strength" }, clients.map((c) => {
    const q = wlSig(c.signal);
    return el("i", { class: q.tone, style: "height:" + q.pct + "%", title: (c.hostname || "client") + " " + (c.signal || "") });
  }));
  const card = el("button", { type: "button", class: "panel node wl-card" + (row.tone === "bad" ? " caution" : "") }, [
    el("div", { class: "nd-top" }, [
      el("div", {}, [el("h2", {}, [row.model || "Access point"]), el("p", { class: "node-name" }, [row.name])]),
      el("span", { class: "nd-role " + (row.tone || "idle") }, [el("i", { class: "ov-dot " + (row.tone || "idle") }), row.state || "–"]),
    ]),
    el("div", { class: "nd-body" }, [el("div", { class: "nd-gauges" }, [gauge]), el("div", { class: "nd-tiles" }, tiles)]),
    meters.length ? el("div", { class: "ov-meters wl-meters" }, meters) : "",
    radioRows.length ? el("div", { class: "wl-radios" }, radioRows) : el("p", { class: "meta" }, [row.channel || ""]),
    clients.length ? el("div", { class: "wl-sigwrap" }, [el("span", { class: "nd-gl" }, ["Client signal"]), sig]) : "",
  ]);
  card.addEventListener("click", () => {
    apDialog.id = row.id || "";
    apDialog.query = "";
    apDialog.error = "";
    apDialog.notice = "";
    apDialog.confirm = false;
    apDialog.pending = false;
    redraw();
  });
  return card;
}

function wlClients(wl) {
  const rows = wl.client_rows || [];
  if (!rows.length) return null;
  const total = wl.client_total || rows.length;
  const head = el("div", { class: "panel-head" }, [el("h2", {}, ["Clients"])]);
  head.append(el("p", { class: "host" }, [total > rows.length ? rows.length + " of " + total + " · by name" : rows.length + " clients"]));
  const grid = el("div", { class: "wl-clients" }, rows.map((r) => {
    const q = wlSig(r.signal);
    return el("div", { class: "wl-client " + q.tone }, [
      el("div", { class: "wl-cn" }, [el("span", { class: "nm", title: r.name }, [r.name]), el("small", {}, [r.meta || ""])]),
      wl.show_signal ? el("div", { class: "wl-cs" }, [el("span", { class: "ov-m-track" }, [el("i", { style: "width:" + q.pct + "%" })]), el("b", {}, [q.dbm == null ? "–" : q.dbm + " dBm"])]) : "",
    ]);
  }));
  return el("section", { class: "panel" }, [head, grid]);
}

function renderWireless(data) {
  const src = data.sources.unifi;
  if (!src.configured || !src.ok) return idlePanel(src, "Wireless · UniFi");
  const wl = src.wireless || {};
  const board = el("div", { class: "board wireless-board" });
  board.append(wlStrip(wl));
  const rows = wl.rows || [];
  const byId = new Map((wl.details || []).map((d) => [d.id, d]));
  const total = typeof wl.clients === "number" ? wl.clients : 0;
  const exp = experiencePanel(wl);
  if (rows.length) {
    const cards = rows.map((r) => wlCard(r, byId.get(r.id), total));
    if (rows.length % 3 === 2) cards.push(exp);
    board.append(el("div", { class: "wl-cards" }, cards));
    if (rows.length % 3 !== 2) board.append(exp);
  } else board.append(apPanel(rows), exp);
  const list = wlClients(wl);
  if (list) board.append(list);
  const modal = apModal(wl);
  if (modal) board.append(modal);
  return board;
}

const DNS_TABS = [
  ["records", "Records"],
  ["reservations", "Reservations"],
  ["ranges", "Ranges"],
  ["forwards", "Forwards"],
  ["leases", "Leases"],
];
const DNS_KIND = { records: "record", reservations: "reservation", ranges: "range", forwards: "forward" };
const DNS_FIELDS = {
  records: [["host", "Hostname"], ["domain", "Domain"], ["ip", "IP"], ["descr", "Description"]],
  reservations: [["host", "Hostname"], ["domain", "Domain"], ["ip", "IP"], ["hwaddr", "MAC"], ["descr", "Description"]],
  ranges: [["interface", "Interface"], ["start_addr", "Start"], ["end_addr", "End"], ["subnet_mask", "Mask"], ["description", "Description"]],
  forwards: [["domain", "Domain"], ["ip", "Server"], ["descr", "Description"]],
};
const dnsView = { section: "records", query: "", limit: 20, form: null, error: "" };

function dnsText(section, row) {
  if (section === "records" || section === "reservations") {
    const name = [row.host, row.domain].filter(Boolean).join(".") || row.descr || "Host";
    const meta = [row.ip, section === "reservations" ? row.hwaddr : ""].filter(Boolean).join(" · ");
    return [name, meta];
  }
  if (section === "ranges") {
    return [row.label || row.interface || "Range", [row.start_addr, row.end_addr].filter(Boolean).join(" – ")];
  }
  if (section === "forwards") return [row.domain || "Domain", row.ip || ""];
  const name = row.hostname || row.address || "Lease";
  return [name, [row.address && row.address !== name ? row.address : "", row.hwaddr, row.where].filter(Boolean).join(" · ")];
}

function dnsHay(section, row) {
  return dnsText(section, row).join(" ").toLowerCase();
}

function dnsManager(src) {
  const counts = src.counts || {};
  const board = el("div", { class: "board" });
  const tabs = el("div", { class: "dns-tabs" });
  DNS_TABS.forEach((item) => {
    const button = el("button", { type: "button", class: item[0] === dnsView.section ? "on" : "" }, [item[1], el("b", {}, [String(counts[item[0]] == null ? 0 : counts[item[0]])])]);
    button.addEventListener("click", () => {
      dnsView.section = item[0];
      dnsView.limit = 20;
      dnsView.form = null;
      dnsView.error = "";
      redraw();
    });
    tabs.append(button);
  });
  board.append(tabs);
  const section = dnsView.section;
  const kind = DNS_KIND[section];
  const rows = ((src.sections || {})[section] || []).filter((row) => !dnsView.query || dnsHay(section, row).includes(dnsView.query.toLowerCase()));
  const panel = el("section", { class: "panel dns-list" });
  const tools = el("div", { class: "dns-tools" }, [
    el("input", { type: "search", value: dnsView.query, placeholder: "Filter", "aria-label": "Filter " + section, "data-dns-filter": "1" }),
  ]);
  if (kind) {
    const add = el("button", { type: "button" }, ["Add"]);
    add.addEventListener("click", () => {
      dnsView.form = { section, row: {} };
      dnsView.error = "";
      redraw();
    });
    tools.append(add);
  }
  panel.append(tools);
  tools.querySelector("input").addEventListener("input", (event) => {
    dnsView.query = event.target.value;
    dnsView.limit = 20;
    redraw();
    const field = page.querySelector("[data-dns-filter]");
    if (field) {
      field.focus();
      const end = field.value.length;
      field.setSelectionRange(end, end);
    }
  });
  if (dnsView.form && dnsView.form.section === section && kind) {
    const draft = dnsView.form.row || {};
    const form = el("form", { class: "dns-form" });
    DNS_FIELDS[section].forEach((spec) => {
      const input = el("input", { name: spec[0], value: draft[spec[0]] || "" });
      input.addEventListener("input", () => { draft[spec[0]] = input.value; });
      form.append(el("label", {}, [spec[1], input]));
    });
    const error = el("p", { class: "error" }, [dnsView.error || ""]);
    form.append(error);
    const save = el("button", { type: "submit" }, [draft.uuid ? "Save" : "Add"]);
    const cancel = el("button", { type: "button", class: "ghost" }, ["Cancel"]);
    cancel.addEventListener("click", () => {
      dnsView.form = null;
      dnsView.error = "";
      redraw();
    });
    form.append(el("div", { class: "dns-tools" }, [save, cancel]));
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const body = Object.assign({}, draft);
      DNS_FIELDS[section].forEach((spec) => {
        const input = form.querySelector('[name="' + spec[0] + '"]');
        body[spec[0]] = input ? input.value.trim() : "";
      });
      try {
        await commitDns(kind, draft.uuid || "", body, "POST");
        dnsView.form = null;
        dnsView.error = "";
        await load();
      } catch (err) {
        dnsView.error = err.message || "Could not save";
        error.textContent = dnsView.error;
      }
    });
    panel.append(form);
  }
  const shown = rows.slice(0, dnsView.limit);
  if (!shown.length) panel.append(el("p", { class: "empty" }, [dnsView.query ? "Nothing matches" : "Nothing here"]));
  shown.forEach((row) => {
    const text = dnsText(section, row);
    const actions = el("div", { class: "dns-tools" });
    if (kind && row.uuid) {
      const edit = el("button", { type: "button", class: "ghost" }, ["Edit"]);
      edit.addEventListener("click", () => {
        dnsView.form = { section, row: Object.assign({}, row) };
        dnsView.error = "";
        redraw();
      });
      const remove = el("button", { type: "button", class: "ghost" }, ["Delete"]);
      remove.addEventListener("click", async () => {
        const label = text[0] || "this row";
        if (!window.confirm("Delete " + label + "?")) return;
        try {
          await commitDns(kind, row.uuid, {}, "DELETE");
          await load();
        } catch (err) {
          dnsView.error = err.message || "Could not delete";
          redraw();
        }
      });
      actions.append(edit, remove);
    }
    if (section === "leases" && row.hwaddr && row.address) {
      const reserve = el("button", { type: "button" }, ["Reserve"]);
      reserve.addEventListener("click", () => {
        const host = String(row.hostname || "");
        const dot = host.indexOf(".");
        dnsView.section = "reservations";
        dnsView.form = {
          section: "reservations",
          row: {
            host: dot < 0 ? host : host.slice(0, dot),
            domain: dot < 0 ? "" : host.slice(dot + 1),
            ip: row.address,
            hwaddr: row.hwaddr,
          },
        };
        dnsView.error = "";
        redraw();
      });
      actions.append(reserve);
    }
    panel.append(el("div", { class: "row" }, [
      el("div", {}, [el("div", { class: "nm" }, [text[0]]), text[1] ? el("div", { class: "meta" }, [text[1]]) : ""]),
      actions,
    ]));
  });
  if (rows.length > shown.length) {
    const more = el("button", { type: "button", class: "ghost" }, ["Show more"]);
    more.addEventListener("click", () => {
      dnsView.limit += 20;
      redraw();
    });
    panel.append(more);
  }
  board.append(panel);
  if (src.warning) board.append(el("p", { class: "warning" }, [src.warning]));
  return board;
}

async function commitDns(kind, uuid, body, method) {
  const response = await fetch("/api/dns/" + kind + (uuid ? "/" + encodeURIComponent(uuid) : ""), {
    method,
    headers: method === "DELETE" ? {} : { "Content-Type": "application/json" },
    body: method === "DELETE" ? undefined : JSON.stringify(body),
  });
  let payload = {};
  try { payload = await response.json(); } catch (err) { payload = {}; }
  if (!response.ok) throw new Error(payload.error || "Could not save");
  return payload;
}

const piholeView = { allow: "", deny: "", records: "", limit: { allow: 20, deny: 20, records: 20 }, form: null, error: "" };

function snapshotWhen(stamp) {
  if (!stamp) return "";
  const when = new Date(stamp);
  if (Number.isNaN(when.getTime())) return "";
  return when.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

async function commitPihole(path, method, body) {
  const response = await fetch(path, {
    method,
    headers: method === "DELETE" ? {} : { "Content-Type": "application/json" },
    body: method === "DELETE" ? undefined : JSON.stringify(body || {}),
  });
  let payload = {};
  try { payload = await response.json(); } catch (err) { payload = {}; }
  if (!response.ok) throw new Error(payload.error || "Could not save");
  return payload;
}

function piholeDomains(src, kind, title) {
  const panel = el("section", { class: "panel" });
  panel.append(el("h2", {}, [title]));
  const query = piholeView[kind] || "";
  const rows = (src[kind] || []).filter((domain) => !query || String(domain).toLowerCase().indexOf(query.toLowerCase()) >= 0);
  const input = el("input", { type: "search", value: query, placeholder: "Filter", "aria-label": "Filter " + title, "data-pihole-filter": kind });
  input.addEventListener("input", () => {
    piholeView[kind] = input.value;
    piholeView.limit[kind] = 20;
    redraw();
    const field = page.querySelector('[data-pihole-filter="' + kind + '"]');
    if (field) {
      field.focus();
      field.setSelectionRange(field.value.length, field.value.length);
    }
  });
  const add = el("button", { type: "button" }, ["Add"]);
  add.addEventListener("click", () => {
    piholeView.form = { kind, row: {} };
    piholeView.error = "";
    redraw();
  });
  panel.append(el("div", { class: "dns-tools" }, [input, add]));
  if (piholeView.form && piholeView.form.kind === kind) {
    const form = el("form", { class: "dns-form" });
    const field = el("input", { name: "domain", value: "", placeholder: "example.com" });
    const error = el("p", { class: "error" }, [piholeView.error || ""]);
    const save = el("button", { type: "submit" }, ["Add"]);
    const cancel = el("button", { type: "button", class: "ghost" }, ["Cancel"]);
    cancel.addEventListener("click", () => {
      piholeView.form = null;
      piholeView.error = "";
      redraw();
    });
    form.append(el("label", {}, ["Domain", field]), error, el("div", { class: "dns-tools" }, [save, cancel]));
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const domain = field.value.trim();
      try {
        await commitPihole("/api/pihole/" + kind, "POST", { domain });
        const list = src[kind] || (src[kind] = []);
        if (list.indexOf(domain) < 0) list.push(domain);
        piholeView.form = null;
        piholeView.error = "";
        redraw();
      } catch (err) {
        piholeView.error = err.message || "Could not save";
        error.textContent = piholeView.error;
      }
    });
    panel.append(form);
  }
  const shown = rows.slice(0, piholeView.limit[kind] || 20);
  if (!shown.length) panel.append(el("p", { class: "empty" }, [query ? "Nothing matches" : "Nothing here"]));
  shown.forEach((domain) => {
    const remove = el("button", { type: "button", class: "ghost" }, ["Delete"]);
    remove.addEventListener("click", async () => {
      if (!window.confirm("Delete " + domain + "?")) return;
      try {
        await commitPihole("/api/pihole/" + kind + "/" + encodeURIComponent(domain), "DELETE");
        src[kind] = (src[kind] || []).filter((item) => item !== domain);
        piholeView.error = "";
        redraw();
      } catch (err) {
        piholeView.error = err.message || "Could not delete";
        redraw();
      }
    });
    panel.append(el("div", { class: "row" }, [el("div", { class: "nm" }, [domain]), remove]));
  });
  if (rows.length > shown.length) {
    const more = el("button", { type: "button", class: "ghost" }, ["Show more"]);
    more.addEventListener("click", () => {
      piholeView.limit[kind] += 20;
      redraw();
    });
    panel.append(more);
  }
  return panel;
}

function piholeRecords(src) {
  const panel = el("section", { class: "panel" });
  panel.append(el("h2", {}, ["Local DNS"]));
  const query = piholeView.records || "";
  const rows = (src.records || []).filter((row) => !query || (row.host + " " + row.ip).toLowerCase().indexOf(query.toLowerCase()) >= 0);
  const input = el("input", { type: "search", value: query, placeholder: "Filter", "aria-label": "Filter local DNS", "data-pihole-filter": "records" });
  input.addEventListener("input", () => {
    piholeView.records = input.value;
    piholeView.limit.records = 20;
    redraw();
    const field = page.querySelector('[data-pihole-filter="records"]');
    if (field) {
      field.focus();
      field.setSelectionRange(field.value.length, field.value.length);
    }
  });
  const add = el("button", { type: "button" }, ["Add"]);
  add.addEventListener("click", () => {
    piholeView.form = { kind: "records", row: {} };
    piholeView.error = "";
    redraw();
  });
  panel.append(el("div", { class: "dns-tools" }, [input, add]));
  if (piholeView.form && piholeView.form.kind === "records") {
    const draft = piholeView.form.row || {};
    const form = el("form", { class: "dns-form" });
    const host = el("input", { name: "host", value: draft.host || "" });
    const ip = el("input", { name: "ip", value: draft.ip || "" });
    const error = el("p", { class: "error" }, [piholeView.error || ""]);
    const save = el("button", { type: "submit" }, [draft.host ? "Save" : "Add"]);
    const cancel = el("button", { type: "button", class: "ghost" }, ["Cancel"]);
    cancel.addEventListener("click", () => {
      piholeView.form = null;
      piholeView.error = "";
      redraw();
    });
    form.append(el("label", {}, ["Hostname", host]), el("label", {}, ["IP", ip]), error, el("div", { class: "dns-tools" }, [save, cancel]));
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const body = {
        host: host.value.trim(),
        ip: ip.value.trim(),
        previous_host: draft.previous_host || "",
        previous_ip: draft.previous_ip || "",
      };
      try {
        await commitPihole("/api/pihole/record", "POST", body);
        let records = (src.records || []).filter((item) => item.host !== (draft.previous_host || body.host) || item.ip !== (draft.previous_ip || body.ip));
        if (draft.previous_host) records = records.filter((item) => item.host !== draft.previous_host || item.ip !== draft.previous_ip);
        if (!records.some((item) => item.host === body.host && item.ip === body.ip)) records.push({ host: body.host, ip: body.ip });
        src.records = records;
        piholeView.form = null;
        piholeView.error = "";
        redraw();
      } catch (err) {
        piholeView.error = err.message || "Could not save";
        error.textContent = piholeView.error;
      }
    });
    panel.append(form);
  }
  const shown = rows.slice(0, piholeView.limit.records || 20);
  if (!shown.length) panel.append(el("p", { class: "empty" }, [query ? "Nothing matches" : "Nothing here"]));
  shown.forEach((row) => {
    const actions = el("div", { class: "dns-tools" });
    const edit = el("button", { type: "button", class: "ghost" }, ["Edit"]);
    edit.addEventListener("click", () => {
      piholeView.form = { kind: "records", row: { host: row.host, ip: row.ip, previous_host: row.host, previous_ip: row.ip } };
      piholeView.error = "";
      redraw();
    });
    const remove = el("button", { type: "button", class: "ghost" }, ["Delete"]);
    remove.addEventListener("click", async () => {
      if (!window.confirm("Delete " + row.host + "?")) return;
      try {
        await commitPihole("/api/pihole/record/" + encodeURIComponent(row.ip) + "/" + encodeURIComponent(row.host), "DELETE");
        src.records = (src.records || []).filter((item) => item.host !== row.host || item.ip !== row.ip);
        piholeView.error = "";
        redraw();
      } catch (err) {
        piholeView.error = err.message || "Could not delete";
        redraw();
      }
    });
    actions.append(edit, remove);
    panel.append(el("div", { class: "row" }, [
      el("div", {}, [el("div", { class: "nm" }, [row.host]), el("div", { class: "meta" }, [row.ip])]),
      actions,
    ]));
  });
  if (rows.length > shown.length) {
    const more = el("button", { type: "button", class: "ghost" }, ["Show more"]);
    more.addEventListener("click", () => {
      piholeView.limit.records += 20;
      redraw();
    });
    panel.append(more);
  }
  return panel;
}

function piholeSection(src) {
  src = src || {};
  if (!src.configured) {
    return el("section", { class: "panel quiet" }, [
      el("h2", {}, ["Pi-hole"]),
      el("p", { class: "empty" }, [src.hint || "Pi-hole is not configured."]),
    ]);
  }
  if (!src.ok) {
    const panel = el("section", { class: "panel" }, [
      el("h2", {}, ["Pi-hole"]),
      el("p", { class: "state " + (src.tone || "bad") }, [src.status_label || "Unreachable"]),
    ]);
    if (src.host) panel.append(el("p", { class: "host" }, [src.host]));
    if (src.hint) panel.append(el("p", { class: src.hint.indexOf("refused") >= 0 ? "error" : "hint" }, [src.hint]));
    return panel;
  }
  const wrap = el("div", { class: "dns-three" });
  if (piholeView.error && !piholeView.form) wrap.append(el("p", { class: "error wide" }, [piholeView.error]));
  wrap.append(piholeDomains(src, "allow", "Allow"), piholeDomains(src, "deny", "Deny"));
  if (src.local_dns) wrap.append(piholeRecords(src));
  else wrap.append(el("p", { class: "empty" }, ["This Pi-hole has no local DNS API."]));
  return wrap;
}

function dnsStrip(dns, pi) {
  const counts = dns.counts || {};
  const dnsUp = dns.configured && dns.ok;
  const piUp = pi.configured && pi.ok;
  const bad = (dns.configured && !dns.ok) || (pi.configured && !pi.ok);
  const tone = bad ? "warn" : dnsUp || piUp ? "ok" : "idle";
  const text = bad ? (pi.configured && !pi.ok ? "Pi-hole unreachable" : "Dnsmasq unreachable") : dnsUp || piUp ? "DNS & DHCP healthy" : "Nothing connected";
  const kids = [el("span", { class: "nd-pulse " + tone }, [el("i", { class: "ov-dot " + tone }), text])];
  if (dnsUp) {
    kids.push(el("span", { class: "nd-stat" }, ["Leases", el("b", {}, [String(counts.leases == null ? 0 : counts.leases)])]));
    kids.push(el("span", { class: "nd-stat" }, ["Records", el("b", {}, [String(counts.records == null ? 0 : counts.records)])]));
    kids.push(el("span", { class: "nd-stat" }, ["Reservations", el("b", {}, [String(counts.reservations == null ? 0 : counts.reservations)])]));
  }
  if (piUp && pi.percent != null) kids.push(el("span", { class: "nd-stat" }, ["Blocked today", el("b", { class: "sw-rate" }, [percentText(Number(pi.percent))])]));
  return el("div", { class: "nd-strip" }, kids);
}

function dnsHeroDhcp(dns) {
  const counts = dns.counts || {};
  const leases = (dns.sections && dns.sections.leases) || [];
  const reserved = leases.filter((l) => l.reserved).length;
  const gauge = ndGauge("Reserved", reserved + "/" + leases.length, leases.length ? (reserved / leases.length) * 100 : null);
  gauge.classList.remove("warn", "bad", "idle");
  gauge.classList.add("ok");
  const by = new Map();
  leases.forEach((l) => by.set(l.where || "other", (by.get(l.where || "other") || 0) + 1));
  const nets = Array.from(by.entries()).sort((x, y) => y[1] - x[1]).slice(0, 7);
  const peak = Math.max(1, ...nets.map((n) => n[1]));
  const rows = nets.map(([name, n]) => el("div", { class: "ov-meter ok dns-net" }, [
    el("span", { class: "ov-m-label", title: name }, [name]),
    el("span", { class: "ov-m-track" }, [el("i", { style: "width:" + ((n / peak) * 100).toFixed(1) + "%" })]),
    el("span", { class: "ov-m-val" }, [String(n)]),
  ]));
  return el("article", { class: "panel node dns-card" }, [
    el("div", { class: "nd-top" }, [
      el("div", {}, [el("h2", {}, ["DHCP and local DNS"]), el("p", { class: "node-name" }, ["Dnsmasq"]), el("p", { class: "host" }, [dns.host || ""])]),
      el("span", { class: "nd-role ok" }, [el("i", { class: "ov-dot ok" }), "Serving"]),
    ]),
    el("div", { class: "nd-body" }, [el("div", { class: "nd-gauges" }, [gauge]), el("div", { class: "nd-tiles" }, [
      ndTile("Leases", String(counts.leases == null ? leases.length : counts.leases), "active now"),
      ndTile("Host records", String(counts.records == null ? 0 : counts.records), "local names"),
      ndTile("Ranges", String(counts.ranges == null ? 0 : counts.ranges), "pools"),
      ndTile("Forwards", String(counts.forwards == null ? 0 : counts.forwards), "domain overrides"),
    ])]),
    nets.length ? el("div", { class: "dns-nets" }, [el("span", { class: "nd-gl" }, ["Leases by network"]), ...rows]) : "",
  ]);
}

function dnsHeroPihole(pi) {
  if (!pi.configured) {
    return el("article", { class: "panel node dns-card" }, [el("div", { class: "nd-top" }, [el("div", {}, [el("h2", {}, ["Ad blocking"]), el("p", { class: "node-name" }, ["Pi-hole"])]), el("span", { class: "nd-role idle" }, [el("i", { class: "ov-dot idle" }), "Not set"])]), el("p", { class: "empty" }, [pi.hint || "Pi-hole is not configured."])]);
  }
  if (!pi.ok) {
    return el("article", { class: "panel node caution dns-card" }, [
      el("div", { class: "nd-top" }, [el("div", {}, [el("h2", {}, ["Ad blocking"]), el("p", { class: "node-name" }, ["Pi-hole"]), el("p", { class: "host" }, [pi.host || ""])]), el("span", { class: "nd-role bad" }, [el("i", { class: "ov-dot bad" }), pi.status_label || "Unreachable"])]),
      pi.hint ? el("p", { class: pi.hint.indexOf("refused") >= 0 ? "error" : "hint" }, [pi.hint]) : "",
    ]);
  }
  const pct = pi.percent == null ? null : Number(pi.percent);
  const gauge = ndGauge("Blocked", pct == null ? "–" : percentText(pct), pct);
  gauge.classList.remove("warn", "bad", "idle");
  gauge.classList.add("ok");
  const num = (v) => (v == null || !Number.isFinite(Number(v)) ? "–" : Number(v).toLocaleString());
  const blocking = pi.blocking;
  const role = el("span", { class: "nd-role " + (blocking ? "ok" : "warn") }, [el("i", { class: "ov-dot " + (blocking ? "ok" : "warn") }), blocking == null ? "–" : blocking ? "Blocking" : "Paused"]);
  const actions = [];
  if (blocking != null) {
    const button = el("button", { type: "button" }, [blocking ? "Turn blocking off" : "Turn blocking on"]);
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        await commitPihole("/api/pihole/blocking", "POST", { blocking: !blocking });
        pi.blocking = !blocking;
        pi.status_label = pi.blocking ? "On" : "Off";
        piholeView.error = "";
      } catch (err) {
        piholeView.error = err.message || "Could not save";
      }
      redraw();
    });
    actions.push(button);
  }
  const when = snapshotWhen(pi.taken);
  const chips = [ovChip("Allow", (pi.allow || []).length), ovChip("Deny", (pi.deny || []).length), ovChip("Local DNS", (pi.records || []).length), pi.api ? ovChip("API", pi.api) : null].filter(Boolean);
  return el("article", { class: "panel node dns-card" }, [
    el("div", { class: "nd-top" }, [el("div", {}, [el("h2", {}, ["Ad blocking"]), el("p", { class: "node-name" }, ["Pi-hole"]), el("p", { class: "host" }, [[pi.host, when ? "snapshot " + when : ""].filter(Boolean).join(" · ")])]), role]),
    el("div", { class: "nd-body" }, [el("div", { class: "nd-gauges" }, [gauge]), el("div", { class: "nd-tiles" }, [ndTile("Queries", num(pi.queries), "total"), ndTile("Blocked", num(pi.blocked), "total")])]),
    el("div", { class: "ov-chips dns-chips" }, chips),
    actions.length ? el("div", { class: "ad-actions" }, actions) : "",
    piholeView.error && !piholeView.form ? el("p", { class: "error" }, [piholeView.error]) : "",
  ]);
}

function renderDns(data) {
  const board = el("div", { class: "board dns-board" });
  const src = (data.sources && data.sources.dns) || {};
  const pi = (data.sources && data.sources.pihole) || {};
  const quiet = !src.configured || src.headline === "Off" || ["Not enabled", "Not installed", "Not set", "No permission", "Not reported"].includes(src.status_label);
  const managed = !(quiet || !src.ok || !src.manage);
  board.append(dnsStrip(src, pi));
  board.append(el("div", { class: "dns-hero" }, [managed ? dnsHeroDhcp(src) : idlePanel(src, "DNS & DHCP · Dnsmasq"), dnsHeroPihole(pi)]));
  if (managed) board.append(dnsManager(src));
  board.append(piholeSection(pi));
  return board;
}

function reportedBays(src) {
  const found = new Map();
  for (const bay of src.bays || []) {
    const slot = Number(bay && bay.slot);
    if (slot >= 1 && slot <= 7 && !found.has(slot)) found.set(slot, bay);
  }
  if (found.size) return found;
  const rows = group(src, "Disks").rows || [];
  rows.forEach((row, index) => {
    const match = /bay\s*(\d+)/i.exec(String(row.name || ""));
    const slot = match ? Number(match[1]) : index + 1;
    if (slot < 1 || slot > 7 || found.has(slot)) return;
    const meta = String(row.meta || "");
    const tempMatch = meta.match(/(\d+(?:\.\d+)?)°/);
    const model = meta.replace(/\s*·\s*\d+(?:\.\d+)?°\s*$/, "").trim();
    found.set(slot, {
      slot,
      model,
      temp: tempMatch ? tempMatch[1] + "°" : "",
      state: row.state || "",
      tone: row.tone || "idle",
    });
  });
  return found;
}

function bayPaint(tone) {
  if (tone === "ok") return { fill: "var(--bay-ok)", stroke: "var(--good)", glow: "bay-ok", ink: "var(--good-ink)", num: "var(--good-num)" };
  if (tone === "warn") return { fill: "var(--bay-warn)", stroke: "var(--warn)", glow: "bay-warn", ink: "var(--warn-ink)", num: "var(--warn)" };
  if (tone === "bad") return { fill: "var(--bay-bad)", stroke: "var(--bad)", glow: "bay-bad", ink: "var(--bad-ink)", num: "var(--bad)" };
  return { fill: "var(--bay-empty)", stroke: "var(--bay-empty-edge)", glow: "", ink: "var(--bay-empty-ink)", num: "var(--bay-empty-ink)" };
}

function bayLines(bay) {
  if (!bay) return [];
  const lines = [];
  const temp = String(bay.temp || "").trim();
  const model = String(bay.model || "").replace(/\s+/g, " ").trim();
  if (temp) lines.push(temp);
  if (model && model.length <= 12) lines.push(model);
  return lines;
}

function drawBay(nodes, slot, x, y, bw, bh, bay) {
  const paint = bayPaint(bay ? bay.tone : "");
  if (paint.glow) {
    nodes.push(svg("rect", {
      x: x - 1, y: y - 1, width: bw + 2, height: bh + 2, rx: 4,
      fill: "none", stroke: paint.stroke, "stroke-width": 4, "stroke-opacity": 0.35,
      filter: "url(#" + paint.glow + ")",
    }));
  }
  nodes.push(svg("rect", {
    x, y, width: bw, height: bh, rx: 3,
    fill: paint.fill, stroke: paint.stroke, "stroke-width": bay ? 1.4 : 1,
  }));
  nodes.push(svg("text", {
    x: x + 7, y: y + 13,
    fill: paint.num, "font-size": 11, "font-family": "ui-monospace, SF Mono, Menlo, monospace",
  }, [String(slot)]));
  const lines = bayLines(bay).filter((line, index) => index === 0 || line.length <= 8);
  lines.forEach((line, index) => {
    nodes.push(svg("text", {
      x: x + bw / 2, y: y + 28 + index * 12,
      fill: paint.ink, "text-anchor": "middle", "font-size": 11,
      "font-family": "ui-monospace, SF Mono, Menlo, monospace",
    }, [line]));
  });
}

function portPaint(up) {
  return bayPaint(up ? "ok" : "");
}

function portGlow(nodes, paint, x, y, w, h) {
  if (!paint.glow) return;
  nodes.push(svg("rect", {
    x: x - 1, y: y - 1, width: w + 2, height: h + 2, rx: 2,
    fill: "none", stroke: paint.stroke, "stroke-width": 3.2, "stroke-opacity": 0.45,
    filter: "url(#" + paint.glow + ")",
  }));
}

function drawRj45(nodes, x, y, w, h, port) {
  const up = !!(port && port.up);
  const paint = portPaint(up);
  const ink = up ? paint.stroke : paint.num;
  portGlow(nodes, paint, x, y, w, h);
  nodes.push(svg("rect", {
    x, y: y + 2.2, width: w, height: h - 2.2, rx: 1.2,
    fill: paint.fill, stroke: paint.stroke, "stroke-width": 1.3,
  }));
  nodes.push(svg("rect", {
    x: x + w / 2 - 3, y, width: 6, height: 3.4, rx: 0.6,
    fill: paint.fill, stroke: ink, "stroke-width": 0.9,
  }));
  nodes.push(svg("rect", {
    x: x + 2.2, y: y + 5, width: w - 4.4, height: h - 7.6,
    fill: up ? "var(--cavity-up)" : "var(--cavity-down)",
  }));
  const pins = 6;
  const span = w - 7;
  for (let i = 0; i < pins; i++) {
    nodes.push(svg("rect", {
      x: x + 3.4 + (span / pins) * i,
      y: y + h - 4.8,
      width: 0.7,
      height: 2.3,
      fill: ink,
    }));
  }
}

function drawSfp(nodes, x, y, w, h, port) {
  const up = !!(port && port.up);
  const paint = portPaint(up);
  const ink = up ? paint.stroke : paint.num;
  portGlow(nodes, paint, x, y, w, h);
  nodes.push(svg("rect", {
    x, y, width: w, height: h, rx: 0.5,
    fill: paint.fill, stroke: paint.stroke, "stroke-width": 1.3,
  }));
  nodes.push(svg("rect", {
    x: x + 2.6, y: y + 2.3, width: w - 5.2, height: h - 4.6,
    fill: up ? "var(--cavity-up)" : "var(--cavity-down)",
  }));
  nodes.push(svg("rect", { x: x + 2.6, y: y + 2.3, width: 1.3, height: h - 4.6, fill: ink }));
  nodes.push(svg("rect", { x: x + w - 3.9, y: y + 2.3, width: 1.3, height: h - 4.6, fill: ink }));
  nodes.push(svg("rect", { x: x + 2.6, y: y + h - 3.4, width: w - 5.2, height: 1.2, fill: ink }));
}

function drawNamedPort(nodes, x, y, w, h, port) {
  const up = !!(port && port.up);
  const paint = portPaint(up);
  portGlow(nodes, paint, x, y, w, h);
  nodes.push(svg("rect", {
    x, y, width: w, height: h, rx: 1.4,
    fill: paint.fill, stroke: paint.stroke, "stroke-width": 1.3,
  }));
  const label = String((port && (port.name || port.kind)) || "port");
  nodes.push(svg("text", {
    x: x + w / 2, y: y + h / 2 + 3,
    fill: paint.ink, "text-anchor": "middle", "font-size": 7,
    "font-family": "ui-monospace, SF Mono, Menlo, monospace",
  }, [label.length > 7 ? label.slice(0, 6) + "…" : label]));
}

function chassisPorts(src) {
  const ports = (Array.isArray(src.ports) ? src.ports : []).filter((port) => port && typeof port === "object");
  const rj45 = ports.find((port) => port.face === "rj45") || null;
  const sfp = ports.find((port) => port.face === "sfp") || null;
  const loose = ports.filter((port) => port.face !== "rj45" && port.face !== "sfp");
  return { rj45, sfp, loose };
}

function portPhrase(label, port) {
  if (!port) return label + " not reported";
  const name = port.name || port.kind || "port";
  const state = port.up ? "up" : "down";
  if (!port.face) return name + " " + state;
  return label + " " + name + " " + state;
}

function chassisSvg(src) {
  const bays = reportedBays(src);
  const faces = chassisPorts(src);
  const w = 520;
  const h = 118;
  const gap = 5;
  const left = 12;
  const topY = 12;
  const rowH = 44;
  const bottomY = topY + rowH + gap;
  const fieldW = w - left * 2;
  const screenW = 46;
  const portsW = 48;
  const topBayW = (fieldW - screenW - portsW - gap * 4) / 3;
  const bottomBayW = (fieldW - gap * 3) / 4;
  const label = [1, 2, 3, 4, 5, 6, 7].map((slot) => {
    const bay = bays.get(slot);
    return bay ? "bay " + slot + " " + (bay.state || "present") : "bay " + slot + " empty";
  }).join(", ");
  const loose = faces.loose.slice();
  const topPort = faces.rj45 || loose.shift() || null;
  const bottomPort = faces.sfp || loose.shift() || null;
  const portLabel = [
    portPhrase(topPort && !topPort.face ? "" : "RJ45", topPort),
    portPhrase(bottomPort && !bottomPort.face ? "" : "SFP+", bottomPort),
  ].concat(loose.map((port) => portPhrase("", port))).join(", ");
  const glow = (id, color) => svg("filter", { id, x: "-40%", y: "-40%", width: "180%", height: "180%" }, [
    svg("feDropShadow", { dx: "0", dy: "0", stdDeviation: "2.4", "flood-color": color, "flood-opacity": "0.9" }),
  ]);
  const nodes = [
    svg("defs", {}, [glow("bay-ok", "var(--good)"), glow("bay-warn", "var(--warn)"), glow("bay-bad", "var(--bad)")]),
    svg("rect", { x: 1, y: 1, width: w - 2, height: h - 2, rx: 6, fill: "var(--chassis)", stroke: "var(--line)" }),
  ];
  const screenX = left;
  nodes.push(svg("rect", { x: screenX, y: topY, width: screenW, height: rowH, rx: 3, fill: "var(--screen)", stroke: "var(--axis)" }));
  nodes.push(svg("rect", { x: screenX + 8, y: topY + 7, width: screenW - 16, height: 20, rx: 2, fill: "var(--glass)", stroke: "var(--glass-edge)" }));
  nodes.push(svg("rect", { x: screenX + 12, y: topY + 15, width: 12, height: 2, fill: "var(--cyan)", "fill-opacity": "0.8" }));
  nodes.push(svg("circle", { cx: screenX + screenW - 14, cy: topY + 16, r: 1.6, fill: "var(--cyan)", "fill-opacity": "0.7" }));
  for (let index = 0; index < 3; index++) {
    const x = left + screenW + gap + index * (topBayW + gap);
    drawBay(nodes, index + 1, x, topY, topBayW, rowH, bays.get(index + 1));
  }
  const portsX = left + screenW + gap + 3 * topBayW + 3 * gap;
  nodes.push(svg("rect", { x: portsX, y: topY, width: portsW, height: rowH, rx: 3, fill: "var(--dock)", stroke: "var(--axis)" }));
  const rjX = portsX + 14;
  const rjY = topY + 3;
  const rjW = 20;
  const rjH = 17;
  const sfpX = portsX + 8;
  const sfpY = topY + 24;
  const sfpW = 32;
  const sfpH = 16;
  if (topPort && !topPort.face) drawNamedPort(nodes, rjX, rjY, rjW, rjH, topPort);
  else drawRj45(nodes, rjX, rjY, rjW, rjH, topPort);
  if (bottomPort && !bottomPort.face) drawNamedPort(nodes, sfpX, sfpY, sfpW, sfpH, bottomPort);
  else drawSfp(nodes, sfpX, sfpY, sfpW, sfpH, bottomPort);
  for (let index = 0; index < 4; index++) {
    const x = left + index * (bottomBayW + gap);
    drawBay(nodes, index + 4, x, bottomY, bottomBayW, rowH, bays.get(index + 4));
  }
  return svg("svg", {
    viewBox: "0 0 " + w + " " + h,
    role: "img",
    "aria-label": "UNAS Pro bays, " + label + ". " + portLabel,
  }, nodes);
}

function chassisPanel(src) {
  return el("section", { class: "panel chassis" }, [
    el("h2", {}, ["Bays"]),
    chassisSvg(src),
  ]);
}

function stStat(src, prefix) {
  return (src.stats || []).find((x) => x && String(x.label).toLowerCase().startsWith(prefix));
}

function stDrive(bay, slot) {
  if (!bay) {
    return el("article", { class: "panel st-drive empty" }, [
      el("div", { class: "st-slot" }, [String(slot)]),
      el("p", { class: "nm" }, ["Empty bay"]),
      el("p", { class: "meta" }, ["No drive installed"]),
    ]);
  }
  const t = parseFloat(String(bay.temp || ""));
  const heat = Number.isFinite(t) ? Math.max(4, Math.min(100, ((t - 20) / 50) * 100)) : 0;
  const heatTone = !Number.isFinite(t) ? "idle" : t >= 55 ? "bad" : t >= 45 ? "warn" : "ok";
  const tone = bay.tone || "idle";
  return el("article", { class: "panel node st-drive" + (tone === "bad" ? " caution" : "") }, [
    el("div", { class: "nd-top" }, [
      el("div", {}, [el("h2", {}, ["Bay " + slot]), el("p", { class: "node-name" }, [String(bay.model || "Drive").replace(/\s+/g, " ").trim()])]),
      el("span", { class: "nd-role " + tone }, [el("i", { class: "ov-dot " + tone }), bay.state || "–"]),
    ]),
    el("div", { class: "st-temp " + heatTone }, [
      el("b", {}, [bay.temp || "–"]),
      el("span", { class: "ov-m-track", title: "Drive temperature, 20 to 70 degrees" }, [el("i", { style: "width:" + heat + "%" })]),
      el("small", {}, [heatTone === "ok" ? "cool" : heatTone === "warn" ? "warm" : heatTone === "bad" ? "hot" : ""]),
    ]),
  ]);
}

function renderStorage(data) {
  const src = data.sources.unas;
  if (!src.configured || !src.ok) return idlePanel(src, "Storage · UNAS Pro");
  const board = el("div", { class: "board st-board" });
  const used = pctOf(src.headline);
  const pool = stStat(src, "pool");
  const mem = stStat(src, "memory");
  const rx = stStat(src, "receive");
  const m = pool && /([\d.]+)\s*([KMGTP]B)\s+of\s+([\d.]+)\s*([KMGTP]B)/i.exec(pool.value);
  const free = m && m[2] === m[4] ? (Number(m[3]) - Number(m[1])).toFixed(1) + " " + m[4] : "";
  const raid = pool && (/·\s*(.+)$/.exec(pool.label) || [])[1];
  const bays = new Map();
  (Array.isArray(src.bays) ? src.bays : []).forEach((b) => { if (b && b.slot >= 1 && b.slot <= 7) bays.set(Number(b.slot), b); });
  const drives = Array.from(bays.values());
  const healthy = drives.filter((b) => b.tone === "ok").length;
  const temps = drives.map((b) => parseFloat(b.temp)).filter(Number.isFinite);
  const hottest = temps.length ? Math.max(...temps) : null;
  const tone = src.tone || "ok";
  // strip
  const strip = [el("span", { class: "nd-pulse " + tone }, [el("i", { class: "ov-dot " + tone }), tone === "ok" ? "Pool healthy" : src.status_label || "Needs a look"])];
  if (used != null) strip.push(el("span", { class: "nd-stat" }, ["Used", el("b", {}, [percentText(used)])]));
  if (pool) strip.push(el("span", { class: "nd-stat" }, ["Capacity", el("b", {}, [pool.value])]));
  if (drives.length) strip.push(el("span", { class: "nd-stat" }, ["Drives", el("b", {}, [healthy + "/" + drives.length])]));
  if (hottest != null) strip.push(el("span", { class: "nd-stat" }, ["Hottest", el("b", {}, [hottest + "°"])]));
  board.append(el("div", { class: "nd-strip" }, strip));
  // hero
  const gauge = ndGauge("Used", used == null ? "–" : percentText(used), used);
  gauge.classList.remove("warn", "bad", "idle");
  gauge.classList.add(used != null && used >= 90 ? "bad" : used != null && used >= 80 ? "warn" : "ok");
  const meters = [ovMeter("MEM", pctOf(mem && mem.value), mem && mem.value)].filter(Boolean);
  const ports = (src.ports || []).map((pt) => el("span", { class: "ov-chip" }, [el("i", { class: "ov-dot " + (pt.up ? "ok" : "idle"), style: "display:inline-block;margin-right:6px" }), pt.name + " ", el("b", {}, [(pt.kind || pt.face || "").toUpperCase() + (pt.up ? " up" : " down")])]));
  const poolCard = el("article", { class: "panel node st-card" }, [
    el("div", { class: "nd-top" }, [
      el("div", {}, [el("h2", {}, ["Storage pool"]), el("p", { class: "node-name" }, [raid || "Pool"]), el("p", { class: "host" }, [src.host || ""])]),
      el("span", { class: "nd-role " + tone }, [el("i", { class: "ov-dot " + tone }), src.status_label || "–"]),
    ]),
    el("div", { class: "nd-body" }, [el("div", { class: "nd-gauges" }, [gauge]), el("div", { class: "nd-tiles" }, [
      ndTile("Used", m ? m[1] + " " + m[2] : "–", m ? "of " + m[3] + " " + m[4] : ""),
      ndTile("Free", free || "–", "available"),
      ndTile("Receive", rx ? rx.value : "–", "network in"),
      ndTile("Drives", drives.length ? healthy + "/" + drives.length : "–", "optimal"),
    ])]),
    used != null ? el("div", { class: "ov-bigbar st-bar " + (used >= 90 ? "bad" : used >= 80 ? "warn" : ""), role: "img", "aria-label": percentText(used) + " used" }, [el("i", { style: "width:" + used.toFixed(1) + "%" })]) : "",
    meters.length ? el("div", { class: "ov-meters wl-meters" }, meters) : "",
    ports.length ? el("div", { class: "ov-chips dns-chips" }, ports) : "",
    src.warning ? el("p", { class: "warning" }, [src.warning]) : "",
  ]);
  board.append(el("div", { class: "dns-hero" }, [poolCard, chassisPanel(src)]));
  // drives, including empty bays
  // same order as the chassis: bays 1 to 3, then 4 to 7
  const card = (i) => stDrive(bays.get(i), i);
  board.append(el("div", { class: "st-drives st-row3" }, [1, 2, 3].map(card)));
  board.append(el("div", { class: "st-drives st-row4" }, [4, 5, 6, 7].map(card)));
  return board;
}

function countWord(value, one, many) {
  const num = Number(value);
  if (!Number.isFinite(num)) return "– " + many;
  return num + " " + (num === 1 ? one : many);
}

function percentText(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) return "—";
  return (num % 1 === 0 ? String(Math.round(num)) : String(num)) + "%";
}

function quietBlock(href, title, src, extra) {
  const failed = !!(src && src.configured && !src.ok);
  const kids = [
    el("h2", {}, [title]),
    el("p", { class: "state " + toneOf(src) }, [(src && src.status_label) || "Not set"]),
  ];
  if (src && src.host) kids.push(el("p", { class: "host" }, [src.host]));
  if (failed && src.hint) kids.push(el("p", { class: "hint" }, [src.hint]));
  const klass = "panel ov" + (extra ? " " + extra : "") + (failed ? " caution" : "");
  return el("a", { class: klass, href }, kids);
}

function figureValue(src, label) {
  const item = (src.figures || []).find((fig) => fig && fig.label === label);
  if (!item || item.value == null || item.value === "—" || item.value === "–") return "";
  return String(item.value);
}

function pctOf(text) {
  const num = parseFloat(String(text == null ? "" : text));
  return Number.isFinite(num) ? Math.max(0, Math.min(100, num)) : null;
}

function loadTone(pct) {
  return pct >= 90 ? "bad" : pct >= 75 ? "warn" : "ok";
}

function ovMeter(label, pct, text, tone) {
  if (pct == null) return null;
  return el("div", { class: "ov-meter " + (tone || loadTone(pct)), role: "img", "aria-label": label + " " + (text || Math.round(pct) + "%") }, [
    el("span", { class: "ov-m-label" }, [label]),
    el("span", { class: "ov-m-track" }, [el("i", { style: "width:" + pct.toFixed(1) + "%" })]),
    el("span", { class: "ov-m-val" }, [text || Math.round(pct) + "%"]),
  ]);
}

function ovChip(label, value) {
  if (value == null || value === "") return null;
  return el("span", { class: "ov-chip" }, [label + " ", el("b", {}, [String(value)])]);
}

function ovSpark(series) {
  const lines = (series || [])
    .map((list) => softened((Array.isArray(list) ? list : []).map(Number).filter(Number.isFinite)))
    .filter((list) => list.length > 1);
  if (!lines.length) return null;
  const w = 120;
  const h = 28;
  const top = Math.max(1, ...lines.map((list) => Math.max(...list)));
  const node = svg("svg", { viewBox: "0 0 " + w + " " + h, preserveAspectRatio: "none", class: "ov-spark", "aria-hidden": "true" });
  lines.forEach((values, idx) => {
    const step = w / (values.length - 1);
    const pts = values.map((v, i) => (i * step).toFixed(1) + " " + (h - 2 - (v / top) * (h - 5)).toFixed(1));
    if (idx === 0) node.append(svg("polygon", { points: "0 " + h + " " + pts.join(" ") + " " + w + " " + h, class: "fill" }));
    node.append(svg("polyline", { points: pts.join(" "), class: "line l" + idx }));
  });
  return node;
}

function ovLive(chart) {
  if (!chart || typeof chart !== "object") return null;
  const spark = ovSpark([chart.in, chart.out]);
  if (!spark) return null;
  const text = [];
  if (chart.in_text) text.push("↓ ", el("b", {}, [chart.in_text]), " ");
  if (chart.out_text) text.push("↑ ", el("b", {}, [chart.out_text]));
  return el("div", { class: "ov-live", title: [chart.name, chart.device].filter(Boolean).join(" · ") }, [chart.name ? el("span", { class: "ov-live-name" }, [chart.name]) : "", el("span", {}, text), spark]);
}

function ovHead(title, live) {
  return el("div", { class: "ov-head" }, [el("h2", {}, [title]), live || ""]);
}

function firewallReadings(node) {
  const bits = [];
  if (node.cpu) bits.push("CPU " + node.cpu);
  if (node.memory) bits.push("Mem " + node.memory);
  return bits.join(" · ");
}

function firewallNodes(src) {
  const nodes = Array.isArray(src.nodes) ? src.nodes.filter((node) => node && typeof node === "object") : [];
  if (nodes.length) return nodes;
  const states = figureValue(src, "States");
  return [{
    name: src.host || "Firewall",
    role: "",
    role_tone: "idle",
    cpu: figureValue(src, "CPU"),
    memory: figureValue(src, "Memory"),
    disk: figureValue(src, "Disk"),
    uptime: figureValue(src, "Uptime"),
    states,
    states_unit: states ? "states" : "",
    gateways: figureValue(src, "Gateways"),
    gateways_unit: "",
    ok: true,
  }];
}

function firewallCard(node) {
  const id = el("div", { class: "ov-id" }, [el("p", { class: "ov-host" }, [node.name || node.address || "Firewall"])]);
  if (!node.ok) {
    if (node.role) id.append(el("p", { class: "ov-role " + (node.role_tone || "ok") }, [node.role]));
    id.append(el("p", { class: "hint" }, [node.hint || "No answer"]));
    return el("div", { class: "ov-fw caution" }, [id]);
  }
  const sub = [];
  if (node.role) sub.push(el("span", { class: "ov-role " + (node.role_tone || "ok") }, [node.role]));
  if (node.version) sub.push(el("span", { class: "ov-ver", title: node.version }, [node.version]));
  if (sub.length) id.append(el("div", { class: "ov-sub" }, sub));
  const gateways = node.gateways ? node.gateways + (node.gateways_unit ? " " + node.gateways_unit : "") : "";
  const chips = [ovChip("Up", node.uptime), ovChip("GW", gateways), ovChip("States", node.states)].filter(Boolean);
  if (chips.length) id.append(el("div", { class: "ov-chips" }, chips));
  const meters = [
    ovMeter("CPU", pctOf(node.cpu), node.cpu),
    ovMeter("Mem", pctOf(node.memory), node.memory),
    ovMeter("Disk", pctOf(node.disk), node.disk),
  ].filter(Boolean);
  const kids = [id];
  if (meters.length) kids.push(el("div", { class: "ov-meters" }, meters));
  else {
    const reading = firewallReadings(node);
    if (reading) kids.push(el("p", { class: "ov-read" }, [reading]));
  }
  return el("div", { class: "ov-fw" }, kids);
}

function renderOverviewSecurity(src) {
  if (!src || !src.configured || !src.ok) return quietBlock("/security", "Security", src || {}, "ov-security");
  const nodes = firewallNodes(src);
  const charts = src.charts || {};
  return el("a", { class: "panel ov ov-security", href: "/security" }, [
    ovHead("Security", ovLive(charts.throughput)),
    el("div", { class: "ov-fws" + (nodes.length === 1 ? " one" : "") }, nodes.map(firewallCard)),
  ]);
}

function renderOverviewSwitching(src) {
  if (!src || !src.configured || !src.ok) return quietBlock("/switching", "Switching", src || {});
  const sw = src.switching || {};
  const rows = sw.rows || group(src, "Switches").rows || [];
  const online = rows.filter((row) => row.tone === "ok").length;
  const tone = rows.length ? (sw.tone || "idle") : "idle";
  const byName = new Map((sw.nodes || []).filter((n) => n && n.kind === "switch").map((n) => [n.name, n]));
  const portsPct = sw.ports ? (sw.ports_up / sw.ports) * 100 : null;
  const hero = [
    el("div", { class: "ov-stat" }, [
      el("p", { class: "ov-num " + tone }, [rows.length ? String(online) + "/" + String(rows.length) : "0"]),
      el("p", { class: "unit" }, ["switches online"]),
    ]),
  ];
  const meters = [ovMeter("Ports", portsPct, sw.ports ? sw.ports_up + "/" + sw.ports : "", "ok")].filter(Boolean);
  if (meters.length) hero.push(el("div", { class: "ov-meters" }, meters));
  if (sw.clients != null) hero.push(el("div", { class: "ov-chips" }, [ovChip("Clients", sw.clients)]));
  const shown = rows.slice(0, 4);
  const list = el("div", { class: "ov-list", "aria-label": online + " of " + rows.length + " switches online" });
  shown.forEach((row) => {
    const node = byName.get(row.name) || {};
    const flags = Array.isArray(row.strip) ? row.strip : [];
    const portText = node.ports != null ? node.ports_up + "/" + node.ports : "";
    list.append(el("div", { class: "ov-item" }, [
      el("i", { class: "ov-dot " + (row.tone || "idle") }),
      el("span", { class: "ov-name", title: row.meta || "" }, [row.name, node.model ? el("small", {}, [node.model]) : ""]),
      flags.length ? el("span", { class: "ov-strip", title: portText + " ports up" }, flags.slice(0, 52).map((f) => el("i", { class: f ? "on" : "" }))) : el("span"),
      el("span", { class: "ov-count" }, [node.clients != null ? el("b", {}, [String(node.clients)]) : "", node.clients != null ? " cl" : (row.state || "")]),
    ]));
  });
  if (rows.length > shown.length) list.append(el("div", { class: "ov-item" }, [el("span"), el("span", { class: "ov-name" }, ["+" + (rows.length - shown.length) + " more"]), el("span"), el("span")]));
  return el("a", { class: "panel ov", href: "/switching" }, [
    ovHead("Switching", ovLive(sw.throughput)),
    el("div", { class: "ov-hero" }, hero),
    list,
  ]);
}

function experienceLatest(experience) {
  if (!experience || typeof experience !== "object") return null;
  const keys = ["excellent", "good", "fair", "poor"];
  const counts = {};
  let seen = false;
  keys.forEach((key) => {
    if (!Object.prototype.hasOwnProperty.call(experience, key)) return;
    seen = true;
    const value = experience[key];
    if (Array.isArray(value)) {
      const last = value.length ? Number(value[value.length - 1]) : 0;
      counts[key] = Number.isFinite(last) ? last : 0;
    } else {
      const num = Number(value);
      counts[key] = Number.isFinite(num) ? num : 0;
    }
  });
  if (!seen) return null;
  keys.forEach((key) => {
    if (counts[key] == null) counts[key] = 0;
  });
  return counts;
}

function experienceBar(counts) {
  const keys = ["excellent", "good", "fair", "poor"];
  const names = { excellent: "Excellent", good: "Good", fair: "Fair", poor: "Poor" };
  const total = keys.reduce((sum, key) => sum + counts[key], 0);
  const bar = el("div", {
    class: "ov-bar",
    role: "img",
    "aria-label": keys.map((key) => names[key] + " " + counts[key]).join(", "),
  });
  if (total > 0) {
    keys.forEach((key) => {
      if (!counts[key]) return;
      bar.append(el("i", { class: key, style: "flex:" + counts[key] }));
    });
  }
  return bar;
}

function renderOverviewWireless(src) {
  if (!src || !src.configured || !src.ok) return quietBlock("/wireless", "Wireless", src || {});
  const wl = src.wireless || {};
  const tone = wl.tone || "idle";
  const total = typeof wl.aps === "number" ? wl.aps : 0;
  const online = typeof wl.online === "number" ? wl.online : 0;
  const clients = wl.clients == null ? "–" : String(wl.clients);
  const unit = !wl.clients_unit || wl.clients_unit === "wireless" ? "clients" : wl.clients_unit;
  const counts = experienceLatest(wl.experience);
  const kids = [
    ovHead("Wireless", ovLive(wl.throughput)),
    el("div", { class: "ov-pair" }, [
      el("div", { class: "ov-stat" }, [
        el("p", { class: "ov-num " + (total ? tone : "idle") }, [total ? String(online) + "/" + String(total) : "0"]),
        el("p", { class: "unit" }, ["access points"]),
      ]),
      el("div", { class: "ov-stat" }, [
        el("p", { class: "ov-num" }, [clients]),
        el("p", { class: "unit" }, [unit]),
      ]),
    ]),
  ];
  const aps = Array.isArray(wl.rows) ? wl.rows.slice(0, 6) : [];
  if (aps.length) {
    const load = (row) => { const n = parseInt(String(row.clients || ""), 10); return Number.isFinite(n) ? n : 0; };
    const peak = Math.max(1, ...aps.map(load));
    kids.push(el("div", { class: "ov-aps" }, aps.map((row) => el("div", { class: "ov-ap", title: [row.model, row.channel].filter(Boolean).join(" · ") }, [
      el("i", { class: "ov-dot " + (row.tone || "idle") }),
      el("span", { class: "ov-name" }, [row.name]),
      el("span", { class: "ov-share" }, [el("i", { style: "width:" + Math.round((load(row) / peak) * 100) + "%" })]),
      el("span", { class: "ov-count" }, [el("b", {}, [String(load(row))])]),
    ]))));
  }
  if (counts) {
    const wrap = el("div", { class: "ov-wl-exp" }, [experienceBar(counts)]);
    const key = el("div", { class: "ov-key" });
    [["excellent", "Excellent"], ["good", "Good"], ["fair", "Fair"], ["poor", "Poor"]].forEach((item) => {
      key.append(el("span", { class: item[0] }, [el("b", {}, [String(counts[item[0]])]), item[1]]));
    });
    wrap.append(key);
    kids.push(wrap);
  } else kids.push(el("p", { class: "ov-dash" }, ["No signal reported"]));
  return el("a", { class: "panel ov", href: "/wireless" }, kids);
}

function dnsLine(src) {
  if (!src.configured) return el("p", { class: "ov-line" }, [el("span", { class: "state idle" }, ["Not set"])]);
  if (!src.ok) return el("p", { class: "ov-line" }, [el("span", { class: "state " + (src.tone || "bad") }, [src.status_label || "Unreachable"])]);
  if (!src.manage) return el("p", { class: "ov-line" }, [el("span", { class: "state idle" }, [src.headline === "Off" ? "Off" : (src.status_label || "Off")])]);
  const counts = src.counts || {};
  const cell = (value, label) => el("div", { class: "ov-cell" }, [el("b", {}, [value == null ? "–" : String(value)]), el("span", {}, [label])]);
  return el("div", { class: "ov-counts" }, [
    cell(counts.leases, "Leases"),
    cell(counts.records, "Host records"),
    cell(counts.reservations, "Reservations"),
    cell(counts.ranges, "Ranges"),
    cell(counts.forwards, "Forwards"),
  ]);
}

function ovKv(label, value, tone) {
  return el("div", { class: "ov-kv" }, [el("span", {}, [label]), el("b", { class: tone || "" }, [value == null || value === "" ? "—" : String(value)])]);
}

function ringSvg(pct) {
  const r = 24;
  const c = 2 * Math.PI * r;
  const arc = pct == null ? 0 : (Math.max(0, Math.min(100, pct)) / 100) * c;
  return svg("svg", { viewBox: "0 0 60 60", "aria-hidden": "true" }, [
    svg("circle", { class: "back", cx: 30, cy: 30, r }),
    svg("circle", { class: "arc", cx: 30, cy: 30, r, "stroke-dasharray": arc.toFixed(1) + " " + c.toFixed(1) }),
  ]);
}

function piholeBlock(src) {
  const configured = !!(src && src.configured);
  const failed = configured && !src.ok;
  const known = configured && !failed && (src.blocking != null || src.percent != null || src.queries != null);
  const pct = known && Number.isFinite(Number(src.percent)) ? Number(src.percent) : null;
  const ring = el("div", { class: "ov-ring" + (known ? "" : " idle"), role: "img", "aria-label": "Pi-hole " + (pct == null ? "no data" : percentText(pct) + " blocked") }, [
    ringSvg(pct),
    el("div", { class: "ov-ring-text" }, [pct == null ? "—" : percentText(pct)]),
  ]);
  let grid;
  if (!configured) grid = [ovKv("Pi-hole", "not set", "idle")];
  else if (failed) grid = [ovKv("Pi-hole", src.status_label || "Unreachable", "idle")];
  else {
    const num = (v) => (Number.isFinite(Number(v)) && v != null ? Number(v).toLocaleString() : "—");
    grid = [
      ovKv("Blocking", src.blocking == null ? "—" : (src.blocking ? "on" : "off"), src.blocking ? "ok" : "idle"),
      ovKv("Queries", num(src.queries)),
      ovKv("Blocked", num(src.blocked)),
      ovKv("Allow / deny", (src.allow || []).length + " / " + (src.deny || []).length),
      ovKv("Local DNS", src.local_dns ? "on" : "off", src.local_dns ? "ok" : "idle"),
      ovKv("API", src.api ? (/^v/i.test(src.api) ? src.api : "v" + src.api) : "—"),
    ];
  }
  return el("div", { class: "ov-hole" }, [ring, el("div", { class: "ov-hole-grid" }, grid)]);
}

function renderOverviewDns(data) {
  const dns = (data.sources && data.sources.dns) || {};
  const pihole = (data.sources && data.sources.pihole) || {};
  const failed = !!(dns.configured && !dns.ok);
  return el("a", { class: "panel ov" + (failed ? " caution" : ""), href: "/dns" }, [
    ovHead("DNS & DHCP"),
    dnsLine(dns),
    piholeBlock(pihole),
  ]);
}

function renderOverviewStorage(src) {
  if (!src || !src.configured || !src.ok) return quietBlock("/storage", "Storage", src || {}, "ov-storage");
  const used = pctOf(src.headline);
  const tone = src.tone || "ok";
  const left = [
    el("p", { class: "ov-num " + tone }, [src.headline || "–"]),
    src.unit ? el("p", { class: "unit" }, [src.unit]) : "",
  ];
  if (used != null) left.push(el("div", { class: "ov-bigbar " + (used >= 90 ? "bad" : used >= 80 ? "warn" : ""), role: "img", "aria-label": src.headline + " percent used" }, [el("i", { style: "width:" + used.toFixed(1) + "%" })]));
  const stats = (src.stats || []).filter((s) => s && s.label && s.value != null).slice(0, 4);
  if (stats.length) left.push(el("div", { class: "ov-rows" }, stats.map((s) => el("div", { class: "ov-kvl" }, [el("span", {}, [s.label]), el("b", {}, [String(s.value)])]))));
  const bays = Array.isArray(src.bays) ? src.bays : [];
  const healthy = bays.filter((b) => b.tone === "ok").length;
  const shares = group(src, "Shares").rows || [];
  const chips = [
    bays.length ? ovChip("Disks", healthy + "/" + bays.length) : null,
    shares.length ? ovChip("Shares", shares.length) : null,
  ].filter(Boolean);
  const right = [el("div", { class: "ov-chassis" }, [chassisSvg(src)])];
  if (chips.length) right.push(el("div", { class: "ov-chips" }, chips));
  return el("a", { class: "panel ov ov-storage", href: "/storage" }, [
    ovHead("Storage"),
    el("div", { class: "ov-split" }, [el("div", {}, left), el("div", {}, right)]),
  ]);
}

function renderOverviewCrowdsec(src) {
  if (!src || !src.configured || !src.ok) return quietBlock("/crowdsec", "CrowdSec", src || {}, "ov-storage");
  const counts = src.counts || {};
  const fw = src.firewall;
  const cell = (value, label) => el("div", { class: "ov-cell" }, [el("b", {}, [value == null ? "–" : Number(value).toLocaleString()]), el("span", {}, [label])]);
  const kids = [ovHead("CrowdSec")];
  const cells = [];
  if (src.servers) {
    if (src.firewall_card) cells.push(cell(src.firewall_card.firewall.packets, "FW blocked"));
    src.servers.forEach((s) => cells.push(cell(s.ok ? (s.counts || {}).alerts : null, s.name + (s.ok ? " alerts 24h" : " unreachable"))));
    kids.push(el("div", { class: "ov-counts" }, cells));
    return el("a", { class: "panel ov ov-cs", href: "/crowdsec" }, kids);
  }
  if (fw) {
    cells.push(cell(fw.entries, "Blocklist"), cell(fw.packets, "Packets blocked"), cell(fw.bans, "Local bans"));
    kids.push(el("div", { class: "ov-counts" }, cells), el("div", { class: "ov-chips" }, [ovChip("Dropped", fw.bytes_text), ovChip("Source", "firewall")]));
    return el("a", { class: "panel ov ov-cs", href: "/crowdsec" }, kids);
  }
  if (src.decisions_known) cells.push(cell(counts.local || 0, "Local bans"), cell(counts.community || 0, "Community"));
  if (src.alerts_known) cells.push(cell(counts.alerts || 0, "Alerts 24h"), cell(counts.machines || 0, "Servers"));
  if (cells.length) kids.push(el("div", { class: "ov-counts" }, cells));
  if (src.alerts_known) {
    kids.push(csBars(src.timeline));
    const top = (src.scenarios || [])[0];
    const chips = [top ? ovChip("Top", String(top.name).split("/").pop() + " ×" + top.count) : null, (src.countries || [])[0] ? ovChip("From", src.countries[0].name) : null].filter(Boolean);
    if (chips.length) kids.push(el("div", { class: "ov-chips" }, chips));
  }
  return el("a", { class: "panel ov ov-cs", href: "/crowdsec" }, kids);
}

function renderOverview(data) {
  const sources = data.sources || {};
  return el("div", { class: "overview" }, [
    renderOverviewSecurity(sources.opnsense || {}),
    renderOverviewSwitching(sources.unifi || {}),
    renderOverviewWireless(sources.unifi || {}),
    renderOverviewDns(data),
    renderOverviewStorage(sources.unas || {}),
    renderOverviewCrowdsec(sources.crowdsec || {}),
  ]);
}

function csAgo(iso) {
  const stamp = Date.parse(iso || "");
  if (!Number.isFinite(stamp)) return "";
  const mins = Math.max(0, Math.round((Date.now() - stamp) / 60000));
  if (mins < 1) return "just now";
  if (mins < 60) return mins + "m ago";
  const hours = Math.round(mins / 60);
  return hours < 24 ? hours + "h ago" : Math.round(hours / 24) + "d ago";
}

function csBars(timeline) {
  const values = (Array.isArray(timeline) ? timeline : []).map((n) => (Number.isFinite(Number(n)) ? Number(n) : 0));
  const peak = Math.max(1, ...values);
  const w = 240;
  const h = 44;
  const step = w / Math.max(1, values.length);
  const node = svg("svg", { viewBox: "0 0 " + w + " " + h, preserveAspectRatio: "none", class: "cs-bars", role: "img", "aria-label": "Alerts per hour over the last 24 hours" });
  values.forEach((v, i) => {
    const bar = Math.max(v ? 3 : 1, (v / peak) * (h - 4));
    node.append(svg("rect", { x: (i * step + 1).toFixed(1), y: (h - bar).toFixed(1), width: Math.max(1, step - 2).toFixed(1), height: bar.toFixed(1), class: v ? "on" : "" }, [svg("title", {}, [v + (v === 1 ? " alert" : " alerts")])]));
  });
  return node;
}

function renderFirewallCrowdsec(src) {
  const fw = src.firewall;
  const num = (v) => (v == null ? "–" : Number(v).toLocaleString());
  const board = el("div", { class: "board" });
  board.append(el("div", { class: "heroes cs-heroes" }, [
    figure("Packets blocked", num(fw.packets), src.tone, "by the CrowdSec lists", true),
    figure("Blocklist", num(fw.entries), "idle", "addresses loaded"),
    figure("Data blocked", fw.bytes_text, "idle", "dropped at the firewall"),
    figure("Local bans", num(fw.bans), fw.bans ? "warn" : "ok", num(fw.alerts) + " alerts listed"),
  ]));
  board.append(el("p", { class: "hint" }, ["Read from the CrowdSec plugin on " + src.host + ". Block counts run since the firewall last reset them. Other servers running CrowdSec are not included."]));
  const lists = fw.families.map((f) => ({ name: f.name + " blocklist", meta: num(f.entries) + " addresses", state: num(f.packets) + " packets · " + f.bytes_text, tone: "ok" }));
  const bouncers = fw.bouncers.map((b) => ({ name: b.name, meta: [b.version, b.last ? "seen " + csAgo(b.last) : ""].filter(Boolean).join(" · "), state: b.valid ? "Valid" : "Revoked", tone: b.valid ? "ok" : "bad" }));
  board.append(el("div", { class: "sections cs-two" }, [fillPanel("Blocking", lists, "No CrowdSec tables"), fillPanel("Bouncers", bouncers, "No bouncers registered")]));
  return board;
}

function csCard(kicker, name, tone, state, tiles, extra) {
  return el("article", { class: "panel node sw-card" + (tone === "bad" ? " caution" : "") }, [
    el("div", { class: "nd-top" }, [
      el("div", {}, [el("h2", {}, [kicker]), el("p", { class: "node-name" }, [name])]),
      el("span", { class: "nd-role " + (tone || "idle") }, [el("i", { class: "ov-dot " + (tone || "idle") }), state || "–"]),
    ]),
    el("div", { class: "nd-tiles cs-tiles" }, tiles),
    extra || "",
  ]);
}

function renderCrowdsecServers(src) {
  const num = (v) => (v == null ? "–" : Number(v).toLocaleString());
  const board = el("div", { class: "board switch-board" });
  const cards = [];
  const fwSrc = src.firewall_card;
  if (fwSrc) {
    const fw = fwSrc.firewall;
    cards.push(csCard("Firewall", fwSrc.host.split(".")[0], fwSrc.tone, fwSrc.status_label, [
      ndTile("Packets blocked", num(fw.packets), "since last reset"),
      ndTile("Blocklist", num(fw.entries), "addresses"),
      ndTile("Data blocked", fw.bytes_text, "dropped"),
      ndTile("Local bans", num(fw.bans), num(fw.alerts) + " alerts listed"),
    ], el("p", { class: "host" }, [fw.bouncers.map((b) => "Bouncer " + (b.valid ? "valid" : "revoked") + (b.last ? ", seen " + csAgo(b.last) : "")).join(" · ")])));
  }
  src.servers.forEach((s) => {
    const counts = s.counts || {};
    const top = (s.scenarios || [])[0];
    const from = (s.countries || [])[0];
    cards.push(csCard("Web server", s.name, s.ok ? s.tone : "bad", s.ok ? s.status_label : "Unreachable", s.ok ? [
      ndTile("Alerts 24h", s.alerts_known ? num(counts.alerts) : "–", from ? "most from " + from.name : "none"),
      ndTile("Local bans", s.decisions_known ? num(counts.local) : "–", "active"),
      ndTile("Community", s.decisions_known ? num(counts.community) : "–", "blocklist entries"),
      ndTile("Top attack", top ? "×" + top.count : "–", top ? String(top.name).split("/").pop() : "nothing fired"),
    ] : [], s.ok && s.alerts_known ? csBars(s.timeline) : el("p", { class: "warning" }, [s.warning || s.hint || ""])));
  });
  board.append(el("div", { class: "sw-cards" }, cards));
  src.servers.filter((s) => s.ok).forEach((s) => {
    if (s.warning) board.append(el("p", { class: "warning" }, [s.name + ": " + s.warning]));
    const recent = (s.alerts || []).slice(0, 8).map((a) => ({ name: a.ip || "unknown", meta: [a.scenario, a.country, a.as].filter(Boolean).join(" · "), state: [a.action, csAgo(a.time)].filter(Boolean).join(" · "), tone: a.action === "ban" ? "bad" : "idle" }));
    const scenarios = (s.scenarios || []).map((x) => ({ name: x.name, meta: "", state: String(x.count), tone: "warn" }));
    const countries = (s.countries || []).map((x) => ({ name: x.name, meta: "", state: String(x.count), tone: "idle" }));
    board.append(el("div", { class: "sections" }, [
      fillPanel(s.name + " · recent alerts", recent, "No alerts in the last 24 hours"),
      fillPanel(s.name + " · attack types", scenarios, "No scenarios fired"),
      fillPanel(s.name + " · source countries", countries, "No countries reported"),
    ]));
  });
  return board;
}

function renderCrowdsec(data) {
  const src = (data.sources && data.sources.crowdsec) || {};
  if (!src.configured || !src.ok) return idlePanel(src, "CrowdSec");
  if (src.servers) return renderCrowdsecServers(src);
  if (src.firewall) return renderFirewallCrowdsec(src);
  const counts = src.counts || {};
  const board = el("div", { class: "board" });
  const heroes = el("div", { class: "heroes" });
  if (src.decisions_known) {
    heroes.append(figure("Local bans", String(counts.local || 0), "ok", "active decisions", true));
    heroes.append(figure("Community", Number(counts.community || 0).toLocaleString(), "idle", "blocklist entries"));
  }
  if (src.alerts_known) {
    heroes.append(figure("Alerts", String(counts.alerts || 0), counts.alerts ? "warn" : "ok", "last 24 hours"));
    heroes.append(figure("Servers", String(counts.machines || 0), "ok", "reporting alerts"));
  }
  board.append(heroes);
  if (src.warning) board.append(el("p", { class: "warning" }, [src.warning]));
  if (src.hint) board.append(el("p", { class: "hint" }, [src.hint]));
  if (src.alerts_known) {
    board.append(el("section", { class: "panel" }, [
      el("div", { class: "panel-head" }, [el("h2", {}, ["Alerts per hour"]), el("p", { class: "host" }, ["Last 24 hours, newest on the right"])]),
      csBars(src.timeline),
      el("div", { class: "cs-axis" }, [el("span", {}, ["24h ago"]), el("span", {}, ["now"])]),
    ]));
    const servers = (src.machines || []).map((m) => ({
      name: m.name,
      meta: m.last ? "last " + csAgo(m.last) : "",
      state: String(m.alerts),
      tone: "ok",
    }));
    const scenarios = (src.scenarios || []).map((s) => ({ name: s.name, meta: "", state: String(s.count), tone: "warn" }));
    const countries = (src.countries || []).map((c) => ({ name: c.name, meta: "", state: String(c.count), tone: "idle" }));
    board.append(el("div", { class: "sections" }, [
      fillPanel("Servers", servers, "No alerts from any server"),
      fillPanel("Top scenarios", scenarios, "No scenarios fired"),
      fillPanel("Source countries", countries, "No countries reported"),
    ]));
  }
  const recent = (src.alerts || []).slice(0, 12).map((a) => ({
    name: a.ip || "unknown",
    meta: [a.machine, a.scenario, a.country, a.as].filter(Boolean).join(" · "),
    state: [a.action, csAgo(a.time)].filter(Boolean).join(" · "),
    tone: a.action === "ban" ? "bad" : "idle",
  }));
  const bans = (src.decisions || []).map((d) => ({
    name: d.value,
    meta: [d.scenario, d.origin].filter(Boolean).join(" · "),
    state: [d.type, d.duration].filter(Boolean).join(" · "),
    tone: "warn",
  }));
  const lower = el("div", { class: "sections cs-two" });
  if (src.alerts_known) lower.append(fillPanel("Recent alerts", recent, "No alerts in the last 24 hours"));
  if (src.decisions_known) lower.append(fillPanel("Local decisions", bans, "No local bans active", [counts.local > bans.length ? "Showing " + bans.length + " of " + counts.local : ""]));
  if (lower.children.length) board.append(lower);
  return board;
}

function activeDraw() {
  const path = location.pathname;
  if (path === "/" || path === "/index.html" || path === "/overview") return renderOverview;
  return PAGES[path] || renderSecurity;
}

const PAGES = {
  "/": renderOverview,
  "/overview": renderOverview,
  "/security": renderSecurity,
  "/switching": renderSwitching,
  "/wireless": renderWireless,
  "/dns": renderDns,
  "/crowdsec": renderCrowdsec,
  "/storage": renderStorage,
};

const ADMIN_APPS = {
  unifi: {
    blurb: "Switching and wireless",
    urlHint: "unifi.lan or https://192.168.1.1",
    fields: [
      ["site", "Site", "text", "default", "Leave empty for the default site"],
      ["api_key", "API key", "password", "", "Network app → Settings → Control Plane → Integrations → Create API key"],
      ["user", "Username", "text", "", "Only if you have no API key"],
      ["password", "Password", "password", "", "Only if you have no API key"],
    ],
  },
  opnsense: {
    blurb: "Firewalls, gateways and high availability",
    urlHint: "fw.lan",
    fields: [
      ["key", "API key", "password", "", "System → Access → Users → your user → API keys → +"],
      ["secret", "API secret", "password", "", "Downloaded once with the key, keep it safe"],
    ],
  },
  unas: {
    blurb: "Storage and drive health",
    urlHint: "unas.lan",
    fields: [
      ["api_key", "API key", "password", "", "UniFi Drive → Settings → Control Plane → Integrations"],
      ["user", "Username", "text", "", "Only if you have no API key"],
      ["password", "Password", "password", "", "Only if you have no API key"],
    ],
  },
  pihole: {
    blurb: "Blocking, lists and local DNS",
    urlHint: "pihole.lan",
    fields: [
      ["password", "App password (v6)", "password", "", "Settings → Web interface / API → Configure app password"],
      ["api_key", "API token (v5)", "password", "", "Settings → API → Show API token. Only for Pi-hole v5"],
    ],
  },
  crowdsec: {
    blurb: "Decisions, alerts and per-server detail",
    urlHint: "crowdsec.lan:8080 (the central Local API)",
    fields: [
      ["api_key", "Bouncer key", "password", "", "cscli bouncers add hearth. Reads active decisions"],
      ["user", "Machine ID", "text", "", "cscli machines add hearth --password …. Reads 24h of alerts"],
      ["password", "Machine password", "password", "", "Needed with the machine ID"],
    ],
  },
};
const adminState = { open: "", confirm: "", data: null, notice: "", error: "" };

function adminStatus(item) {
  if (!item.configured) return { tone: "idle", text: "Not set" };
  const src = statusData && statusData.sources && statusData.sources[item.app];
  if (!src) return { tone: "idle", text: "Saved" };
  return src.ok ? { tone: "ok", text: "Connected" } : { tone: "bad", text: "Unreachable" };
}

function adminForm(item) {
  const spec = ADMIN_APPS[item.app];
  const form = el("form", { class: "ad-form" });
  const url = el("input", { name: "url", type: "text", autocomplete: "off", placeholder: spec.urlHint, value: item.host || "", required: "required" });
  form.append(el("label", { class: "wide" }, ["URL", url]));
  spec.fields.forEach(([name, label, type, placeholder, hint]) => {
    form.append(el("label", {}, [label, el("input", { name, type, autocomplete: "off", placeholder: placeholder || (item.configured && type === "password" ? "Unchanged secrets are not shown" : ""), spellcheck: "false" }), hint ? el("small", {}, [hint]) : ""]));
  });
  const err = el("p", { class: "error ad-err" }, [adminState.error]);
  const save = el("button", { type: "submit" }, [item.configured ? "Save changes" : "Connect"]);
  const cancel = el("button", { type: "button", class: "ghost" }, ["Cancel"]);
  cancel.addEventListener("click", () => { adminState.open = ""; adminState.error = ""; drawAdmin(); });
  form.append(el("div", { class: "ad-actions wide" }, [save, cancel, el("span", { class: "ad-note" }, ["Saving replaces this connection, so re-enter its secret."])]), err);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const body = {};
    form.querySelectorAll("input").forEach((input) => { body[input.name] = input.value; });
    save.disabled = true;
    save.textContent = "Saving…";
    try {
      const response = await fetch("/api/admin/" + item.app, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || "Could not save");
      adminState.open = "";
      adminState.error = "";
      adminState.notice = ADMIN_LABEL(item.app) + " saved. Hearth will check it on the next poll.";
      await loadAdmin();
    } catch (e) {
      adminState.error = e.message;
      err.textContent = e.message;
      save.disabled = false;
      save.textContent = item.configured ? "Save changes" : "Connect";
    }
  });
  return form;
}

function ADMIN_LABEL(app) {
  const item = adminState.data && adminState.data.connections.find((c) => c.app === app);
  return item ? item.label : app;
}

function adminCard(item) {
  const spec = ADMIN_APPS[item.app] || { blurb: "" };
  const st = adminStatus(item);
  const open = adminState.open === item.app;
  const edit = el("button", { type: "button" }, [open ? "Close" : item.configured ? "Edit" : "Set up"]);
  edit.addEventListener("click", () => { adminState.open = open ? "" : item.app; adminState.confirm = ""; adminState.error = ""; drawAdmin(); });
  const actions = [edit];
  if (item.configured) {
    if (adminState.confirm === item.app) {
      const yes = el("button", { type: "button", class: "danger" }, ["Confirm remove"]);
      const no = el("button", { type: "button", class: "ghost" }, ["Keep"]);
      yes.addEventListener("click", async () => {
        await fetch("/api/admin/" + item.app, { method: "DELETE" });
        adminState.confirm = "";
        adminState.notice = item.label + " removed.";
        await loadAdmin();
      });
      no.addEventListener("click", () => { adminState.confirm = ""; drawAdmin(); });
      actions.push(yes, no);
    } else {
      const rm = el("button", { type: "button", class: "ghost" }, ["Remove"]);
      rm.addEventListener("click", () => { adminState.confirm = item.app; adminState.open = ""; drawAdmin(); });
      actions.push(rm);
    }
  }
  return el("article", { class: "panel node ad-card" + (st.tone === "bad" ? " caution" : "") + (open ? " open" : "") }, [
    el("div", { class: "nd-top" }, [
      el("div", {}, [el("h2", {}, [spec.blurb]), el("p", { class: "node-name" }, [item.label])]),
      el("span", { class: "nd-role " + st.tone }, [el("i", { class: "ov-dot " + st.tone }), st.text]),
    ]),
    el("div", { class: "nd-tiles ad-tiles" }, [
      ndTile("Host", item.host || "–", ""),
      ndTile("Secret", item.configured ? item.secret : "–", item.configured ? "stored on this host" : "nothing stored"),
    ]),
    el("div", { class: "ad-actions" }, actions),
    open ? adminForm(item) : "",
  ]);
}

function drawAdmin() {
  const root = document.querySelector("#admin-root");
  const data = adminState.data;
  if (!root || !data) return;
  const done = data.connections.filter((c) => c.configured).length;
  root.replaceChildren(
    el("div", { class: "nd-strip" }, [
      el("span", { class: "nd-pulse " + (done === data.connections.length ? "ok" : "warn") }, [el("i", { class: "ov-dot " + (done === data.connections.length ? "ok" : "warn") }), done + " of " + data.connections.length + " connected"]),
      el("span", { class: "nd-stat" + (data.login_required ? "" : " warn-text") }, [data.notice]),
      data.login_required ? (() => { const b = el("button", { type: "button", class: "ghost" }, ["Sign out"]); b.addEventListener("click", signOut); return b; })() : "",
    ]),
    alertStrip(data.alerts),
    adminState.notice ? el("p", { class: "ad-toast", role: "status" }, [adminState.notice]) : "",
    el("div", { class: "ad-cards" }, data.connections.map(adminCard)),
  );
}

async function loadAdmin() {
  const response = await fetch("/api/admin", { cache: "no-store" });
  if (!response.ok) {
    const root = document.querySelector("#admin-root");
    const retry = el("button", { type: "button" }, ["Sign in"]);
    retry.addEventListener("click", loadAdmin);
    if (root) root.replaceChildren(el("section", { class: "panel" }, [
      el("div", { class: "panel-head" }, [el("h2", {}, ["Admin"])]),
      el("p", { class: "host" }, ["Sign in with the admin password to see and change connections."]),
      el("div", { class: "ap-tools" }, [retry]),
    ]));
    return;
  }
  adminState.data = await response.json();
  drawAdmin();
}

function alertStrip(info) {
  if (!info) return "";
  const on = (info.targets || []).length > 0;
  const kids = [el("span", { class: "nd-pulse " + (on ? "ok" : "idle") }, [el("i", { class: "ov-dot " + (on ? "ok" : "idle") }), on ? "Alerts to " + info.targets.join(" and ") : "Alerts off"])];
  if (on) {
    kids.push(el("span", { class: "nd-stat" }, [(info.level === "warn" ? "Outages and warnings" : "Outages only") + " · after " + info.confirm + " polls" + (info.link_percent ? " · links at " + info.link_percent + "% for " + info.link_minutes + " min" : "")]));
    const test = el("button", { type: "button", class: "ghost" }, ["Send test"]);
    test.addEventListener("click", async () => {
      test.disabled = true;
      const response = await fetch("/api/alerts/test", { method: "POST" });
      const body = await response.json().catch(() => ({}));
      adminState.notice = response.ok ? "Test alert sent" : body.error || "Test alert failed";
      test.disabled = false;
      drawAdmin();
    });
    kids.push(test);
  } else {
    kids.push(el("span", { class: "nd-stat" }, ["Set NTFY_URL or ALERT_WEBHOOK_URL in .env to get told when something goes down"]));
  }
  return el("div", { class: "nd-strip" }, kids);
}

async function signOut() {
  await rawFetch("/api/logout", { method: "POST" });
  adminState.data = null;
  loadAdmin();
}

function renderAdmin() {
  adminState.open = "";
  adminState.confirm = "";
  adminState.notice = "";
  adminState.error = "";
  page.replaceChildren(el("div", { class: "board", id: "admin-root" }));
  loadAdmin();
}

function render(data) {
  statusData = data;
  summary.textContent = data.summary.label;
  summary.className = "summary " + data.summary.tone;
  updated = data.updated ? new Date(data.updated).getTime() : null;
  if (!updated || Number.isNaN(updated)) {
    updated = null;
    fresh.textContent = "";
  } else {
    fresh.textContent = "Collected " + new Date(updated).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }
  markNav();
  if (location.pathname === "/admin") {
    if (!adminReady) {
      renderAdmin();
      adminReady = true;
    }
    tickClock();
    return;
  }
  adminReady = false;
  page.replaceChildren(activeDraw()(data));
  restoreApFilter();
  tickClock();
}

async function load() {
  try {
    const response = await fetch("/api/status", { cache: "no-store" });
    if (!response.ok) throw new Error("HTTP " + response.status);
    render(await response.json());
  } catch (err) {
    summary.textContent = "Status unread";
    summary.className = "summary bad";
  }
}

function themeNow() {
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}

function markTheme(theme) {
  document.querySelectorAll("[data-theme-choice]").forEach((button) => {
    const on = button.getAttribute("data-theme-choice") === theme;
    button.classList.toggle("on", on);
    button.setAttribute("aria-pressed", on ? "true" : "false");
  });
}

document.querySelectorAll("[data-theme-choice]").forEach((button) => {
  button.addEventListener("click", () => {
    const theme = button.getAttribute("data-theme-choice") === "light" ? "light" : "dark";
    if (theme === "light") document.documentElement.setAttribute("data-theme", "light");
    else document.documentElement.removeAttribute("data-theme");
    try { localStorage.setItem("hearth.theme", theme); } catch (err) {}
    markTheme(theme);
  });
});
markTheme(themeNow());

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && apDialog.id) closeAp();
});
markNav();
setInterval(tickClock, 1000);
tickClock();
load();
setInterval(load, 15000);
