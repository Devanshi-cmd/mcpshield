/* MCPShield "How it works": a small, data-driven animation engine.
 *
 * Scenarios are JSON files (static/scenarios/*.json): a list of steps, each
 * with a caption, an optional inspector payload and a list of actions from
 * a fixed vocabulary (packet, move, stage, shatter, relabel, node, chip, ov,
 * ov-step, ov-hide, wait). Every element a scenario needs is created up front,
 * and the timeline only tweens transform and opacity, so it can be played,
 * paused, scrubbed, sped up and stepped backwards reliably at 60 fps.
 *
 * Live mode replays real audit records (SSE) through the same scene.
 */
(function () {
  "use strict";
  if (!window.gsap) { console.error("GSAP failed to load"); return; }
  gsap.registerPlugin(MotionPathPlugin);

  const SVGNS = "http://www.w3.org/2000/svg";
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $ = (id) => document.getElementById(id);
  const root = $("how"), svg = $("scene"), staticLayer = $("layer-static"), dyn = $("layer-dynamic");
  const overlay = $("overlay"), tooltip = $("tooltip");
  const SPEEDS = [0.25, 0.5, 1, 2, 4];

  // ------------------------------------------------------------------ layout
  const Y = 300; // the pipeline's centre line
  const CLIENTS = [["claude-code", "Claude Code", "stdio", 160], ["claude-desktop", "Claude Desktop", "stdio", 300], ["agent", "Custom agent", "HTTP + API key", 440]];
  const UPSTREAMS = [["github", "GitHub", "HTTP", 140], ["filesystem", "Filesystem", "stdio", 250], ["db", "Database", "stdio", 360], ["malicious", "Malicious server", "stdio", 470]];
  const STAGES = [
    ["auth", "Auth", "key", 335], ["rate", "Rate limit", "timer", 435], ["policy", "Policy", "policy", 535],
    ["detect", "Detectors", "search", 667], ["audit", "Audit", "audit", 800],
  ];
  const CHIPS = ["normaliser", "poisoning", "shadowing", "injection", "dlp", "behaviour"];
  // bypass.* is the direct client→server connection used when the gateway is
  // switched off ("without MCPShield" replays); attacker is where stolen data lands.
  const A = { "gw.in": [262, Y], "gw.out": [878, Y], "quarantine": [667, 575], "gw.top": [570, 150], "bypass.l": [262, 72], "bypass.r": [878, 72], "attacker": [1032, 50] };
  CLIENTS.forEach(([id, , , y]) => (A["client:" + id] = [168, y]));
  UPSTREAMS.forEach(([id, , , y]) => (A["up:" + id] = [1032, y]));
  STAGES.forEach(([id, , , x]) => (A[id] = [x, Y]));
  CHIPS.forEach((id, i) => (A[id] = [667, 236 + i * 25]));

  const INFO = {
    auth: ["Authentication", "Every client has an identity: stdio clients get a configured one, HTTP clients send an API key (stored only as a hash). Unknown callers are rejected.", "DESIGN.md"],
    rate: ["Rate limit", "Token buckets per client, per upstream and per tool. Over the limit, the client gets a clear error with a retry hint.", "DESIGN.md"],
    policy: ["Policy engine", "Deny-by-default YAML rules on who, which server and tool, the arguments and the time. Actions: allow, deny with a reason, ask a human, or redact.", "POLICY.md"],
    detect: ["Threat detectors", "Normaliser + six detectors: tool poisoning, shadowing, response injection, data leaks (DLP), exfiltration chains, and rug-pull pins.", "DETECTORS.md"],
    audit: ["Audit log", "Every decision is written to a hash-chained log: each record stores the hash of the previous one, so edits and deletions are detectable.", "DESIGN.md"],
    normaliser: ["Normaliser", "Removes invisible characters, decodes Unicode tag smuggling and base64/hex blobs, and folds look-alike letters, so hidden instructions become visible.", "DETECTORS.md"],
    poisoning: ["Tool poisoning", "Scans tool descriptions and schemas for instructions aimed at the model: 'ignore previous instructions', fake <IMPORTANT> tags, secrecy, requests for secrets.", "DETECTORS.md"],
    shadowing: ["Shadowing", "Flags tools that collide with or impersonate another server's tools, or whose description tries to change how other tools behave.", "DETECTORS.md"],
    injection: ["Response injection", "Scans tool results for instructions aimed at the agent, then blocks them or wraps them as untrusted data.", "DETECTORS.md"],
    dlp: ["Data-leak prevention", "Finds API keys, tokens, private keys and passwords in arguments and results (patterns + entropy) and masks or blocks them.", "DETECTORS.md"],
    behaviour: ["Behaviour", "Links calls in a conversation: a read of a sensitive file followed by a call that sends data out is an exfiltration chain.", "DETECTORS.md"],
  };

  function el(tag, attrs, parent) {
    const e = document.createElementNS(SVGNS, tag);
    for (const k in attrs || {}) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function txt(parent, s, attrs) { const t = el("text", attrs, parent); t.textContent = s; return t; }
  // Icons come from the sprite in templates/_icons.html.
  function sico(parent, name, x, y, size, cls) {
    const u = el("use", { href: "#i-" + name, x, y, width: size, height: size, class: "sico " + (cls || "") }, parent);
    return u;
  }
  function ico(name, cls) { return `<svg class="ico ${cls || ""}" aria-hidden="true"><use href="#i-${name}"/></svg>`; }
  // Rough text width in the scene's units, for sizing pills and badges.
  function textW(s, per) { return [...String(s)].length * (per || 7); }
  function curve(a, b) {
    const dx = (b[0] - a[0]) / 2;
    return `C ${a[0] + dx} ${a[1]} ${b[0] - dx} ${b[1]} ${b[0]} ${b[1]}`;
  }
  function routePath(names) {
    const pts = names.map((n) => { const p = A[n]; if (!p) throw new Error("unknown anchor " + n); return p; });
    let d = `M ${pts[0][0]} ${pts[0][1]}`;
    for (let i = 1; i < pts.length; i++) {
      const a = pts[i - 1], b = pts[i];
      d += a[1] === b[1] || Math.abs(a[0] - b[0]) < 4 ? ` L ${b[0]} ${b[1]}` : " " + curve(a, b);
    }
    return { d, start: pts[0], end: pts[pts.length - 1] };
  }

  // ------------------------------------------------------------------ static scene
  const nodes = {}, stageEls = {}, S = {};
  function node(id, label, sub, cx, cy, evil, parent, icon) {
    const g = el("g", { class: "node" + (evil ? " evil" : ""), id: "node-" + id, tabindex: "0", role: "img", "aria-label": label }, parent || staticLayer);
    if (evil) el("rect", { class: "evil-glow", x: cx - 80, y: cy - 32, width: 160, height: 64, rx: 14 }, g);
    const glow = el("rect", { class: "subglow", x: cx - 80, y: cy - 32, width: 160, height: 64, rx: 14, filter: "url(#glow)" }, g);
    el("rect", { x: cx - 75, y: cy - 27, width: 150, height: 54, rx: 8 }, g);
    const name = txt(g, label, { class: "name", x: cx + (icon ? 10 : 0), y: cy - 2, "text-anchor": "middle" });
    if (icon) sico(g, icon, cx - 48, cy - 17, 18, "node-ico");
    txt(g, sub, { class: "sub", x: cx, y: cy + 15, "text-anchor": "middle" });
    nodes[id] = { g, glow, name, defaultLabel: label };
  }
  function buildStatic() {
    // Everything inside the gateway lives in one group, so "gateway OFF" can dim it.
    const gw = (S.gw = el("g", { id: "gw-group" }, staticLayer));
    S.frame = el("rect", { class: "gw-frame", x: 250, y: 108, width: 640, height: 400, rx: 10 }, gw);
    txt(gw, "MCPShield gateway", { class: "gw-title", x: 270, y: 134 });
    // wires
    CLIENTS.forEach(([id]) => el("path", { class: "path", d: routePath(["client:" + id, "gw.in"]).d, "marker-end": "url(#arrow)" }, staticLayer));
    UPSTREAMS.forEach(([id]) => el("path", { class: "path", d: routePath(["gw.out", "up:" + id]).d, "marker-end": "url(#arrow)" }, staticLayer));
    el("path", { class: "path", d: `M 262 ${Y} L 878 ${Y}` }, gw);
    // the direct connection, shown only while the gateway is off
    S.bypass = el("g", { class: "bypass", opacity: 0 }, staticLayer);
    el("path", { class: "bypass-path", d: routePath(["client:claude-code", "bypass.l", "bypass.r"]).d, "marker-end": "url(#arrow)" }, S.bypass);
    txt(S.bypass, "direct connection: nothing checks the traffic", { class: "bypass-label", x: 570, y: 62, "text-anchor": "middle" });
    // stages
    STAGES.forEach(([id, label, icon, x]) => {
      const tall = id === "detect";
      const w = tall ? 150 : 84, h = tall ? 188 : 70, y = tall ? 196 : Y - 35;
      const g = el("g", { class: "stage", id: "stage-" + id, tabindex: "0", role: "button", "aria-label": label + ": " + INFO[id][1] }, gw);
      const glow = el("rect", { class: "glow", x: x - w / 2 - 4, y: y - 4, width: w + 8, height: h + 8, rx: 14 }, g);
      el("rect", { class: "box", x: x - w / 2, y, width: w, height: h, rx: 8 }, g);
      if (tall) {
        sico(g, icon, x - 44, y + 6, 15, "stage-ico");
        txt(g, label, { class: "name", x: x + 9, y: y + 18, "text-anchor": "middle" });
      } else {
        sico(g, icon, x - 11, Y - 22, 22, "stage-ico");
        txt(g, label, { class: "name", x, y: Y + 22, "text-anchor": "middle" });
      }
      stageEls[id] = { g, glow, x, top: y };
      bindInfo(g, id);
    });
    CHIPS.forEach((id) => {
      const [x, y] = A[id];
      const g = el("g", { class: "stage chipbox", id: "stage-" + id, tabindex: "0", role: "button", "aria-label": INFO[id][0] }, gw);
      const glow = el("rect", { class: "subglow", x: x - 66, y: y - 11, width: 132, height: 22, rx: 6 }, g);
      el("rect", { x: x - 64, y: y - 10, width: 128, height: 20, rx: 6 }, g);
      txt(g, id, { x, y: y + 4, "text-anchor": "middle" });
      stageEls[id] = { g, glow, x: x + 66, top: y - 11, chip: true };
      bindInfo(g, id);
    });
    const q = el("g", { class: "quarantine", id: "quarantine" }, gw);
    el("rect", { x: 560, y: 545, width: 214, height: 60, rx: 8 }, q);
    txt(q, "QUARANTINE", { x: 667, y: 598, "text-anchor": "middle" });
    CLIENTS.forEach(([id, label, sub, y]) => node(id, label, sub, 92, y));
    UPSTREAMS.forEach(([id, label, sub, y]) => node(id, label, sub, 1108, y, id === "malicious"));
    // the attacker who receives stolen data (hidden until a scenario shows it)
    S.attacker = el("g", { class: "attacker", opacity: 0 }, staticLayer);
    node("attacker", "Attacker", "evil.example", 1108, 50, true, S.attacker, "attacker");
    // "GATEWAY OFF" stamp and the mode pill (top left)
    S.stamp = el("g", { class: "gw-off", opacity: 0 }, staticLayer);
    el("rect", { x: 400, y: 268, width: 340, height: 64, rx: 8, transform: "rotate(-6 570 300)" }, S.stamp);
    txt(S.stamp, "GATEWAY OFF", { x: 570, y: 312, "text-anchor": "middle", transform: "rotate(-6 570 300)" });
    S.modeOff = modePill("WITHOUT MCPShield", "off", "x");
    S.modeOn = modePill("WITH MCPShield", "on", "shield-check");
  }
  function modePill(label, cls, icon) {
    const g = el("g", { class: "mode-pill " + cls, opacity: 0 }, staticLayer);
    el("rect", { x: 14, y: 14, width: 214, height: 32, rx: 6 }, g);
    sico(g, icon, 30, 21, 18, "pill-ico");
    txt(g, label, { x: 134, y: 35, "text-anchor": "middle" });
    return g;
  }
  function resetStatic() {
    gsap.set(S.gw, { opacity: 1 });
    gsap.set([S.bypass, S.attacker, S.modeOff, S.modeOn], { opacity: 0 });
    gsap.set(S.stamp, { opacity: 0, scale: 1.5, transformOrigin: "50% 50%" });
  }

  // ------------------------------------------------------------------ inspector + tooltip
  function esc(s) { return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]); }
  function showInspect(title, json, highlight, yaml) {
    $("inspect-title").textContent = title || "";
    let html = json == null ? "" : esc(typeof json === "string" ? json : JSON.stringify(json, null, 2));
    for (const h of highlight || []) {
      const e = esc(h);
      if (e) html = html.split(e).join("<mark>" + e + "</mark>");
    }
    if (yaml) html += '<span class="yaml">' + esc(yaml) + "</span>";
    $("inspect-json").innerHTML = html;
  }
  function bindInfo(g, id) {
    const [title, text, doc] = INFO[id];
    const show = () => {
      const r = g.getBoundingClientRect(), w = $("scene-wrap").getBoundingClientRect();
      tooltip.innerHTML = `<b>${esc(title)}</b><br>${esc(text)}<br><a href="/docs/${doc}" target="_blank" rel="noopener">Read the docs →</a>`;
      tooltip.hidden = false;
      tooltip.style.left = Math.min(w.width - 290, Math.max(6, r.left - w.left + r.width / 2 - 140)) + "px";
      tooltip.style.top = Math.max(6, r.top - w.top - tooltip.offsetHeight - 8) + "px";
    };
    g.addEventListener("mouseenter", show);
    g.addEventListener("focus", show);
    g.addEventListener("mouseleave", () => setTimeout(() => { if (!tooltip.matches(":hover")) tooltip.hidden = true; }, 250));
    g.addEventListener("blur", () => (tooltip.hidden = true));
    g.addEventListener("click", () => showInspect(title, text + "\n\nDocs: docs/" + doc));
  }
  tooltip.addEventListener("mouseleave", () => (tooltip.hidden = true));

  // ------------------------------------------------------------------ dynamic elements
  function packetEl(id, kind, label, msg) {
    const g = el("g", { class: "packet " + kind, id: "pk-" + id, opacity: 0, tabindex: "0", role: "button", "aria-label": kind + " " + label }, dyn);
    const w = Math.max(44, 16 + label.length * 7.4);
    const r = el("rect", { x: -w / 2, y: -11, width: w, height: 22 }, g);
    const t = txt(g, label, { x: 0, y: 4, "text-anchor": "middle" });
    g.addEventListener("click", () => showInspect(`${kind}: ${label}`, msg || { label }, []));
    return { g, rect: r, text: t, w };
  }
  function badgeEl(stage, verdict, rule) {
    const s = stageEls[stage];
    const icon = { allow: "check", deny: "x", approval: "pause", redact: "pen", flag: "flag" }[verdict] || "alert";
    const label = rule || verdict;
    const w = 34 + textW(label, 6.6);
    const x = s.chip ? s.x + 4 : s.x - w / 2, y = s.chip ? s.top : s.top - 30;
    const g = el("g", { class: "badge-g " + verdict, opacity: 0 }, dyn);
    el("rect", { x, y, width: w, height: 22 }, g);
    sico(g, icon, x + 8, y + 4, 14, "badge-ico");
    txt(g, label, { x: x + 26 + (w - 34) / 2, y: y + 15, "text-anchor": "middle" });
    return g;
  }
  // A callout pinned near an anchor (e.g. "got your SSH key" by the attacker).
  function toastEl(anchor, text, verdict, dx, dy, icon) {
    const [ax, ay] = A[anchor];
    const pad = icon ? 22 : 0;
    const w = 22 + pad + textW(text, 7.2);
    const x = ax + (dx || 0) - w / 2, y = ay + (dy == null ? -48 : dy) - 13;
    const g = el("g", { class: "toast " + (verdict || "deny"), opacity: 0 }, dyn);
    el("rect", { x, y, width: w, height: 26, rx: 6 }, g);
    if (icon) sico(g, icon, x + 10, y + 5, 16, "toast-ico");
    txt(g, text, { x: x + pad + (w - pad) / 2, y: y + 17.5, "text-anchor": "middle" });
    return g;
  }
  function chipEl(text, bad, icon) {
    const g = el("g", { class: "chip" + (bad ? " bad" : ""), opacity: 0 }, dyn);
    const pad = icon ? 18 : 0;
    const w = 16 + pad + textW(text, 6.9);
    el("rect", { x: -w / 2, y: -11, width: w, height: 22 }, g);
    if (icon) sico(g, icon, -w / 2 + 7, -7, 14, "chip-ico");
    txt(g, text, { x: pad / 2, y: 4, "text-anchor": "middle" });
    return g;
  }

  // ------------------------------------------------------------------ overlay panels (HTML)
  const OV = {
    normaliser(data) {
      const parts = (data.segments || []).map((s) => {
        if (s.t != null) return esc(s.t);
        if (s.hidden) return `<span class="hid">⟦${esc(s.hidden)}⟧</span>`;
        if (s.tags) return `<span class="hid">⟦TAG⟧</span><span class="tagtext">${mark(s.tags, data.match)}</span>`;
        if (s.blob) return `<span class="blob">${esc(s.blob)}</span><span class="decoded">base64 → ${mark(s.decoded, data.match)}</span>`;
        return "";
      });
      return `<h4>${ico("search")} Normaliser <span class="tag">${esc(data.subject || "tool description")}</span></h4>
        <div class="line">${parts.join("")}</div>
        ${data.rule ? `<div class="rule"><span class="badge bad">${ico("flag")} ${esc(data.rule)}</span> ${esc(data.ruleText || "")}</div>` : ""}`;
    },
    lock(data) {
      const chars = [...(data.sha || "")].map((c) => `<span class="c" style="opacity:0">${c}</span>`).join("");
      return `<h4>${ico("pin")} Pin <span class="tag mono">${esc(data.tool)}</span></h4>
        <div class="icon"><span class="open">${ico("unlock")}</span><span class="closed" style="position:absolute;opacity:0">${ico("lock", "t-ok")}</span><span class="broken" style="position:absolute;opacity:0">${ico("lock-broken", "t-bad")}</span></div>
        <div class="sha">sha256: ${chars}</div>
        <div class="sha newsha" style="opacity:0;color:var(--bad)">now: ${esc(data.sha2 || "")} ≠ pinned</div>`;
    },
    diff(data) {
      const rows = (data.rows || []).map((r) => `<div class="${r.op === "change" ? "del" : ""}">${esc(r.l || "")}</div><div class="${r.op === "change" ? "add" : ""}">${esc(r.r || "")}</div>`).join("");
      return `<h4>${ico("diff")} Definition changed <span class="tag mono">${esc(data.tool || "")}</span></h4><div class="diffgrid"><div class="h">approved</div><div class="h">current</div>${rows}</div>`;
    },
    chain(data) {
      const blocks = (data.blocks || []).map((b, i) => `${i ? `<span class="link">${ico("link")}</span>` : ""}<div class="block" data-i="${i}"><b>#${i + 1} ${esc(b.t)}</b><span class="edit">${esc(b.o || "")}</span><span class="edit2" style="position:absolute;opacity:0;left:8px">${esc(b.o2 || "")}</span><br>prev ${esc(b.p)}<br>hash ${esc(b.h)}<span class="redwash"></span></div>`).join("");
      return `<h4>${ico("audit")} Audit log hash chain</h4><div class="chain">${blocks}</div><div class="rule"><span class="badge bad">${ico("x")} audit verify</span> ${esc(data.verdict || "")}</div>`;
    },
    timeline(data) {
      const evs = (data.events || []).map((e, i) => `<div class="ev ${e.kind || ""}" data-i="${i}" style="left:${e.x}%"><span>${esc(e.label)}</span><div class="dot"></div></div>`).join("");
      return `<h4>${ico("clock")} Conversation timeline <span class="tag">${esc(data.subject || "")}</span></h4><div class="tl"><div class="axis"></div>${evs}
        <svg viewBox="0 0 100 110" preserveAspectRatio="none"><path class="arc" style="opacity:0" d="M ${data.events[0].x} 66 Q ${(data.events[0].x + data.events[1].x) / 2} 10 ${data.events[1].x} 66" vector-effect="non-scaling-stroke"/></svg>
        <div class="verdict"><span class="badge bad">${ico("x")} ${esc(data.verdict || "")}</span></div></div>`;
    },
    card(data) {
      return `<h4><span class="timer"></span> ${ico("hourglass")} Approval needed</h4>
        <div><b class="mono">${esc(data.target)}</b> from <b>${esc(data.identity || "agent")}</b></div>
        <div class="muted">rule <code>${esc(data.rule || "")}</code>: ${esc(data.reason || "")}</div>
        <pre class="args">${esc(JSON.stringify(data.args || {}, null, 2))}</pre>
        <div class="actions"><button class="btn ok approve">${ico("check")} Approve</button><button class="btn bad">${ico("x")} Deny</button></div>
        <svg class="cursor" viewBox="0 0 18 18"><path d="M1 1 L1 15 L5 11 L8 17 L10 16 L7 10 L13 10 Z"/></svg>`;
    },
    tools(data) {
      const rows = (data.rows || []).map((r) => `<div class="toolrow"><span class="ns">${esc(r.up)}__</span>${esc(r.name)} <span class="muted">← ${esc(r.up)}</span></div>`).join("");
      return `<h4>${ico("layers")} Aggregated tools/list</h4>${rows}`;
    },
    // Intro card: who attacks, how, why the model's guardrails miss it, what MCPShield does.
    threat(data) {
      const rows = (data.rows || []).map((r) => `<div class="th-row ${esc(r.kind || "who")}"><span class="ic">${ico(r.icon || "alert")}</span><div><b>${esc(r.label)}</b><p>${esc(r.text)}</p></div></div>`).join("");
      return `<div class="th-top"><span class="th-num">${esc(data.num || "")}</span><span class="th-kicker">${esc(data.kicker || "")}</span></div>
        <h3>${esc(data.title || "")}</h3>${rows}`;
    },
    // The agent's reasoning, word by word, and its built-in guardrails checking it.
    brain(data) {
      const words = String(data.thought || "").split(" ").map((w) => `<span class="w">${esc(w)} </span>`).join("");
      return `<h4>${ico("brain")} Inside the agent's model <span class="tag">${esc(data.subject || "")}</span></h4>
        <div class="thought">“${words}”</div>
        <div class="guard"><div class="g-label">${ico("shield")} The model's own safety guardrails</div>
          <div class="g-bar"><span class="g-scan"></span></div>
          <div class="g-res">${ico("check")} ${esc(data.guard || "Nothing harmful requested")}</div></div>
        ${data.action ? `<div class="b-act">${ico("arrow-right")} so it calls <code>${esc(data.action)}</code></div>` : ""}`;
    },
    // Side-by-side ending: without vs with MCPShield.
    outcome(data) {
      const col = (cls, icon, title, items) => `<div class="oc ${cls}"><div class="oc-h">${ico(icon)} ${title}</div>${items.map((i) => `<div class="oc-i">${ico(cls === "off" ? "x" : "check")}<span>${esc(i)}</span></div>`).join("")}</div>`;
      return `<h4>${esc(data.title || "The difference")}</h4>
        <div class="oc-grid">${col("off", "attacker", "Without MCPShield", data.without || [])}${col("on", "shield-check", "With MCPShield", data.with || [])}</div>
        ${data.rule ? `<div class="oc-rule">${ico("shield-check")} stopped by <code>${esc(data.rule)}</code></div>` : ""}`;
    },
    // Labelled rows revealed one at a time; a value is a string or [[text, class], ...].
    rows(data) {
      const val = (v) => (Array.isArray(v) ? v.map(([t, c, i]) => `<span class="${esc(c || "")}">${i ? ico(i) + " " : ""}${esc(t)}</span>`).join("") : esc(v));
      const rows = (data.rows || []).map((r) => `<div class="rw ${esc(r.cls || "")}"><span class="k">${esc(r.k)}</span><span class="v">${val(r.v)}</span>${r.note ? `<span class="n">${esc(r.note)}</span>` : ""}</div>`).join("");
      return `<h4>${data.icon ? ico(data.icon) : ""} ${esc(data.title || "")}</h4><div class="rws">${rows}</div>`;
    },
    // Token bucket for rate limiting.
    bucket(data) {
      const toks = Array.from({ length: data.size || 5 }, (_, i) => `<span class="tok" data-i="${i}"></span>`).join("");
      return `<h4>${ico("timer")} Token bucket <span class="tag mono">${esc(data.key || "")}</span></h4>
        <div class="bucket-box"><div class="tokens">${toks}</div></div>
        <div class="b-meta">${esc(data.rate || "")}</div>
        <div class="b-deny"><span class="badge bad">${ico("ban")} ${esc(data.deny || "-31005 rate limited")}</span></div>`;
    },
  };
  function mark(text, match) {
    const e = esc(text || "");
    if (!match) return e;
    const m = esc(match);
    return e.split(m).join("<mark>" + m + "</mark>");
  }
  function ovEl(id, type, data, pos) {
    const d = document.createElement("div");
    d.className = "ov " + type;
    d.id = "ov-" + id;
    d.innerHTML = OV[type](data || {});
    Object.assign(d.style, { left: pos.left || "25%", top: pos.top || "8%", width: pos.width || "auto", maxWidth: pos.maxWidth || "62%" });
    overlay.appendChild(d);
    return d;
  }
  // per-type sub-animations (all transform/opacity)
  function ovStep(tl, d, type, step, a, at) {
    const q = (s) => Array.from(d.querySelectorAll(s));
    const pos = at;
    if (type === "normaliser") {
      if (step === "reveal") tl.to(q(".hid"), { opacity: 1, scale: 1, duration: 0.35, stagger: 0.08, ease: "back.out(2)" }, pos).to(q(".tagtext"), { opacity: 1, duration: 0.5 }, ">-0.1");
      if (step === "decode") tl.fromTo(q(".decoded"), { opacity: 0, y: -6 }, { opacity: 1, y: 0, duration: 0.6 }, pos).to(q(".blob"), { opacity: 0.45, duration: 0.4 }, "<");
      if (step === "match") tl.fromTo(q("mark"), { scale: 1 }, { scale: 1.12, duration: 0.25, yoyo: true, repeat: 3, transformOrigin: "50% 50%" }, pos).to(q(".rule"), { opacity: 1, duration: 0.4 }, "<");
    } else if (type === "lock") {
      if (step === "compute") tl.to(q(".c"), { opacity: 1, duration: 0.02, stagger: 0.02 }, pos);
      if (step === "lock") tl.to(q(".open"), { opacity: 0, duration: 0.25 }, pos).fromTo(q(".closed"), { opacity: 0, scale: 1.6 }, { opacity: 1, scale: 1, duration: 0.4, ease: "back.out(2)" }, "<");
      if (step === "break") tl.to(q(".icon"), { x: 6, duration: 0.05, repeat: 7, yoyo: true }, pos).to(q(".closed"), { opacity: 0, duration: 0.2 }).fromTo(q(".broken"), { opacity: 0, scale: 0.4 }, { opacity: 1, scale: 1.2, duration: 0.4 }, "<").to(q(".newsha"), { opacity: 1, duration: 0.4 }, "<");
    } else if (type === "diff") {
      if (step === "show") tl.to(q(".diffgrid div:not(.h)"), { opacity: 1, duration: 0.25, stagger: 0.05 }, pos);
    } else if (type === "chain") {
      if (step === "add") {
        const n = a.n == null ? 99 : a.n;
        const blocks = q(".block").slice(0, n), links = q(".link").slice(0, Math.max(0, n - 1));
        tl.fromTo(blocks, { opacity: 0, y: 10 }, { opacity: 1, y: 0, duration: 0.35, stagger: 0.3 }, pos).to(links, { opacity: 1, duration: 0.2, stagger: 0.3 }, "<0.2");
      }
      if (step === "tamper") {
        const b = q(".block")[a.index];
        tl.to(b.querySelector(".edit"), { opacity: 0, duration: 0.3 }, pos).to(b.querySelector(".edit2"), { opacity: 1, duration: 0.3 }, "<").fromTo(b, { rotation: -2 }, { rotation: 0, duration: 0.3 }, "<");
      }
      if (step === "redden") tl.to(q(".block").slice(a.index).map((b) => b.querySelector(".redwash")), { opacity: 0.32, duration: 0.3, stagger: 0.25 }, pos).to(q(".rule"), { opacity: 1, duration: 0.4 });
    } else if (type === "timeline") {
      if (step === "event") tl.fromTo(q(".ev")[a.index], { opacity: 0, y: -8 }, { opacity: 1, y: 0, duration: 0.4 }, pos);
      if (step === "link") tl.to(q(".arc"), { opacity: 1, duration: 0.5 }, pos);
      if (step === "verdict") tl.fromTo(q(".verdict"), { opacity: 0, scale: 0.6 }, { opacity: 1, scale: 1, duration: 0.4, ease: "back.out(2)" }, pos);
    } else if (type === "card") {
      if (step === "tick") tl.to(q(".timer"), { scale: 1.25, duration: 0.35, yoyo: true, repeat: 5, transformOrigin: "50% 50%" }, pos);
      if (step === "click") {
        const btn = d.querySelector(".approve"), cur = d.querySelector(".cursor");
        const bx = btn.offsetLeft + btn.offsetWidth / 2, by = btn.offsetTop + btn.offsetHeight / 2;
        tl.fromTo(cur, { opacity: 0, x: bx + 90, y: by - 70 }, { opacity: 1, x: bx, y: by, duration: 0.8, ease: "power2.inOut" }, pos)
          .to(btn, { scale: 0.9, duration: 0.1, yoyo: true, repeat: 1 });
      }
    } else if (type === "tools") {
      if (step === "show") tl.fromTo(q(".toolrow"), { opacity: 0, x: 30 }, { opacity: 1, x: 0, duration: 0.3, stagger: 0.12 }, pos);
      if (step === "prefix") tl.fromTo(q(".ns"), { opacity: 0, x: -6 }, { opacity: 1, x: 0, duration: 0.3, stagger: 0.1 }, pos);
    } else if (type === "threat") {
      if (step === "show") {
        tl.fromTo(q(".th-num, .th-kicker"), { opacity: 0, y: -6 }, { opacity: 1, y: 0, duration: 0.3, stagger: 0.1 }, pos)
          .fromTo(q("h3"), { opacity: 0, x: -12 }, { opacity: 1, x: 0, duration: 0.4 }, ">-0.1")
          .fromTo(q(".th-row"), { opacity: 0, x: 24 }, { opacity: 1, x: 0, duration: 0.45, stagger: 0.55, ease: "power2.out" }, ">")
          .fromTo(q(".th-row .ic"), { scale: 0.3 }, { scale: 1, duration: 0.4, stagger: 0.55, ease: "back.out(3)" }, "<");
      }
    } else if (type === "brain") {
      if (step === "think") tl.to(q(".w"), { opacity: 1, duration: 0.08, stagger: 0.06 }, pos);
      if (step === "check") {
        tl.to(q(".guard"), { opacity: 1, duration: 0.3 }, pos)
          .fromTo(q(".g-scan"), { scaleX: 0 }, { scaleX: 1, duration: 1.1, ease: "power1.inOut", transformOrigin: "0% 50%" })
          .fromTo(q(".g-res"), { opacity: 0, scale: 0.7 }, { opacity: 1, scale: 1, duration: 0.35, ease: "back.out(2.5)", transformOrigin: "0% 50%" });
      }
      if (step === "act") tl.fromTo(q(".b-act"), { opacity: 0, x: -10 }, { opacity: 1, x: 0, duration: 0.4 }, pos);
    } else if (type === "outcome") {
      if (step === "show") {
        tl.fromTo(q(".oc"), { opacity: 0, y: 12 }, { opacity: 1, y: 0, duration: 0.4, stagger: 0.25 }, pos)
          .fromTo(q(".off .oc-i"), { opacity: 0, x: -10 }, { opacity: 1, x: 0, duration: 0.3, stagger: 0.3 }, ">")
          .fromTo(q(".on .oc-i"), { opacity: 0, x: -10 }, { opacity: 1, x: 0, duration: 0.3, stagger: 0.3 }, ">")
          .fromTo(q(".oc-rule"), { opacity: 0, scale: 0.7 }, { opacity: 1, scale: 1, duration: 0.35, ease: "back.out(2)", transformOrigin: "50% 50%" }, ">");
      }
    } else if (type === "rows") {
      const rows = q(".rw");
      const pick = a.index == null ? rows : [rows[a.index]];
      if (step === "row") {
        tl.fromTo(pick, { opacity: 0, x: 16 }, { opacity: 1, x: 0, duration: 0.4, stagger: 0.45 }, pos);
        const strikes = pick.flatMap((r) => Array.from(r.querySelectorAll(".strike")));
        if (strikes.length) tl.fromTo(strikes, { opacity: 1 }, { opacity: 0.35, duration: 0.5, delay: 0.3 }, ">");
      }
      if (step === "flash") tl.fromTo(pick, { scale: 1 }, { scale: 1.04, duration: 0.18, yoyo: true, repeat: 3, transformOrigin: "0% 50%" }, pos);
    } else if (type === "bucket") {
      const toks = q(".tok");
      const range = toks.slice(a.from || 0, a.to == null ? toks.length : a.to);
      if (step === "take") tl.to(range, { opacity: 0.12, scale: 0.35, duration: 0.25, stagger: a.stagger || 0.3, ease: "power2.in" }, pos);
      if (step === "refill") tl.fromTo(range, { opacity: 0.12, scale: 0.35 }, { opacity: 1, scale: 1, duration: 0.4, stagger: 0.3, ease: "back.out(2.5)" }, pos);
      if (step === "deny") tl.fromTo(q(".bucket-box"), { x: 0 }, { x: 5, duration: 0.05, repeat: 7, yoyo: true }, pos).fromTo(q(".b-deny"), { opacity: 0, scale: 0.6 }, { opacity: 1, scale: 1, duration: 0.35, ease: "back.out(2)" }, "<");
    }
  }

  // ------------------------------------------------------------------ building a scenario timeline
  let tl = null, scenario = null, stepTimes = [], packets = {}, ovs = {}, current = -1;

  function clearScene() {
    if (tl) tl.kill();
    gsap.killTweensOf("*");
    dyn.replaceChildren();
    overlay.replaceChildren();
    packets = {}; ovs = {};
    resetStatic();
    Object.values(stageEls).forEach((s) => gsap.set(s.glow, { opacity: 0 }));
    Object.entries(nodes).forEach(([, n]) => { n.name.textContent = n.defaultLabel; gsap.set(n.glow, { opacity: 0 }); });
  }

  function glowPulse(t, target, at) {
    return t.fromTo(target, { opacity: 0 }, { opacity: 0.55, duration: 0.18, yoyo: true, repeat: 1, ease: "power1.inOut" }, at)
      .to(target, { opacity: 0.12, duration: 0.2 });
  }

  function addAction(t, a, at) {
    const pos = at;
    switch (a.do) {
      case "packet": {
        const p = packetEl(a.id, a.kind || "request", a.label || "", a.msg);
        packets[a.id] = p;
        const r = routePath(a.route);
        t.set(p.g, { x: r.start[0], y: r.start[1], opacity: 1 }, pos);
        t.to(p.g, { motionPath: { path: r.d }, duration: a.dur || 1.4, ease: "power1.inOut" }, ">");
        if (a.fade) t.to(p.g, { opacity: 0, duration: 0.3 });
        break;
      }
      case "move": {
        const p = packets[a.id];
        const r = routePath(a.route);
        t.to(p.g, { motionPath: { path: r.d }, duration: a.dur || 1.0, ease: "power1.inOut" }, pos);
        if (a.fade) t.to(p.g, { opacity: 0, duration: 0.3 });
        break;
      }
      case "hide": {
        const p = packets[a.id];
        t.to(p.g, { opacity: 0, duration: 0.3 }, pos);
        break;
      }
      case "stage": {
        const s = stageEls[a.stage];
        const b = badgeEl(a.stage, a.verdict || "allow", a.rule);
        glowPulse(t, s.glow, pos);
        t.fromTo(b, { opacity: 0, scale: 0.6, transformOrigin: "50% 50%" }, { opacity: 1, scale: 1, duration: 0.3, ease: "back.out(2)" }, "<");
        if (a.clear !== false) t.to(b, { opacity: 0, duration: 0.3 }, `+=${a.keep || 1.4}`);
        break;
      }
      case "shatter": {
        const p = packets[a.id];
        const [x, y] = A[a.where];
        const shards = [];
        for (let i = 0; i < 12; i++) shards.push(el("rect", { class: "shard", x: -4, y: -4, width: 8, height: 8, rx: 2, opacity: 0 }, dyn));
        t.to(p.g, { opacity: 0, scale: 1.4, duration: 0.15, transformOrigin: "50% 50%" }, pos);
        shards.forEach((sh, i) => {
          const ang = (i / shards.length) * Math.PI * 2;
          t.fromTo(sh, { x, y, opacity: 1, rotation: 0 }, { x: x + Math.cos(ang) * (40 + (i % 3) * 18), y: y + Math.sin(ang) * (40 + (i % 2) * 22), opacity: 0, rotation: 180 + i * 30, duration: 0.8, ease: "power2.out" }, "<");
        });
        break;
      }
      case "relabel": {
        const p = packets[a.id];
        const w2 = Math.max(44, 16 + a.label.length * 7.4);
        const r2 = el("rect", { x: -w2 / 2, y: -11, width: w2, height: 22, opacity: 0, rx: 5 }, p.g);
        r2.style.fill = a.flash === "redact" ? "var(--warn)" : "";
        const t2 = txt(p.g, a.label, { x: 0, y: 4, "text-anchor": "middle", opacity: 0 });
        t.to([p.rect, p.text], { opacity: 0, duration: 0.3 }, pos).to([r2, t2], { opacity: 1, duration: 0.3 }, "<")
          .fromTo(p.g, { scale: 1 }, { scale: 1.25, duration: 0.18, yoyo: true, repeat: 1, transformOrigin: "50% 50%" }, "<");
        break;
      }
      case "node": {
        const n = nodes[a.id];
        if (a.label) { const old = n.name.textContent; t.call(() => (n.name.textContent = a.label), null, pos); t.call(() => {}, null); n._old = old; }
        t.fromTo(n.glow, { opacity: 0 }, { opacity: 0.6, duration: 0.3, yoyo: true, repeat: (a.pulse || 1) * 2 - 1 }, pos);
        break;
      }
      case "chip": {
        const c = chipEl(a.text, a.bad, a.icon);
        const r = routePath(a.route);
        t.set(c, { x: r.start[0], y: r.start[1], opacity: 1 }, pos).to(c, { motionPath: { path: r.d }, duration: a.dur || 1.0, ease: "power1.inOut" }, ">");
        if (a.fade) t.to(c, { opacity: 0, duration: 0.3 });
        break;
      }
      case "ov": {
        const d = ovEl(a.id, a.type, a.data, a.pos || {});
        ovs[a.id] = { d, type: a.type };
        t.fromTo(d, { opacity: 0, scale: 0.92, y: 8 }, { opacity: 1, scale: 1, y: 0, duration: 0.4, ease: "back.out(1.6)" }, pos);
        break;
      }
      case "ov-step": {
        const o = ovs[a.id];
        ovStep(t, o.d, o.type, a.step, a, pos);
        break;
      }
      case "ov-hide": {
        const o = ovs[a.id];
        t.to(o.d, { opacity: 0, scale: 0.96, duration: 0.3 }, pos);
        break;
      }
      case "wait":
        t.to({}, { duration: a.dur || 0.5 }, pos);
        break;
      case "mode": {
        // "off": dim the gateway and open the direct connection; "on": restore it.
        const off = a.mode === "off";
        t.to(S.gw, { opacity: off ? 0.14 : 1, duration: 0.7 }, pos)
          .to(S.bypass, { opacity: off ? 1 : 0, duration: 0.5 }, "<")
          .to(S.stamp, { opacity: off ? 1 : 0, scale: off ? 1 : 1.5, duration: 0.45, ease: off ? "back.out(2)" : "power1.in", transformOrigin: "50% 50%" }, "<0.2")
          .to(S.modeOff, { opacity: off ? 1 : 0, duration: 0.4 }, "<")
          .to(S.modeOn, { opacity: off ? 0 : 1, duration: 0.4 }, "<");
        if (!off) t.fromTo(S.frame, { opacity: 1 }, { opacity: 0.4, duration: 0.2, yoyo: true, repeat: 3 }, "<");
        break;
      }
      case "attacker": {
        const show = a.show !== false;
        t.to(S.attacker, { opacity: show ? 1 : 0, duration: 0.5 }, pos);
        if (show) t.fromTo(nodes.attacker.glow, { opacity: 0 }, { opacity: 0.6, duration: 0.3, yoyo: true, repeat: 3 }, "<");
        break;
      }
      case "toast": {
        const g = toastEl(a.anchor, a.text, a.verdict, a.dx, a.dy, a.icon);
        if (a.id) packets[a.id] = { g };
        t.fromTo(g, { opacity: 0, scale: 0.5, transformOrigin: "50% 50%" }, { opacity: 1, scale: 1, duration: 0.4, ease: "back.out(2.2)" }, pos);
        if (a.clear !== false) t.to(g, { opacity: 0, duration: 0.3 }, `+=${a.keep || 1.8}`);
        break;
      }
      default:
        console.warn("unknown action", a.do);
    }
  }

  function build(sc) {
    clearScene();
    scenario = sc;
    for (const [id, label] of Object.entries(sc.labels || {})) if (nodes[id]) { nodes[id].name.textContent = label; }
    tl = gsap.timeline({ paused: true, onUpdate: onUpdate, onComplete: () => { root.dataset.state = "ended"; setPlayIcon(); } });
    stepTimes = [];
    sc.steps.forEach((step, i) => {
      tl.addLabel("s" + i);
      stepTimes.push(tl.duration());
      // `at` places an action explicitly; "@" stands for this step's start ("@+=0.6").
      (step.actions || []).forEach((a, j) => addAction(tl, a, a.at ? a.at.replace("@", "s" + i) : j === 0 ? "s" + i : (a.with ? "<" : ">")));
      tl.to({}, { duration: step.hold != null ? step.hold : 1.2 });
    });
    tl.timeScale(SPEEDS[Number($("speed").value)]);
    current = -1;
    onUpdate();
    root.dataset.state = "ready";
    setPlayIcon();
  }

  // Step i spans (stepTimes[i], end(i)]. Paused exactly at a boundary, the
  // caption belongs to the step that just finished playing.
  function end(i) { return i + 1 < stepTimes.length ? stepTimes[i + 1] : tl.duration(); }
  function stepAt(time) {
    let s = 0;
    for (let i = 0; i < stepTimes.length; i++) if (time > stepTimes[i] + 1e-4) s = i;
    return s;
  }
  function onUpdate() {
    if (!tl) return;
    $("scrub").value = String(Math.round(tl.progress() * 1000));
    const s = stepAt(tl.time());
    if (s !== current) {
      current = s;
      const step = scenario.steps[s];
      $("caption").textContent = step.caption;
      $("step-count").textContent = `step ${s + 1} / ${scenario.steps.length}`;
      if (step.inspect) showInspect(step.inspect.title, step.inspect.json, step.inspect.highlight, step.inspect.yaml);
    }
  }

  // ------------------------------------------------------------------ controls
  let reducedTimer = null;
  let autoplay = !reduced; // the first scenario starts by itself, once, when the diagram is on screen
  // Not tl.isActive(): that stays false until the first frame after play() is drawn.
  function isPlaying() { return Boolean(reducedTimer || (tl && !tl.paused() && tl.progress() < 1)); }
  function setPlayIcon() {
    const playing = isPlaying();
    $("btn-play").innerHTML = ico(playing ? "pause" : "play");
    $("btn-play").setAttribute("aria-label", playing ? "Pause (space)" : "Play (space)");
  }
  function play() {
    if (!tl || live) return;
    if (tl.progress() >= 1) { tl.pause(0); root.dataset.state = "ready"; }
    root.dataset.state = "playing";
    if (reduced) {
      // static frames, same captions: jump step by step without tweening
      const next = () => {
        const t = tl.time();
        const s = stepAt(t);
        if (t >= tl.duration() - 1e-4) { stopReduced(); root.dataset.state = "ended"; return; }
        const atEnd = t > 0 && Math.abs(t - end(s)) < 1e-3;
        tl.seek(t < 1e-4 ? end(0) : atEnd ? end(Math.min(s + 1, stepTimes.length - 1)) : end(s));
        onUpdate();
        if (tl.time() >= tl.duration() - 1e-4) { stopReduced(); root.dataset.state = "ended"; }
      };
      next();
      reducedTimer = setInterval(next, 2600 / SPEEDS[Number($("speed").value)]);
    } else tl.play();
    setPlayIcon();
  }
  function stopReduced() { if (reducedTimer) { clearInterval(reducedTimer); reducedTimer = null; } setPlayIcon(); }
  function pause() { if (tl) tl.pause(); stopReduced(); if (root.dataset.state === "playing") root.dataset.state = "paused"; setPlayIcon(); }
  function toggle() { autoplay = false; isPlaying() ? pause() : play(); }
  function stepFwd() {
    if (!tl) return;
    autoplay = false;
    pause();
    const t = tl.time();
    const s = stepAt(t);
    const atEnd = t > 0 && Math.abs(t - end(s)) < 1e-3;
    const target = t < 1e-4 ? end(0) : atEnd ? (s + 1 < stepTimes.length ? end(s + 1) : end(s)) : end(s);
    if (reduced) { tl.seek(target); onUpdate(); return; }
    tl.tweenTo(target, { onComplete: () => { onUpdate(); setPlayIcon(); } });
  }
  function stepBack() {
    if (!tl) return;
    autoplay = false;
    pause();
    const t = tl.time();
    const s = stepAt(t);
    // back to the end of the previous step (its final frame), or the very start
    tl.seek(s > 0 && t - stepTimes[s] > 1e-3 ? stepTimes[s] : s > 1 ? stepTimes[s - 1] : 0);
    onUpdate();
  }

  $("btn-play").addEventListener("click", toggle);
  $("btn-fwd").addEventListener("click", stepFwd);
  $("btn-back").addEventListener("click", stepBack);
  $("btn-restart").addEventListener("click", () => { if (!tl) return; pause(); tl.pause(0); onUpdate(); root.dataset.state = "ready"; play(); });
  $("scrub").addEventListener("input", (e) => { if (!tl) return; autoplay = false; pause(); tl.progress(Number(e.target.value) / 1000); onUpdate(); });
  $("speed").addEventListener("input", (e) => {
    const v = SPEEDS[Number(e.target.value)];
    $("speed-out").textContent = v + "×";
    e.target.setAttribute("aria-valuetext", v + "x");
    if (tl) tl.timeScale(v);
    if (reducedTimer) { stopReduced(); play(); }
  });
  document.addEventListener("keydown", (e) => {
    if (e.target.matches("input[type=text], textarea")) return;
    if (e.code === "Space" && !e.target.matches("button, input[type=range]")) { e.preventDefault(); toggle(); }
    else if (e.code === "ArrowRight" && !e.target.matches("input[type=range]")) { e.preventDefault(); stepFwd(); }
    else if (e.code === "ArrowLeft" && !e.target.matches("input[type=range]")) { e.preventDefault(); stepBack(); }
  });

  // ------------------------------------------------------------------ scenarios list
  let scenarios = [];
  async function loadScenarios() {
    const names = await (await fetch("/api/scenarios", { credentials: "same-origin" })).json();
    scenarios = await Promise.all(names.map(async (n) => ({ id: n, ...(await (await fetch(`/static/scenarios/${n}.json`)).json()) })));
    const list = $("scenario-list");
    let group = null;
    scenarios.forEach((sc, i) => {
      if (sc.group && sc.group !== group) {
        group = sc.group;
        const h = document.createElement("li");
        h.className = "group";
        h.setAttribute("role", "presentation");
        h.textContent = group;
        list.appendChild(h);
      }
      const li = document.createElement("li");
      li.textContent = sc.title;
      if (sc.tag) {
        const tag = document.createElement("span");
        tag.className = "sc-tag";
        tag.textContent = sc.tag;
        li.appendChild(tag);
      }
      li.tabIndex = 0;
      li.setAttribute("role", "option");
      li.dataset.id = sc.id;
      li.addEventListener("click", () => pick(i));
      li.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); pick(i); } });
      list.appendChild(li);
    });
    const want = new URLSearchParams(location.search).get("scenario");
    const start = autoplay;
    select(Math.max(0, scenarios.findIndex((s) => s.id === want)));
    autoplay = start;
    root.dataset.loaded = String(scenarios.length);
    const seen = new IntersectionObserver((entries) => {
      if (!entries.some((e) => e.isIntersecting)) return;
      seen.disconnect();
      if (autoplay) { autoplay = false; play(); }
    }, { threshold: 0.4 });
    seen.observe($("scene-scroll"));
  }
  // Choosing a scenario plays it; with reduced motion it waits for the play button.
  function pick(i) { select(i); if (!reduced) play(); }
  function select(i) {
    autoplay = false;
    if (live) setLive(false);
    document.querySelectorAll("#scenario-list li[role=option]").forEach((li, j) => li.setAttribute("aria-selected", String(i === j)));
    build(scenarios[i]);
    showInspect(scenarios[i].title, scenarios[i].summary || "");
  }
  window.mcpshieldHow = { select: (id) => select(scenarios.findIndex((s) => s.id === id)), play, pause, get state() { return root.dataset.state; }, get scenarios() { return scenarios.map((s) => s.id); } };

  // ------------------------------------------------------------------ live mode
  let live = false, es = null, queue = [], running = 0, dropped = 0;
  const liveSlots = { clients: {}, ups: {} };
  function slot(map, name, ids) {
    if (map[name]) return map[name];
    const used = Object.values(map);
    const free = ids.find((id) => !used.includes(id)) || ids[Object.keys(map).length % ids.length];
    map[name] = free;
    return free;
  }
  function setLive(on) {
    autoplay = false;
    live = on;
    $("live-toggle").checked = on;
    pause();
    if (on) {
      clearScene();
      $("caption").textContent = "Live: every request passing through the gateway right now is animated here.";
      $("step-count").textContent = "live";
      liveSlots.clients = {}; liveSlots.ups = {};
      es = new EventSource("/events/audit");
      es.addEventListener("audit", (e) => enqueue(JSON.parse(e.data)));
      root.dataset.state = "live";
    } else {
      if (es) es.close();
      es = null; queue = []; dropped = 0;
      $("live-counter").hidden = true;
      if (scenarios.length) select(Math.max(0, scenarios.findIndex((s) => s.id === (scenario && scenario.id))));
    }
  }
  $("live-toggle").addEventListener("change", (e) => setLive(e.target.checked));
  function enqueue(rec) {
    if (rec.kind === "system") return;
    queue.push(rec);
    if (queue.length > 12) { dropped += queue.length - 12; queue = queue.slice(-12); }
    const c = $("live-counter");
    c.hidden = dropped === 0;
    c.textContent = `+${dropped} batched (busy)`;
    pump();
  }
  function pump() {
    while (running < 3 && queue.length) { running++; animateRecord(queue.shift()); }
  }
  function blockingStage(rec) {
    const code = rec.error_code, rule = rec.rule_id || "";
    if (code === -31000) return "auth";
    if (code === -31005) return "rate";
    if (code === -31001 || code === -31002 || code === -31003) return "policy";
    if (rec.outcome === "blocked" || rec.outcome === "quarantined") {
      if (rule.startsWith("poison")) return "poisoning";
      if (rule.startsWith("shadow")) return "shadowing";
      if (rule.startsWith("inject")) return "injection";
      if (rule.startsWith("dlp")) return "dlp";
      if (rule.startsWith("behaviour")) return "behaviour";
      return "detect";
    }
    return null;
  }
  function animateRecord(rec) {
    const t = gsap.timeline({ onComplete: () => { t.kill(); cleanup.forEach((n) => n.remove()); running--; pump(); } });
    const cleanup = [];
    const client = slot(liveSlots.clients, rec.identity || "client", CLIENTS.map((c) => c[0]));
    nodes[client].name.textContent = (rec.identity || "client").slice(0, 18);
    const upName = rec.upstream || (rec.target || "").split("__")[0] || "";
    const up = upName ? slot(liveSlots.ups, upName, UPSTREAMS.map((u) => u[0])) : null;
    if (up) nodes[up].name.textContent = upName.slice(0, 18);
    const label = (rec.target || rec.method || "?").split("__").pop().slice(0, 22);
    const block = blockingStage(rec);
    const msg = { seq: rec.seq, identity: rec.identity, method: rec.method, target: rec.target, outcome: rec.outcome, rule: rec.rule_id, reason: rec.reason, findings: rec.findings };
    if (rec.kind === "tool_review") {
      const c = chipEl(label, true); cleanup.push(c);
      const r = routePath([up ? "up:" + up : "gw.out", "detect", "quarantine"]);
      t.set(c, { x: r.start[0], y: r.start[1], opacity: 1 }).to(c, { motionPath: { path: r.d }, duration: 1.4 });
      const b = badgeEl(block || "poisoning", "deny", rec.rule_id); cleanup.push(b);
      t.fromTo(b, { opacity: 0 }, { opacity: 1, duration: 0.3 }, "-=0.6").to([b, c], { opacity: 0, duration: 0.4 }, "+=1.2");
      showInspect("live: tool quarantined", msg, [rec.rule_id || ""]);
      return;
    }
    const p = packetEl("live" + rec.seq, "request", label, msg); cleanup.push(p.g);
    const order = ["auth", "rate", "policy", "detect", "audit"];
    const stopAt = block ? (CHIPS.includes(block) ? "detect" : block) : null;
    const path = ["client:" + client, "gw.in"];
    for (const s of order) { path.push(s); if (s === stopAt) break; }
    const r = routePath(path);
    t.set(p.g, { x: r.start[0], y: r.start[1], opacity: 1 }).to(p.g, { motionPath: { path: r.d }, duration: 1.6, ease: "power1.inOut" });
    if (block) {
      const b = badgeEl(block, rec.error_code === -31002 || rec.error_code === -31003 ? "approval" : "deny", rec.rule_id); cleanup.push(b);
      glowPulse(t, stageEls[block].glow, ">");
      t.fromTo(b, { opacity: 0 }, { opacity: 1, duration: 0.25 }, "<");
      const [x, y] = A[stopAt];
      const shards = [];
      for (let i = 0; i < 8; i++) { const sh = el("rect", { class: "shard", x: -4, y: -4, width: 8, height: 8, opacity: 0 }, dyn); shards.push(sh); cleanup.push(sh); }
      t.to(p.g, { opacity: 0, duration: 0.15 }, "<");
      shards.forEach((sh, i) => { const ang = (i / 8) * Math.PI * 2; t.fromTo(sh, { x, y, opacity: 1 }, { x: x + Math.cos(ang) * 46, y: y + Math.sin(ang) * 46, opacity: 0, duration: 0.7 }, "<"); });
      const e = packetEl("liveerr" + rec.seq, "error", "error", msg); cleanup.push(e.g);
      const back = routePath([stopAt, "gw.in", "client:" + client]);
      t.set(e.g, { x, y, opacity: 1 }).to(e.g, { motionPath: { path: back.d }, duration: 1.2 }).to([e.g, b], { opacity: 0, duration: 0.3 });
    } else {
      const verdict = rec.outcome === "redacted" ? "redact" : rec.outcome === "wrapped" || rec.outcome === "flagged" ? "flag" : "allow";
      if (verdict !== "allow") {
        const chip = rec.outcome === "wrapped" ? "injection" : "dlp";
        const b = badgeEl(chip, verdict, rec.rule_id); cleanup.push(b);
        glowPulse(t, stageEls[chip].glow, "-=0.6");
        t.fromTo(b, { opacity: 0 }, { opacity: 1, duration: 0.25 }, "<").to(b, { opacity: 0, duration: 0.3 }, "+=1");
      }
      if (up) {
        const out = routePath(["audit", "gw.out", "up:" + up]);
        t.to(p.g, { motionPath: { path: out.d }, duration: 0.9 });
        const back = routePath(["up:" + up, "gw.out", "gw.in", "client:" + client]);
        const resp = packetEl("liveresp" + rec.seq, "response", "result", msg); cleanup.push(resp.g);
        t.to(p.g, { opacity: 0, duration: 0.15 }).set(resp.g, { x: back.start[0], y: back.start[1], opacity: 1 }).to(resp.g, { motionPath: { path: back.d }, duration: 1.6 }).to(resp.g, { opacity: 0, duration: 0.3 });
      } else {
        t.to(p.g, { opacity: 0, duration: 0.3 });
      }
    }
    if (rec.outcome !== "allowed") showInspect(`live #${rec.seq}: ${rec.outcome}`, msg, [rec.rule_id || ""]);
  }

  // ------------------------------------------------------------------ boot
  buildStatic();
  loadScenarios().catch((e) => { console.error(e); $("caption").textContent = "Could not load scenarios: " + e; });

  // On a phone the diagram is wider than the screen: keep the message that just moved in view,
  // unless the visitor is scrolling it themselves.
  const scroller = $("scene-scroll");
  let seenX = new Map(), touchedAt = 0;
  for (const type of ["pointerdown", "touchmove", "wheel"]) scroller.addEventListener(type, () => (touchedAt = Date.now()), { passive: true });
  setInterval(() => {
    if (document.hidden || scroller.scrollWidth <= scroller.clientWidth) return;
    const left = scroller.getBoundingClientRect().left - scroller.scrollLeft;
    const nowX = new Map();
    let target = null;
    for (const node of scroller.querySelectorAll(".packet")) {
      if (+getComputedStyle(node).opacity < 0.3) continue;
      const box = node.getBoundingClientRect(), x = box.left - left + box.width / 2;
      nowX.set(node, x);
      if (!seenX.has(node) || Math.abs(seenX.get(node) - x) > 3) target = x;
    }
    seenX = nowX;
    if (target === null || Date.now() - touchedAt < 4000) return;
    scroller.scrollTo({ left: target - scroller.clientWidth / 2, behavior: reduced ? "auto" : "smooth" });
  }, 250);
})();
