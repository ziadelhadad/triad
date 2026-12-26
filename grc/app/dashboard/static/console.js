/* Cyber Pulse console: reads the GRC API every few seconds and redraws only when something changed. */
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const POLL_MS = 3000, MAX = 25;
const S = { risk: [], incidents: [], findings: [], conflicts: [], spofs: [], assets: [], models: [], maps: [], pick: null, from: "GDPR", to: "ISO27001" };
const FRAMEWORKS = ["ISO27001", "PCI-DSS", "GDPR", "PDPL", "NIST-800-53", "ISO42001"];
const band = s => s <= 5 ? "Low" : s <= 12 ? "Medium" : s <= 19 ? "High" : "Critical";
const meter = b => { const n = { Low: 1, Medium: 2, High: 3, Critical: 4 }[b] || 0;
  return `<span class="band"><i>${[1, 2, 3, 4].map(i => `<span class="${i <= n ? "x" : ""}"></span>`).join("")}</i>${esc(b)}</span>`; };
const num = n => +Number(n).toFixed(1);
const dur = s => s == null ? "–" : s < 60 ? `${Math.round(s)}s` : s < 3600 ? `${Math.floor(s / 60)}m ${Math.round(s % 60)}s` : `${num(s / 3600)}h`;
const mean = a => { const v = a.filter(x => x != null); return v.length ? v.reduce((x, y) => x + y, 0) / v.length : null; };
const words = s => esc(String(s || "").replace(/_/g, " "));
const name = id => S.assets.find(a => a.asset_id === id)?.name || id;
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const get = async p => { const r = await fetch(p); if (!r.ok) throw new Error(p); return r.json(); };
const view = () => ({ "#risk": "risk", "#red": "red", "#blue": "blue" })[location.hash] || "overview";
const SHAPE = { grc: '<path d="M50 0L100 94H0Z"/>', red: '<path d="M0 0H100V100H0Z"/>', blue: '<circle cx="50" cy="50" r="50"/>' };
const shape = k => `<svg viewBox="0 0 100 100" fill="currentColor" aria-hidden="true">${SHAPE[k]}</svg>`;

/* ---------- overview ---------- */
const moved = () => S.risk.filter(r => r.history.length > 1).sort((a, b) => b.history.length - a.history.length || b.inherent - a.inherent)[0];
const picked = () => S.risk.find(r => r.asset_id === S.pick) || moved() || S.risk[0];

function headline() {
  const m = moved();
  if (!m) return ["No attack recorded yet", "Risk sits at its starting level. Run the demo and this page follows along as findings and incidents arrive."];
  const h = m.history, first = h[0].score, peak = Math.max(...h.map(x => x.score)), last = h.at(-1).score;
  if (h.some(x => x.by === "blue") && last < peak) return [`Risk on the ${m.name} rose to ${num(peak)}, then fell to ${num(last)}`,
    `It started at ${num(first)} of 25. A verified Red finding raised it, and a Blue containment brought it down to ${band(last).toLowerCase()}.`];
  return [`Risk on the ${m.name} is up from ${num(first)} to ${num(last)}`, "Red has proved an attack works. No containment has been recorded for it yet."];
}
function overview() {
  const [h, sub] = headline(), v = S.findings.filter(f => f.exploit_status === "verified"), top = Math.max(0, ...v.map(f => f.cvss_score || 0));
  const d = mean(S.incidents.map(i => i.mttd_sec)), c = mean(S.incidents.map(i => i.mttc_sec)), worst = S.risk[0];
  return `<section class="lead"><h1>${esc(h)}</h1><p>${esc(sub)}</p></section>
  <section class="trio">
    <a class="g" href="#risk">${shape("grc")}<h3>GRC sets the priorities</h3><div class="fig">${S.risk.length}<small>assets</small></div><p>${worst ? `In scope for testing. The highest remaining risk is the ${esc(worst.name)}, at ${num(worst.residual)} of 25.` : ""}</p></a>
    <a class="r" href="#red">${shape("red")}<h3>Red proves the attack</h3><div class="fig">${v.length}<small>verified</small></div><p>${v.length ? `Worst one scores ${top} on CVSS. Each was confirmed by a fixed check, not by the AI.` : "No verified findings yet."}</p></a>
    <a class="b" href="#blue">${shape("blue")}<h3>Blue detects and contains</h3><div class="fig">${S.incidents.length ? dur(d).replace(/([a-z])/g, "<small>$1</small>") : 0}<small>${S.incidents.length ? "to detect" : "incidents"}</small></div><p>${S.incidents.length ? `${plural(S.incidents.length, "incident")}, contained in ${dur(c)} on average.` : "Nothing has been reported yet."}</p></a>
  </section>
  <section class="sec"><h2>Live risk register</h2><p class="sub">Pick an asset to see how its score moved and who moved it.</p>
    <div class="two"><div><h3 id="chartTitle"></h3><svg class="chart" id="steps" role="img"></svg></div>
    <div><div class="key"><span>Before controls</span><span class="f">Remaining</span><span style="margin-left:auto" class="x0">Scale 0 to 25</span></div><div class="reg">${S.risk.map(row).join("")}</div></div></div></section>
  <section class="sec"><h2>Latest incidents</h2>${incidentTable()}</section>`;
}
function row(r) {
  const a = r.residual / MAX * 100, b = r.inherent / MAX * 100;
  return `<button data-pick="${esc(r.asset_id)}" aria-pressed="${r === picked()}"><b>${esc(r.name)}</b>${meter(r.band)}
    <span class="track"><i style="left:${a}%;width:${b - a}%"></i>${b > a ? `<s style="left:${b}%"></s>` : ""}<u style="left:${a}%"></u></span>
    <span class="soft small">${b > a ? `${num(r.inherent)} before, ${num(r.residual)} remaining` : `${num(r.residual)}, no controls recorded`}</span></button>`;
}
function drawSteps() {
  const svg = $("#steps"), r = picked(); if (!svg || !r) return;
  const W = svg.clientWidth, H = svg.clientHeight, h = r.history, L = 34, B = H - 64, T = 26;
  const y = s => B - s / MAX * (B - T), slot = (W - L) / Math.max(h.length, 2), team = { grc: "GRC", red: "Red", blue: "Blue" };
  const cut = (s, n) => s.length > n ? s.slice(0, n - 1).trimEnd() + "…" : s;
  $("#chartTitle").textContent = r.name;
  svg.setAttribute("aria-label", h.map(x => `${team[x.by]}: ${num(x.score)}`).join(", "));
  let out = [[5, "Low"], [12, "Medium"], [19, "High"], [25, "Critical"]].map(([v, t]) => `<path d="M${L} ${y(v)}H${W}" stroke="var(--hair)"/><text class="s" x="0" y="${y(v) + 5}">${v}</text><text class="s" x="${W}" y="${y(v) + 17}" text-anchor="end">${t}</text>`).join("");
  h.forEach((p, i) => {
    const x = L + 8 + i * slot, w = Math.min(slot - 14, 230), top = y(p.score), col = `var(--${p.by})`;
    if (i) out += `<path d="M${x - slot + w} ${y(h[i - 1].score)}H${x}" stroke="var(--ink)" stroke-width="2" stroke-dasharray="3 5"/>`;
    out += `<rect x="${x}" y="${top}" width="${w}" height="${B - top}" fill="${col}"><title>${esc(p.cause)}</title></rect><text class="n" x="${x}" y="${top - 9}">${num(p.score)}</text>
      <text x="${x}" y="${B + 24}" font-weight="700">${team[p.by]}</text><text class="s" x="${x}" y="${B + 44}">${esc(cut(p.cause.replace(/_/g, " "), Math.floor(slot / 7.4)))}<title>${esc(p.cause)}</title></text>`;
  });
  if (h.length === 1) out += `<text class="s" x="${L + 8 + slot}" y="${B - 14}">Nothing has changed this score yet</text>`;
  svg.innerHTML = out + `<path d="M${L} ${B}H${W}" stroke="var(--ink)" stroke-width="2"/>`;
}
function incidentTable() {
  if (!S.incidents.length) return `<div class="none"><h3>No incidents yet</h3><p>Blue reports here once it detects something in the lab.</p></div>`;
  return `<div class="scroll" style="margin-top:20px"><table><thead><tr><th>Asset</th><th>Technique</th><th class="hide">Action</th><th class="num">Detected</th><th class="num">Contained</th><th class="num hide">Resolved</th></tr></thead><tbody>${S.incidents.slice().reverse().slice(0, 8).map(i =>
    `<tr><td><b>${esc(name(i.target_asset))}</b><br><span class="soft small">${esc(i.incident_id)}</span></td><td>${esc(i.mitre_technique_id)}</td><td class="hide">${words(i.containment_action)}</td><td class="num">${dur(i.mttd_sec)}</td><td class="num">${dur(i.mttc_sec)}</td><td class="num hide">${dur(i.mttr_sec)}</td></tr>`).join("")}</tbody></table></div>`;
}

/* ---------- risk and compliance ---------- */
function matrix() {
  let h = "";
  for (let l = 5; l; l--) { h += `<div class="ax">${l}</div>`;
    for (let i = 1; i <= 5; i++) { const here = S.risk.filter(r => r.likelihood === l && r.impact === i);
      h += `<div class="c ${here.length ? "on" : ""}" style="--w:${4 + l * i}%"><span>${l * i}</span><br>${here.map(r => esc(r.asset_id.replace("AST-", ""))).join("<br>")}</div>`; } }
  return `<div class="matrix">${h}<div class="ax"></div>${[1, 2, 3, 4, 5].map(i => `<div class="ax">${i}</div>`).join("")}</div><p class="small soft" style="margin-top:8px">Likelihood runs upward, impact runs to the right.</p>`;
}
function recovery() {
  const top = Math.max(...S.assets.map(a => a.mtd_minutes)), hrs = m => m < 60 ? `${m} min` : `${num(m / 60)} h`;
  return `<div class="time">${S.assets.slice().sort((a, b) => a.mtd_minutes - b.mtd_minutes).map(a => { const need = a.rto_minutes + a.wrt_minutes;
    return `<b>${esc(a.name)}</b><div class="bar"><span style="width:${Math.max(3, Math.sqrt(a.mtd_minutes / top) * 58)}%"><i style="width:${need / a.mtd_minutes * 100}%"></i></span>${hrs(need)} of ${hrs(a.mtd_minutes)}</div>`; }).join("")}</div>`;
}
function drawGraph() {
  const svg = $("#graph"); if (!svg || !S.assets.length) return;
  const W = svg.clientWidth, H = svg.clientHeight, phone = W < 640, by = Object.fromEntries(S.assets.map(a => [a.asset_id, a]));
  const depth = id => { const d = by[id]?.depends_on || []; return d.length ? 1 + Math.max(...d.map(depth)) : 0; };
  const cols = []; S.assets.forEach(a => (cols[depth(a.asset_id)] ||= []).push(a));
  const P = {}, n = cols.length;
  cols.forEach((c, i) => c.forEach((a, j) => { const u = (n - 1 - i + .5) / n, v = (j + .5) / c.length; P[a.asset_id] = phone ? [v * W, u * H - 14] : [u * W, v * H - 10]; }));
  const lines = S.assets.flatMap(a => a.depends_on.filter(d => P[d]).map(d => { const [x1, y1] = P[a.asset_id], [x2, y2] = P[d], mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
    return `<path d="M${x1} ${y1}C${phone ? `${x1} ${my} ${x2} ${my}` : `${mx} ${y1} ${mx} ${y2}`} ${x2} ${y2}" fill="none" stroke="var(--soft)" stroke-width="2"/>`; }));
  svg.innerHTML = lines.join("") + S.assets.map(a => { const s = S.spofs.find(x => x.asset_id === a.asset_id), [x, y] = P[a.asset_id], r = 13 + (s?.dependent_count || 0) * 7, hot = s?.is_spof;
    return `<g><path d="M${x} ${y - r}L${x + r} ${y + r * .8}H${x - r}Z" fill="${hot ? "var(--grc)" : "var(--bg)"}" stroke="var(--ink)" stroke-width="2.5"/><title>${esc(a.name)}</title><text x="${x}" y="${y + r * .8 + 19}" text-anchor="middle" font-weight="${hot ? 800 : 500}" ${phone ? 'style="font-size:11px"' : ""}>${esc(a.asset_id.replace("AST-", ""))}</text></g>`; }).join("");
}
const mapRows = () => S.maps.length ? S.maps.map(m => `<tr><td><b>${esc(m.source)}</b><br><span class="small soft">${esc(m.evidence?.source_text)}</span></td><td><b>${esc(m.target)}</b><br><span class="small soft">${esc(m.evidence?.target_text)}</span></td><td>${words(m.relationship)}<br><span class="small soft">${m.shared_concepts.map(words).join(", ")}</span></td></tr>`).join("") : `<tr><td colspan="3">These two share no concepts in the catalogue.</td></tr>`;
const select = (id, v) => `<select id="${id}">${FRAMEWORKS.map(f => `<option ${f === v ? "selected" : ""}>${f}</option>`).join("")}</select>`;

function risk() {
  const hot = S.spofs.filter(s => s.is_spof), late = S.assets.filter(a => a.rto_minutes + a.wrt_minutes > a.mtd_minutes);
  return `<section class="lead"><h1>Risk and compliance</h1><p>${plural(S.risk.length, "asset")} scored with ISO 27005 and NIST 800-30, as likelihood times impact.</p></section>
  <section class="sec" style="padding-top:0"><div class="two" style="margin-top:0"><div><h2 style="margin-bottom:18px">Where each asset sits before controls</h2>${matrix()}</div>
    <div><h2 style="margin-bottom:18px">Why</h2>${S.risk.map(r => `<div class="item"><div style="display:flex;justify-content:space-between;gap:12px"><b>${esc(r.name)}</b>${meter(r.band)}</div><p class="small soft">${r.drivers.length ? r.drivers.map(d => esc(d[0].toUpperCase() + d.slice(1).replace("->", " to ").replace(/_/g, " "))).join("<br>") : `Tier ${r.tier} asset at its starting likelihood.`}</p></div>`).join("")}</div></div></section>
  <section class="sec"><h2>${hot.length ? `If the ${esc(hot[0].name.toLowerCase())} fails, ${hot[0].dependent_count} services go with it` : "No single points of failure"}</h2><p class="sub">Lines show what depends on what. Bigger triangles carry more services, and yellow ones are single points of failure.</p><svg class="graph" id="graph" role="img" aria-label="Asset dependency graph"></svg></section>
  <section class="sec"><h2>${late.length ? `${plural(late.length, "asset")} can't recover in time` : "Every asset can recover inside its tolerated downtime"}</h2><p class="sub">Black is recovery plus work recovery time. Yellow is the longest outage the business can tolerate. Bar lengths use a square-root scale so the short ones stay visible.</p>${recovery()}</section>
  <section class="sec"><h2>Rules that pull against each other</h2>${S.conflicts.map(c => `<div class="item"><h3>${esc(c.source.replace(":", " "))} against ${esc(c.target.replace(":", " "))}</h3><p>${esc(c.reason)}</p></div>`).join("") || `<div class="none"><h3>No conflicts found</h3></div>`}</section>
  <section class="sec"><h2>Compare two frameworks</h2><form class="row" onsubmit="return false"><label>From ${select("mapFrom", S.from)}</label><label>To ${select("mapTo", S.to)}</label></form><div class="scroll"><table><thead><tr><th>Requirement</th><th>Matching control</th><th>Match</th></tr></thead><tbody id="mapBody">${mapRows()}</tbody></table></div></section>
  <section class="sec"><h2>Check a supplier clause</h2><p class="sub">Paste a line from a service agreement to find wording nobody can enforce.</p><form class="row" id="slaForm"><input id="sla" aria-label="Clause" value="Supplier will use reasonable efforts to restore service promptly."><button class="btn">Check clause</button></form><div id="slaOut" role="status"></div></section>
  <section class="sec"><h2>The AI models this platform runs</h2>${S.models.map(m => `<div class="item"><h3>${esc(m.model_id)}</h3><p>${esc(m.purpose)}</p><p class="soft">${esc(m.autonomy_boundary)}</p></div>`).join("")}</section>`;
}

/* ---------- red and blue ---------- */
function red() {
  const v = S.findings.filter(f => f.exploit_status === "verified").length;
  return `<section class="lead"><h1>${S.findings.length ? `${v} of ${plural(S.findings.length, "finding")} verified` : "No findings yet"}</h1><p>A finding counts as verified only when a fixed check saw the attack work. The language model never decides that.</p></section>
  <section class="sec" style="padding-top:0">${S.findings.slice().reverse().map(f => { const p = f.verified_poc || {}; return `<article class="finding"><div class="fhead"><div><h2>${esc(f.title).replace(/-&#62;/g, "→")}</h2>
      <p class="meta"><span>Asset</span>${esc(name(f.target_asset))}<span>Weakness</span>${esc(f.cwe_id)}<span>Technique</span>${esc(f.mitre_technique_id)}<span>STRIDE</span>${esc(f.stride_category)}<span>Status</span>${words(f.exploit_status)}</p></div><div class="fig">${esc(f.cvss_score)}<small>CVSS</small></div></div>
    ${f.chain?.length ? `<ol class="chain">${f.chain.map(s => `<li><h3>${esc(s.action)}</h3><p>${esc(s.cwe_id)}${s.mitre_technique_id ? ", " + esc(s.mitre_technique_id) : ""}</p><p>${esc(s.poc?.evidence || (s.verified ? "Verified" : "Not verified"))}</p></li>`).join("")}</ol>` : ""}
    <div class="proof">${p.request ? `<p><code>${esc(p.request.method)} ${esc(p.request.url)} ${esc(p.request.body || "")}</code></p>` : ""}${p.evidence ? `<p><b>Proof:</b> ${esc(p.evidence)}</p>` : ""}${p.replay_command ? `<p><b>Replay:</b> <code>${esc(p.replay_command)}</code></p>` : ""}</div></article>`; }).join("") || `<div class="none"><h3>Waiting for the Red agent</h3><p>Run the live demo from the project folder and findings will appear here by themselves.</p></div>`}</section>`;
}
function blue() {
  const m = k => mean(S.incidents.map(i => i[k]));
  return `<section class="lead"><h1>${S.incidents.length ? `Detected in ${dur(m("mttd_sec"))}, contained in ${dur(m("mttc_sec"))}` : "No incidents yet"}</h1><p>${S.incidents.length ? `Averages over ${plural(S.incidents.length, "incident")}. Mean time to resolve: ${dur(m("mttr_sec")) === "–" ? "none resolved yet" : dur(m("mttr_sec"))}.` : "Detection and response times appear once Blue reports an incident."}</p></section>
  <section class="sec" style="padding-top:0">${S.incidents.slice().reverse().map(i => { const e = i.explanation || {}, end = Math.max(i.mttd_sec || 0, i.mttc_sec || 0, i.mttr_sec || 0) || 1, w = s => `${(s || 0) / end * 78}%`, fmax = Math.max(...(e.top_features || []).map(f => Math.abs(f.contribution)), .01);
    return `<article class="finding inc"><h2>${esc(e.summary || i.incident_id)}</h2><p class="meta"><span>Incident</span>${esc(i.incident_id)}<span>Asset</span>${esc(name(i.target_asset))}<span>Technique</span>${esc(i.mitre_technique_id)}<span>Status</span>${words(i.residual_status)}${i.confidence != null ? `<span>Confidence</span>${Math.round(i.confidence * 100)}%` : ""}</p>
    <div class="resp"><div class="d" style="width:${w(i.mttd_sec)}">Detected ${dur(i.mttd_sec)}</div>${i.mttc_sec != null ? `<div class="c" style="width:${w(i.mttc_sec - (i.mttd_sec || 0))}">Contained ${dur(i.mttc_sec)}</div>` : ""}<div class="o">${i.mttr_sec != null ? `Resolved ${dur(i.mttr_sec)}` : "Not resolved yet"}</div></div>
    <p>${i.containment_action ? `Response: ${words(i.containment_action)}${i.containment_vendor ? ` on ${words(i.containment_vendor)}` : ""}${i.approved_by ? `, approved by ${esc(i.approved_by)}` : ""}.` : ""}</p>
    <div class="two"><div><h3>Evidence</h3>${(e.evidence || []).map(x => `<div class="item"><b>${esc(x.source)}</b><p><code>${esc(x.detail)}</code></p></div>`).join("") || `<p class="soft">None attached.</p>`}</div>
      <div><h3 style="margin-bottom:16px">What drove the alert</h3><div class="feat">${(e.top_features || []).map(f => `<span>${words(f.feature)}</span><div style="width:${Math.abs(f.contribution) / fmax * 100}%" ></div><span>${esc(f.contribution)}</span>`).join("")}</div><p class="soft small" style="margin-top:14px">${(e.rule_ids || []).map(esc).join(", ")}</p></div></div></article>`; }).join("") || `<div class="none"><h3>Waiting for Blue</h3><p>Run the live demo and the response timeline will fill in here.</p></div>`}</section>`;
}

/* ---------- shell ---------- */
const draw = () => { drawSteps(); drawGraph(); };
function render() {
  const v = view(); $("#main").innerHTML = { overview, risk, red, blue }[v]();
  $$("#tabs a").forEach(a => a.hash === "#" + v ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")); draw();
}
let seen = "", lastOk = "";
async function poll() {
  // Each part refreshes on its own: if one endpoint fails, the others still update and the old
  // data of the failed one stays on screen, labelled as old.
  const parts = ["risk/register", "incidents", "findings"];
  const res = await Promise.allSettled(parts.map(p => get("/api/v1/" + p)));
  const down = parts.filter((_, n) => res[n].status === "rejected");
  if (down.length < parts.length) {
    const [r, i, f] = [S.risk, S.incidents, S.findings].map((old, n) => res[n].status === "fulfilled" ? res[n].value : old);
    const now = JSON.stringify([r, i, f]), first = !seen;
    if (now !== seen) { const old = S.risk; seen = now; Object.assign(S, { risk: r, incidents: i, findings: f });
      if (first || !$("#main").contains(document.activeElement) || view() !== "risk") render();
      if (!first) r.forEach(x => { if (old.find(o => o.asset_id === x.asset_id)?.residual !== x.residual) $(`[data-pick="${CSS.escape(x.asset_id)}"]`)?.classList.add("fresh"); }); }
    if (down.length) $("#live").innerHTML = `<b>Partly connected.</b> Old data for ${down.map(p => p.split("/")[0]).join(", ")}. Retrying`;
    else { lastOk = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }); $("#live").innerHTML = `<b>Live</b><span>, updated</span> ${lastOk}`; }
  } else $("#live").innerHTML = `<b>Not connected.</b> Retrying${lastOk ? `. Data is from ${lastOk}` : ""}`;
  setTimeout(poll, POLL_MS);
}
const loadMaps = async () => { S.maps = await get(`/api/v1/mappings?source=${encodeURIComponent(S.from)}&target=${encodeURIComponent(S.to)}`).catch(() => []); if ($("#mapBody")) $("#mapBody").innerHTML = mapRows(); };
document.addEventListener("click", e => { const b = e.target.closest("[data-pick]"); if (!b) return;
  S.pick = b.dataset.pick; $$("[data-pick]").forEach(x => x.setAttribute("aria-pressed", x === b)); drawSteps(); });
document.addEventListener("change", e => { if (e.target.id === "mapFrom") S.from = e.target.value; else if (e.target.id === "mapTo") S.to = e.target.value; else return; loadMaps(); });
document.addEventListener("submit", async e => { if (e.target.id !== "slaForm") return; e.preventDefault();
  const d = await (await fetch("/api/v1/governance/sla-audit", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ clause: $("#sla").value }) })).json();
  let t = esc(d.clause); [...new Set(d.vague_terms.map(x => esc(x.term)))].forEach(w => (t = t.split(w).join(`<mark>${w}</mark>`)));
  $("#slaOut").innerHTML = `<div class="proof"><h3>${d.enforceable ? "This clause can be enforced" : "This clause can't be enforced"}</h3><p style="font-size:19px">${t}</p><p class="soft">${esc(d.recommendation)}</p></div>`; });
$("#themeToggle").addEventListener("click", () => { const r = document.documentElement, dark = r.dataset.theme ? r.dataset.theme === "dark" : matchMedia("(prefers-color-scheme:dark)").matches;
  localStorage.setItem("triad_theme", r.dataset.theme = dark ? "light" : "dark"); });
addEventListener("hashchange", () => { render(); scrollTo(0, 0); }); addEventListener("resize", draw); document.fonts?.ready.then(draw);
(async () => {
  const [a, c, s, m] = await Promise.all(["assets/profile", "conflicts", "spofs", "governance/ai-models"].map(p => get("/api/v1/" + p).catch(() => [])));
  Object.assign(S, { assets: a, conflicts: c, spofs: s, models: m }); await loadMaps(); poll();
})();
