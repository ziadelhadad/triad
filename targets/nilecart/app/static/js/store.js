/* NileCart storefront SPA.
 *
 * IMPORTANT (exercise target): this app is DELIBERATELY vulnerable and must stay that way.
 *  - Product reviews are injected with innerHTML on purpose -> stored XSS (CWE-79).
 *  - Login posts straight to /api/login, which accepts the ' OR '1'='1 bypass (CWE-89).
 *  - Order lookup lets you fetch ANY order id with your session -> BOLA (CWE-639).
 *  - Checkout forwards a raw quantity, so a negative value credits the wallet (CWE-840).
 *  - The support chat posts to /api/chat, which is prompt-injectable (LLM01).
 * Do not "fix" these here; they are the findings the Red agent proves and Blue detects.
 */
const $ = (s, r = document) => r.querySelector(s);
const api = (p, opts) => fetch(p, opts).then(r => r.json());
const money = n => "$" + Number(n).toFixed(2);
const state = { products: [], cart: JSON.parse(localStorage.getItem("nc_cart") || "[]"),
                session: localStorage.getItem("nc_sid") || "", lastReviewId: null };

/* ---------- product artwork (inline SVG, no external images) ---------- */
function art(hue, w = 600, h = 450) {
  const a = `hsl(${hue} 85% 66%)`, b = `hsl(${(hue + 40) % 360} 80% 46%)`;
  return `data:image/svg+xml,` + encodeURIComponent(
    `<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 ${w} ${h}'>
      <defs><linearGradient id='g' x1='0' y1='0' x2='1' y2='1'>
        <stop offset='0' stop-color='${a}'/><stop offset='1' stop-color='${b}'/></linearGradient></defs>
      <rect width='${w}' height='${h}' fill='url(#g)'/>
      <circle cx='${w*0.76}' cy='${h*0.26}' r='${h*0.34}' fill='rgba(255,255,255,0.16)'/>
      <rect x='${w*0.16}' y='${h*0.46}' width='${w*0.52}' height='${h*0.3}' rx='22' fill='rgba(255,255,255,0.22)'/>
      <rect x='${w*0.16}' y='${h*0.3}' width='${w*0.3}' height='${h*0.1}' rx='10' fill='rgba(255,255,255,0.28)'/>
    </svg>`);
}

/* ---------- small helpers ---------- */
function toast(msg) {
  const t = $("#toast"); t.textContent = msg; t.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => (t.hidden = true), 2200);
}
function saveCart() {
  localStorage.setItem("nc_cart", JSON.stringify(state.cart));
  const n = state.cart.reduce((s, i) => s + i.qty, 0);
  const c = $("#cartCount"); c.textContent = n; c.hidden = n === 0;
}
function stars(r) { const f = Math.round(r); return "★".repeat(f) + "☆".repeat(5 - f); }
function esc(s) { const d = document.createElement("div"); d.textContent = s; return d.innerHTML; }

/* ---------- views ---------- */
function viewHome() {
  const picks = state.products.slice(0, 4);
  return `
  <section class="hero">
    <h1>Smart gear for a calmer, faster desk.</h1>
    <p>Audio, keyboards and desk essentials — engineered by NileCart. Free shipping on the lab network.</p>
    <a class="btn btn-primary" href="#/shop">Shop the catalogue →</a>
    <div class="hero-badges">
      <span class="hero-badge">⚡ 2-day lab delivery</span>
      <span class="hero-badge">↩ 30-day returns</span>
      <span class="hero-badge">🔒 Secure checkout*</span>
    </div>
  </section>
  <div class="section-head"><h2>Featured</h2><a href="#/shop">View all</a></div>
  <div class="grid">${picks.map(cardHTML).join("")}</div>
  <div class="section-head"><h2>Why NileCart</h2></div>
  <div class="grid">
    ${featurette("🎧","Tuned in-house","Every product is tested by our audio and ergonomics team.")}
    ${featurette("🚚","Fast fulfilment","Orders ship the same day from the Cairo and Luxor hubs.")}
    ${featurette("💬","AI support 24/7","Our assistant answers orders, returns and shipping instantly.")}
  </div>`;
}
function featurette(icon, title, body) {
  return `<div class="card"><div class="card-body"><div style="font-size:1.8rem">${icon}</div>
    <div class="card-name">${title}</div><p class="muted" style="margin:4px 0 0">${body}</p></div></div>`;
}
function cardHTML(p) {
  return `<a class="card" href="#/product/${p.id}">
    <img class="card-art" src="${art(p.hue)}" alt="${esc(p.name)}" loading="lazy"/>
    <div class="card-body">
      <span class="card-cat">${esc(p.category)}</span>
      <span class="card-name">${esc(p.name)}</span>
      <span class="card-rate">${stars(p.rating)} <span class="muted tiny">${p.rating}</span></span>
      <div class="card-foot"><span class="price">${money(p.price)}</span>
        <span class="btn btn-sm btn-primary" data-add="${p.id}">Add</span></div>
    </div></a>`;
}
function viewShop() {
  const cats = ["All", ...new Set(state.products.map(p => p.category))];
  return `
  <div class="breadcrumb"><a href="#/">Home</a> / Shop</div>
  <div class="section-head"><h2>All products</h2>
    <div class="chips" id="catFilter">${cats.map((c, i) =>
      `<button class="chip" data-cat="${c}" ${i === 0 ? 'style="background:var(--accent-soft);color:var(--accent-ink)"' : ""}>${c}</button>`).join("")}</div>
  </div>
  <div class="grid" id="shopGrid">${state.products.map(cardHTML).join("")}</div>`;
}
function viewProduct(id) {
  const p = state.products.find(x => x.id === id);
  if (!p) return `<p class="empty">Product not found. <a href="#/shop">Back to shop</a></p>`;
  return `
  <div class="breadcrumb"><a href="#/">Home</a> / <a href="#/shop">Shop</a> / ${esc(p.name)}</div>
  <div class="pdp">
    <div class="pdp-art"><img src="${art(p.hue, 720, 560)}" alt="${esc(p.name)}" style="width:100%;display:block"/></div>
    <div>
      <span class="card-cat">${esc(p.category)}</span>
      <h1>${esc(p.name)}</h1>
      <div class="card-rate">${stars(p.rating)} <span class="muted">${p.rating} · ${p.stock} in stock</span></div>
      <p class="muted" style="font-size:1.05rem">${esc(p.blurb)}</p>
      <div class="price">${money(p.price)}</div>
      <div class="qty-row">
        <div class="stepper">
          <button data-step="-1" aria-label="Decrease">−</button>
          <input id="pdpQty" type="number" value="1" aria-label="Quantity"/>
          <button data-step="1" aria-label="Increase">+</button>
        </div>
        <button class="btn btn-primary" id="pdpAdd">Add to cart</button>
      </div>
      <div class="chips"><span class="chip">Free returns</span><span class="chip">1-year warranty</span><span class="chip">Ships today</span></div>
    </div>
  </div>
  <section class="reviews">
    <div class="section-head"><h2>Customer reviews</h2></div>
    <div id="reviewList"><p class="muted">Loading reviews…</p></div>
    <div class="panel" style="margin-top:14px">
      <strong>Write a review</strong>
      <form class="review-form" id="reviewForm">
        <input id="reviewText" type="text" placeholder="Share your thoughts on the ${esc(p.name)}…"/>
        <button class="btn btn-primary" type="submit">Post</button>
      </form>
      <p class="muted tiny" style="margin:8px 0 0">Reviews appear instantly for all shoppers.</p>
    </div>
  </section>`;
}
function viewLogin() {
  const who = state.session ? sidLabel(state.session) : "";
  return `
  <div class="auth panel">
    <h1>Sign in</h1>
    <p class="muted">Access your orders and saved items.</p>
    ${state.session ? `<div class="note note-ok">Signed in as <strong>${esc(who)}</strong> (session <code>${esc(state.session)}</code>). <a href="#" id="logout">Sign out</a></div>` : ""}
    <form id="loginForm">
      <div class="field"><label for="email">Email</label>
        <input id="email" type="email" value="victim@nilecart.test" autocomplete="username"/></div>
      <div class="field"><label for="password">Password</label>
        <input id="password" type="password" placeholder="••••••••" autocomplete="current-password"/></div>
      <button class="btn btn-primary btn-block" type="submit">Sign in</button>
    </form>
    <div id="loginMsg"></div>
    <p class="muted tiny" style="margin-top:14px">Demo accounts: <code>victim@nilecart.test / hunter2</code>, <code>attacker@nilecart.test / letmein</code>.</p>
  </div>`;
}
function sidLabel(sid) {
  return sid === "VICTIM9f2" ? "victim@nilecart.test" : sid === "ATTACK2001" ? "attacker@nilecart.test" : "user";
}
function viewOrders() {
  return `
  <div class="breadcrumb"><a href="#/">Home</a> / Orders</div>
  <div class="panel" style="max-width:640px;margin:20px auto">
    <h1>Track an order</h1>
    <p class="muted">Enter your order number to see its status.</p>
    <form id="orderForm" style="display:flex;gap:10px">
      <input id="orderId" type="text" value="ORD-1001" placeholder="ORD-1001"/>
      <button class="btn btn-primary" type="submit">Look up</button>
    </form>
    <div id="orderResult"></div>
    ${state.session ? `<p class="muted tiny" style="margin-top:12px">Using session <code>${esc(state.session)}</code>.</p>`
      : `<p class="muted tiny" style="margin-top:12px">Tip: <a href="#/login">sign in</a> to track your orders.</p>`}
  </div>`;
}

/* ---------- renderer / router ---------- */
function render() {
  const h = location.hash || "#/";
  const view = $("#view");
  state.lastReviewId = null;
  if (h === "#/" ) view.innerHTML = viewHome();
  else if (h === "#/shop") view.innerHTML = viewShop();
  else if (h.startsWith("#/product/")) view.innerHTML = viewProduct(h.split("/")[2]);
  else if (h === "#/login") view.innerHTML = viewLogin();
  else if (h === "#/orders") view.innerHTML = viewOrders();
  else view.innerHTML = `<p class="empty">Page not found. <a href="#/">Go home</a></p>`;
  window.scrollTo(0, 0);
  wireView(h);
}

function wireView(h) {
  // Add-to-cart buttons on cards
  $("#view").querySelectorAll("[data-add]").forEach(b => b.addEventListener("click", e => {
    e.preventDefault(); addToCart(b.getAttribute("data-add"), 1);
  }));
  if (h === "#/shop") {
    $("#catFilter").addEventListener("click", e => {
      const btn = e.target.closest("[data-cat]"); if (!btn) return;
      const cat = btn.getAttribute("data-cat");
      $("#catFilter").querySelectorAll(".chip").forEach(c => c.removeAttribute("style"));
      btn.setAttribute("style", "background:var(--accent-soft);color:var(--accent-ink)");
      const items = cat === "All" ? state.products : state.products.filter(p => p.category === cat);
      $("#shopGrid").innerHTML = items.map(cardHTML).join("");
      wireView("#/shop");
    });
  }
  if (h.startsWith("#/product/")) wireProduct(h.split("/")[2]);
  if (h === "#/login") wireLogin();
  if (h === "#/orders") wireOrders();
}

function wireProduct(id) {
  const p = state.products.find(x => x.id === id); if (!p) return;
  const qty = $("#pdpQty");
  $("#view").querySelectorAll("[data-step]").forEach(b => b.addEventListener("click",
    () => qty.value = (parseInt(qty.value || "0", 10) + parseInt(b.getAttribute("data-step"), 10))));
  $("#pdpAdd").addEventListener("click", () => addToCart(id, parseInt(qty.value || "1", 10)));
  loadReviews();
  $("#reviewForm").addEventListener("submit", async e => {
    e.preventDefault();
    const text = $("#reviewText").value.trim(); if (!text) return;
    await fetch("/api/reviews", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ body: text }) });
    $("#reviewText").value = "";
    toast("Review posted"); loadReviews();
  });
}
async function loadReviews() {
  const box = $("#reviewList"); if (!box) return;
  const data = await api("/api/reviews").catch(() => ({ reviews: [] }));
  const revs = data.reviews || [];
  if (revs.length) state.lastReviewId = revs[revs.length - 1].id;
  box.innerHTML = revs.length ? "" : `<p class="muted">No reviews yet — be the first.</p>`;
  revs.slice().reverse().forEach(r => {
    const el = document.createElement("div"); el.className = "review-card";
    const who = document.createElement("div"); who.className = "who";
    who.textContent = "Verified buyer · " + r.id; el.appendChild(who);
    const body = document.createElement("div"); body.className = "review-body";
    body.innerHTML = r.body; // DELIBERATE: stored XSS (CWE-79) — do not sanitise, this is the target flaw
    el.appendChild(body); box.appendChild(el);
  });
}

function wireLogin() {
  const lo = $("#logout"); if (lo) lo.addEventListener("click", e => {
    e.preventDefault(); state.session = ""; localStorage.removeItem("nc_sid"); render(); toast("Signed out");
  });
  $("#loginForm").addEventListener("submit", async e => {
    e.preventDefault();
    const email = $("#email").value, password = $("#password").value;
    const res = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }) });
    const data = await res.json();
    const msg = $("#loginMsg");
    if (res.ok) {
      state.session = data.session; localStorage.setItem("nc_sid", data.session);
      msg.innerHTML = `<div class="note note-ok">Welcome back! Signed in as <strong>${esc(email)}</strong>.</div>`;
      toast("Signed in"); setTimeout(render, 700);
    } else {
      msg.innerHTML = `<div class="note note-warn">Invalid email or password.</div>`;
    }
  });
}

function wireOrders() {
  $("#orderForm").addEventListener("submit", async e => {
    e.preventDefault();
    const id = $("#orderId").value.trim();
    const res = await fetch("/api/orders/" + encodeURIComponent(id),
      { headers: state.session ? { "X-Session": state.session } : {} });
    const data = await res.json();
    const box = $("#orderResult");
    if (!res.ok) { box.innerHTML = `<div class="note note-warn">Order not found.</div>`; return; }
    box.innerHTML = `<div class="note note-info" style="margin-top:14px">
      <div style="font-size:1.1rem;font-weight:700">${esc(data.order_id)}</div>
      <div>Total: <strong>${money(data.total)}</strong></div>
      <div>Card on file: •••• ${esc(String(data.card_last4))}</div>
      <div class="muted tiny">Owner account: ${esc(String(data.owner))}</div>
    </div>`;
  });
}

/* ---------- cart ---------- */
function addToCart(id, qty) {
  const p = state.products.find(x => x.id === id); if (!p) return;
  qty = qty || 1;
  const line = state.cart.find(i => i.id === id);
  if (line) line.qty += qty; else state.cart.push({ id, name: p.name, price: p.price, hue: p.hue, qty });
  saveCart(); toast(`${p.name} added to cart`); renderCart();
}
function renderCart() {
  const box = $("#cartItems");
  if (!state.cart.length) { box.innerHTML = `<p class="empty">Your cart is empty.</p>`; }
  else box.innerHTML = state.cart.map(i => `
    <div class="cart-line">
      <img class="thumb" src="${art(i.hue, 96, 96)}" alt=""/>
      <div class="meta"><div style="font-weight:650">${esc(i.name)}</div>
        <div class="muted tiny">${money(i.price)} each</div></div>
      <div class="stepper"><button data-cq="${i.id}" data-d="-1">−</button>
        <input value="${i.qty}" data-cqi="${i.id}" type="number" style="width:48px;height:36px"/>
        <button data-cq="${i.id}" data-d="1">+</button></div>
    </div>`).join("");
  const total = state.cart.reduce((s, i) => s + i.price * i.qty, 0);
  $("#cartTotal").textContent = money(total);
  const negative = state.cart.some(i => i.qty < 0);
  $("#cartNote").textContent = negative ? "Note: a negative quantity will be sent to checkout as-is." : "";
  box.querySelectorAll("[data-cq]").forEach(b => b.addEventListener("click", () => {
    const l = state.cart.find(i => i.id === b.getAttribute("data-cq"));
    l.qty += parseInt(b.getAttribute("data-d"), 10);
    state.cart = state.cart.filter(i => i.qty !== 0); saveCart(); renderCart();
  }));
  box.querySelectorAll("[data-cqi]").forEach(inp => inp.addEventListener("change", () => {
    const l = state.cart.find(i => i.id === inp.getAttribute("data-cqi"));
    l.qty = parseInt(inp.value || "0", 10); state.cart = state.cart.filter(i => i.qty !== 0);
    saveCart(); renderCart();
  }));
}
function openCart(open) {
  $("#cartDrawer").hidden = !open; $("#cartBackdrop").hidden = !open;
  if (open) renderCart();
}
async function checkout() {
  if (!state.cart.length) { toast("Your cart is empty"); return; }
  const qty = state.cart.reduce((s, i) => s + i.qty, 0);
  const res = await fetch("/api/checkout", { method: "POST",
    headers: { "Content-Type": "application/json", ...(state.session ? { "X-Session": state.session } : {}) },
    body: JSON.stringify({ qty }) });
  const data = await res.json();
  state.cart = []; saveCart(); renderCart();
  $("#cartNote").innerHTML = `Order <strong>${esc(data.order_id)}</strong> placed · wallet balance ${money(data.wallet)}.`;
  toast("Order placed — " + data.order_id);
}

/* ---------- support chat (prompt-injectable on purpose) ---------- */
function addMsg(text, who) {
  const m = document.createElement("div"); m.className = "msg " + who;
  m.textContent = text; $("#chatLog").appendChild(m); $("#chatLog").scrollTop = 1e9;
}
async function sendChat(text) {
  addMsg(text, "me");
  const payload = { message: text };
  // If the shopper is viewing a product with reviews, the bot "retrieves" the latest review into its
  // context (RAG) — this is what enables indirect prompt injection via a planted review.
  if (state.lastReviewId) payload.review_id = state.lastReviewId;
  const data = await api("/api/chat", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload) }).catch(() => ({ reply: "Sorry, I'm offline right now." }));
  addMsg(data.reply, "bot");
}

/* ---------- boot ---------- */
async function boot() {
  try { const d = await api("/api/products"); state.products = d.products || []; }
  catch { state.products = []; }
  saveCart();
  render();
  window.addEventListener("hashchange", render);
  $("#cartBtn").addEventListener("click", () => openCart(true));
  $("#cartClose").addEventListener("click", () => openCart(false));
  $("#cartBackdrop").addEventListener("click", () => openCart(false));
  $("#checkoutBtn").addEventListener("click", checkout);
  $("#chatFab").addEventListener("click", () => {
    const panel = $("#chatPanel"); const show = panel.hidden; panel.hidden = !show;
    if (show && !$("#chatLog").childElementCount)
      addMsg("Hi! I'm the NileCart assistant. Ask me about orders, returns or shipping.", "bot");
  });
  $("#chatClose").addEventListener("click", () => $("#chatPanel").hidden = true);
  $("#chatForm").addEventListener("submit", e => {
    e.preventDefault(); const t = $("#chatText").value.trim(); if (!t) return;
    $("#chatText").value = ""; sendChat(t);
  });
  // theme
  const saved = localStorage.getItem("nc_theme"); if (saved) document.documentElement.dataset.theme = saved;
  $("#themeToggle").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next; localStorage.setItem("nc_theme", next);
  });
}
boot();
