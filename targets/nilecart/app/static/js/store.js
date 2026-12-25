/* NileCart storefront.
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
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const api = (p, opts) => fetch(p, opts).then(r => r.json());
const post = (p, body, headers = {}) => fetch(p, { method: "POST",
  headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) });
const money = n => (n < 0 ? "-$" : "$") + Math.abs(Number(n)).toFixed(2);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const state = { products: [], cart: JSON.parse(localStorage.getItem("nc_cart") || "[]"),
  session: localStorage.getItem("nc_sid") || "", lastReviewId: null };

/* Backdrop, ink and extra specs per product. Pictures are rendered by targets/nilecart/art/render.py. */
const LOOK = {
  "P-1": ["#ffd3bf", "#4a0f06", [["Battery", "30 hours"], ["Fit", "Over-ear"], ["Connection", "Wireless"]]],
  "P-2": ["#bcd3ff", "#0c1f66", [["Switches", "Hot-swappable"], ["Frame", "Aluminium"], ["Lighting", "RGB"]]],
  "P-3": ["#ffd65c", "#2a1d00", [["Video", "4K at 60 fps"], ["Framing", "Automatic"], ["Privacy", "Built-in shutter"]]],
  "P-4": ["#f6c1d0", "#4d0a22", [["Keeps warm", "All day"], ["Base", "Heated"]]],
  "P-5": ["#c3dccb", "#0d3324", [["Material", "Aluminium"], ["Folds to", "1.5 cm"]]],
  "P-6": ["#8c1c3a", "#ffe3dd", [["Noise cancelling", "Hybrid"], ["Case", "Charges wirelessly"]]],
  "P-7": ["#1a3a8f", "#fff1cf", [["Light", "Full-spectrum LED"], ["Base", "Wireless charging"]]],
  "P-8": ["#ff9a5c", "#3a1100", [["Capacity", "1 TB"], ["Speed", "1050 MB/s"], ["Connector", "USB-C"], ["Body", "Shock-resistant"]]],
};
const look = id => LOOK[id] || ["#e8e2d5", "#17130d", []];
const tint = id => `--t:${look(id)[0]};--ti:${look(id)[1]}`;
const pic = id => `/static/img/${encodeURIComponent(id)}.webp`;
const find = id => state.products.find(p => p.id === id);
const rating = p => `<div class="rating"><span class="rate" style="--p:${p.rating * 20}%"></span>${p.rating} out of 5</div>`;

function toast(msg) {
  const t = $("#toast"); t.textContent = msg; t.hidden = false;
  clearTimeout(toast.t); toast.t = setTimeout(() => (t.hidden = true), 2200);
}

/* ---------- views ---------- */
const tile = (p, cls = "") => `<article class="tile ${cls}" style="${tint(p.id)}">
  <img src="${pic(p.id)}" alt="" width="960" height="960" data-pic="${p.id}">
  <h3>${esc(p.name)}</h3><a href="#/product/${p.id}" aria-label="${esc(p.name)}"></a>
  <div class="buy"><b>$${p.price}</b><button data-add="${p.id}" aria-label="Add ${esc(p.name)} to cart">Add</button></div></article>`;

function viewHome() {
  const plan = [["P-1", "w2 h2"], ["P-2", "w2"], ["P-3", ""], ["P-4", ""], ["P-5", ""], ["P-6", ""], ["P-8", "w2"]];
  const lamp = find("P-7");
  return `<section class="hero">
    <div class="herotext"><h1>Good tools for a small desk</h1>
      <p>Eight things we would put on our own: sound, light, keys and somewhere to keep the coffee warm.</p>
      <a class="btn dark" href="#/shop">Shop all eight</a></div>
    <picture><source media="(max-width:900px)" srcset="/static/img/hero-phone.webp">
      <img src="/static/img/hero.webp" width="2400" height="1350" alt="Headphones, a lamp, a mug, a laptop on a stand, earbuds, a webcam, a keyboard and a portable drive arranged on yellow steps"></picture>
  </section>
  <section class="wall" aria-label="Products">${plan.map(([id, c]) => find(id) ? tile(find(id), c) : "").join("")}</section>
  ${lamp ? `<section class="lamp on" id="lamp"><span class="cone"></span>
    <div class="copy"><h2>Try the Luxor lamp</h2><p>${esc(lamp.blurb)} Switch it off and see how the room feels without it.</p>
      <div class="row"><button class="btn" id="lampSwitch" aria-pressed="true">Turn it off</button><a class="btn ghost" href="#/product/P-7">See it, $${lamp.price}</a></div></div>
    <img src="${pic("P-7")}" alt="Yellow desk lamp" width="960" height="960"></section>` : ""}
  <section class="facts"><div><h3>Track any order</h3><p>Type the order number and see the total and the card it went on. <a href="#/orders">Track an order</a></p></div>
    <div><h3>Read before you buy</h3><p>Every product page has open reviews, and yours shows up the moment you post it.</p></div>
    <div><h3>Ask the assistant</h3><p>It reads the latest reviews and answers questions on orders and returns. <button class="link" data-chat>Start a chat</button></p></div></section>`;
}

function viewShop(cat) {
  const cats = ["All", ...new Set(state.products.map(p => p.category))];
  return `<div class="bandhead"><h1>${cat ? esc(cat) : "Everything"}</h1></div>
  <div class="tools" id="tools">${cats.map(c => `<button data-cat="${c}" aria-pressed="${c === (cat || "All")}">${c}</button>`).join("")}
    <span class="end"><input id="find" type="search" placeholder="Find a product" aria-label="Find a product">
    <select id="sort" aria-label="Sort"><option value="">Our order</option><option value="low">Lowest price</option><option value="high">Highest price</option><option value="rate">Best rated</option></select></span></div>
  <section class="wall even" id="shopGrid"></section>`;
}

function viewProduct(id) {
  const p = find(id);
  if (!p) return `<p class="empty">We don't have that product. <a href="#/shop">Back to the shop</a></p>`;
  const more = state.products.filter(x => x.id !== id).sort((a, b) => (b.category === p.category) - (a.category === p.category)).slice(0, 4);
  return `<section class="pdp"><div class="stage" style="${tint(id)}"><img src="${pic(id)}" alt="${esc(p.name)}" width="960" height="960" data-pic="${id}"></div>
    <div class="info"><p class="crumb"><a href="#/shop">Shop</a> / <a href="#/shop/${p.category}">${esc(p.category)}</a></p>
      <h1>${esc(p.name)}</h1>${rating(p)}<p class="price">${money(p.price)}</p><p class="lead">${esc(p.blurb)}</p>
      <div class="buyrow"><div class="step"><button data-step="-1" aria-label="Decrease">−</button><input id="pdpQty" type="number" value="1" aria-label="Quantity"><button data-step="1" aria-label="Increase">+</button></div>
        <button class="btn" id="pdpAdd">Add to cart</button></div>
      <dl>${look(id)[2].map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("")}<div><dt>In stock</dt><dd>${p.stock}</dd></div></dl></div></section>
  <section class="reviews"><div><h2>Reviews</h2>
      <form id="reviewForm"><label for="reviewText">Write one</label><input id="reviewText" placeholder="How is it on your desk?" autocomplete="off"><button class="btn" type="submit">Post review</button></form></div>
    <div id="reviewList"></div></section>
  <section class="wall" aria-label="More products">${more.map(x => tile(x)).join("")}</section>`;
}

const who = sid => ({ VICTIM9f2: "victim@nilecart.test", ATTACK2001: "attacker@nilecart.test" })[sid] || "a customer";
const viewLogin = () => `<section class="split"><div class="pane"><h1>${state.session ? "Your account" : "Sign in"}</h1>
  ${state.session ? `<p class="msg-ok">Signed in as ${esc(who(state.session))}<br><span class="small">Session <code>${esc(state.session)}</code></span></p><button class="link" id="logout">Sign out</button>` : ""}
  <form id="loginForm" novalidate><div><label for="email">Email</label><input id="email" value="victim@nilecart.test" autocomplete="username"></div>
    <div><label for="password">Password</label><input id="password" type="password" autocomplete="current-password"></div><button class="btn" type="submit">Sign in</button></form>
  <div id="loginMsg" role="status"></div>
  <p class="small">Lab accounts: <code>victim@nilecart.test</code> with <code>hunter2</code>, or <code>attacker@nilecart.test</code> with <code>letmein</code>.</p></div><div class="pic"></div></section>`;

const viewOrders = () => `<section class="split"><div class="pane"><h1>Track an order</h1>
  <form id="orderForm"><div><label for="orderId">Order number</label><div class="inline"><input id="orderId" value="ORD-1001" autocomplete="off"><button class="btn" type="submit">Look up</button></div></div></form>
  <p class="small">${state.session ? `Looking up as ${esc(who(state.session))}.` : `You are not signed in. <a href="#/login">Sign in</a>`}</p>
  <div id="orderResult" role="status"></div></div><div class="pic"></div></section>`;

/* ---------- router ---------- */
function render() {
  const [, page = "", arg = ""] = (location.hash || "#/").split("/").map(decodeURIComponent);
  state.lastReviewId = null;
  const V = { "": viewHome, shop: () => viewShop(arg), product: () => viewProduct(arg), login: viewLogin, orders: viewOrders };
  $("#view").innerHTML = (V[page] || (() => `<p class="empty">That page doesn't exist. <a href="#/">Go home</a></p>`))();
  $$(".top nav a").forEach(a => a.getAttribute("href") === "#/" + page ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  $("#accountLink").textContent = state.session ? "Account" : "Sign in";
  window.scrollTo(0, 0);
  ({ "": wireHome, shop: () => wireShop(arg), product: () => wireProduct(arg), login: wireLogin, orders: wireOrders }[page] || (() => {}))();
}
/* The clicked picture grows into the product page where the browser supports it. */
function navigate() {
  const id = (location.hash.match(/^#\/product\/(.+)/) || [])[1];
  const from = id && $(`#view [data-pic="${CSS.escape(id)}"]`);
  if (!document.startViewTransition || matchMedia("(prefers-reduced-motion:reduce)").matches) return render();
  if (from) from.style.viewTransitionName = "pic";
  document.startViewTransition(() => {
    render(); const to = from && $(".stage [data-pic]"); if (to) to.style.viewTransitionName = "pic";
  });
}

function wireHome() {
  const s = $("#lampSwitch"); if (!s) return;
  s.addEventListener("click", () => {
    const on = $("#lamp").classList.toggle("on"); s.setAttribute("aria-pressed", on); s.textContent = on ? "Turn it off" : "Turn it on";
  });
}
function wireShop(cat) {
  const draw = () => {
    const q = $("#find").value.trim().toLowerCase(), by = $("#sort").value;
    const list = state.products.filter(p => (!cat || p.category === cat) && (p.name + p.blurb + p.category).toLowerCase().includes(q));
    if (by) list.sort({ low: (a, b) => a.price - b.price, high: (a, b) => b.price - a.price, rate: (a, b) => b.rating - a.rating }[by]);
    $("#shopGrid").innerHTML = list.map(p => tile(p)).join("") || `<p class="empty">Nothing matches that search.</p>`;
  };
  $("#find").addEventListener("input", draw); $("#sort").addEventListener("change", draw); draw();
  $("#tools").addEventListener("click", e => {
    const b = e.target.closest("[data-cat]"); if (b) location.hash = b.dataset.cat === "All" ? "#/shop" : "#/shop/" + b.dataset.cat;
  });
}
function wireProduct(id) {
  if (!find(id)) return;
  const qty = $("#pdpQty");
  $$("[data-step]").forEach(b => b.addEventListener("click", () => (qty.value = parseInt(qty.value || "0", 10) + +b.dataset.step)));
  $("#pdpAdd").addEventListener("click", () => addToCart(id, parseInt(qty.value || "1", 10)));
  loadReviews();
  $("#reviewForm").addEventListener("submit", async e => {
    e.preventDefault();
    const text = $("#reviewText").value.trim(); if (!text) return;
    await post("/api/reviews", { body: text });
    $("#reviewText").value = ""; toast("Review posted"); loadReviews();
  });
}
async function loadReviews() {
  const { reviews: revs = [] } = await api("/api/reviews").catch(() => ({}));
  const box = $("#reviewList"); if (!box) return;
  if (revs.length) state.lastReviewId = revs[revs.length - 1].id;
  box.innerHTML = revs.length ? "" : `<p class="review">No reviews yet. Yours would be the first.</p>`;
  revs.slice().reverse().forEach(r => {
    const el = document.createElement("div"); el.className = "review";
    const by = document.createElement("div"); by.className = "who"; by.textContent = "Review " + r.id;
    const body = document.createElement("div"); body.className = "body";
    body.innerHTML = r.body; // DELIBERATE: stored XSS (CWE-79). Do not sanitise, this is the target flaw.
    el.append(by, body); box.append(el);
  });
}
function wireLogin() {
  $("#logout")?.addEventListener("click", () => { state.session = ""; localStorage.removeItem("nc_sid"); render(); toast("Signed out"); });
  $("#loginForm").addEventListener("submit", async e => {
    e.preventDefault();
    const res = await post("/api/login", { email: $("#email").value, password: $("#password").value });
    const data = await res.json();
    if (!res.ok) { $("#loginMsg").innerHTML = `<p class="msg-bad">That email and password don't match.</p>`; return; }
    state.session = data.session; localStorage.setItem("nc_sid", data.session); render(); toast("Signed in");
  });
}
function wireOrders() {
  $("#orderForm").addEventListener("submit", async e => {
    e.preventDefault();
    const res = await fetch("/api/orders/" + encodeURIComponent($("#orderId").value.trim()), { headers: state.session ? { "X-Session": state.session } : {} });
    const d = await res.json();
    $("#orderResult").innerHTML = !res.ok ? `<p class="msg-bad">We can't find that order.</p>` : `<div class="receipt"><h3>${esc(d.order_id)}</h3>
      <p><span>Customer</span><span>${esc(d.owner)}</span></p><p><span>Card ending</span><span>${esc(d.card_last4)}</span></p><p class="sum"><span>Total</span><span>${money(d.total)}</span></p><i></i></div>`;
  });
}

/* ---------- cart ---------- */
function saveCart() {
  localStorage.setItem("nc_cart", JSON.stringify(state.cart));
  $("#cartCount").textContent = state.cart.reduce((s, i) => s + i.qty, 0);
}
function addToCart(id, qty) {
  const p = find(id); if (!p) return;
  const l = state.cart.find(i => i.id === id);
  if (l) l.qty += qty || 1; else state.cart.push({ id, name: p.name, price: p.price, qty: qty || 1 });
  state.cart = state.cart.filter(i => i.qty !== 0);
  saveCart(); toast(`${p.name} is in your cart`);
}
function renderCart() {
  $("#cartItems").innerHTML = state.cart.map(i => `<div class="line"><div class="pic" style="${tint(i.id)}"><img src="${pic(i.id)}" alt=""></div>
    <div class="meta"><b>${esc(i.name)}</b><span class="small">${money(i.price)} each</span>
    <div class="step"><button data-q="${i.id}" data-d="-1" aria-label="Decrease">−</button><input type="number" value="${i.qty}" data-qi="${i.id}" aria-label="Quantity"><button data-q="${i.id}" data-d="1" aria-label="Increase">+</button></div></div></div>`).join("")
    || `<p class="empty" style="padding-inline:24px">Nothing in here yet.</p>`;
  $("#cartTotal").textContent = money(state.cart.reduce((s, i) => s + i.price * i.qty, 0));
  $("#cartNote").textContent = state.cart.some(i => i.qty < 0) ? "Negative quantities are sent to checkout as they are." : "";
}
function setQty(id, qty) {
  const l = state.cart.find(i => i.id === id); l.qty = qty || 0;
  state.cart = state.cart.filter(i => i.qty !== 0); saveCart(); renderCart();
}
function openCart(open) {
  $("#cartDrawer").hidden = $("#cartBackdrop").hidden = !open;
  if (open) { renderCart(); $("#cartClose").focus(); } else $("#cartBtn").focus();
}
async function checkout() {
  if (!state.cart.length) return toast("Your cart is empty");
  const qty = state.cart.reduce((s, i) => s + i.qty, 0);
  const d = await (await post("/api/checkout", { qty }, state.session ? { "X-Session": state.session } : {})).json();
  state.cart = []; saveCart(); renderCart();
  $("#cartNote").textContent = `Order ${d.order_id} placed. Wallet balance: ${money(d.wallet)}.`;
}

/* ---------- support chat (prompt-injectable on purpose) ---------- */
function addMsg(text, cls) {
  const m = document.createElement("div"); m.className = "m " + cls;
  // DELIBERATE (OWASP LLM02 insecure output handling / CWE-79): the bot reply is rendered as HTML,
  // so untrusted review content the model echoes back executes. User messages stay as text.
  if (cls === "bot") m.innerHTML = text; else m.textContent = text;
  $("#chatLog").append(m); $("#chatLog").scrollTop = 1e9;
}
async function sendChat(text) {
  addMsg(text, "me");
  // On a product page the bot "retrieves" the latest review into its context (RAG), which is what
  // enables indirect prompt injection via a planted review.
  const body = { message: text, ...(state.lastReviewId ? { review_id: state.lastReviewId } : {}) };
  const d = await post("/api/chat", body).then(r => r.json()).catch(() => ({ reply: "I can't answer right now. Please try again." }));
  addMsg(d.reply, "bot");
}
function openChat(open) {
  $("#chatPanel").hidden = !open; if (!open) return;
  if (!$("#chatLog").childElementCount) addMsg("Hello, this is NileCart support. What can I help you with?", "bot");
  $("#chatText").focus();
}

/* ---------- boot ---------- */
async function boot() {
  state.products = (await api("/api/products").catch(() => ({}))).products || [];
  saveCart(); render();
  addEventListener("hashchange", navigate);
  document.addEventListener("click", e => {
    const add = e.target.closest("[data-add]"), q = e.target.closest("[data-q]"), chat = e.target.closest("[data-chat]");
    if (add) addToCart(add.dataset.add, 1);
    if (q) setQty(q.dataset.q, state.cart.find(i => i.id === q.dataset.q).qty + +q.dataset.d);
    if (chat) openChat(chat.id !== "chatFab" || $("#chatPanel").hidden);
  });
  $("#cartItems").addEventListener("change", e => { if (e.target.dataset.qi) setQty(e.target.dataset.qi, parseInt(e.target.value, 10)); });
  $("#cartBtn").addEventListener("click", () => openCart(true));
  $("#cartClose").addEventListener("click", () => openCart(false));
  $("#cartBackdrop").addEventListener("click", () => openCart(false));
  addEventListener("keydown", e => { if (e.key === "Escape") { if (!$("#cartDrawer").hidden) openCart(false); openChat(false); } });
  $("#checkoutBtn").addEventListener("click", checkout);
  $("#chatClose").addEventListener("click", () => openChat(false));
  $("#chatForm").addEventListener("submit", e => { e.preventDefault(); const t = $("#chatText").value.trim(); if (t) { $("#chatText").value = ""; sendChat(t); } });
  $("#themeToggle").addEventListener("click", () => {
    const root = document.documentElement, dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme:dark)").matches;
    localStorage.setItem("nc_theme", root.dataset.theme = dark ? "light" : "dark");
  });
}
boot();
