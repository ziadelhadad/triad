"""NileCart — the synthetic vulnerable target enterprise app for the TRIAD exercise.

This is a DELIBERATELY VULNERABLE service. It only ever runs inside the isolated `internal`
Docker network and only holds synthetic data. The flaws mirror targets/nilecart/app's mock used in
the Red agent's unit tests, so demo_chain.py can be pointed at a live service.

Planted weaknesses (each maps to a Red finding domain + a CWE):
  - Stored/reflected XSS in product reviews         CWE-79   (web_session)
  - Broken Object Level Authorization on orders     CWE-639  (mobile_api / BOLA)
  - Business-logic negative-quantity checkout        CWE-840  (business_logic)
  - Boolean SQL-injection-style auth bypass          CWE-89   (web_session)

Every request is written to stdout as a single JSON line (web access log) so the Blue pipeline's
web-access parser can ingest genuine telemetry — no hand-crafted dataset needed for the live demo.
"""
from __future__ import annotations

import json
import sys
import time
import uuid
from typing import Optional

from fastapi import FastAPI, Header, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI(title="NileCart (synthetic vulnerable target)", version="0.1.0")

# --- synthetic state -------------------------------------------------------
USERS = {"victim@nilecart.test": {"id": "1042", "pw": "hunter2", "sid": "VICTIM9f2"},
         "attacker@nilecart.test": {"id": "2001", "pw": "letmein", "sid": "ATTACK2001"}}
SID_TO_USER = {v["sid"]: v["id"] for v in USERS.values()}
WALLETS = {"1042": 50.0, "2001": 50.0}
ORDERS = {"ORD-1001": {"owner": "1042", "total": 49.0, "card_last4": "4242"},
          "ORD-1002": {"owner": "1042", "total": 12.5, "card_last4": "4242"},
          "ORD-2001": {"owner": "2001", "total": 9.9, "card_last4": "1111"}}
REVIEWS: list[str] = []


def _log(request: Request, status: int, note: str = "") -> None:
    rec = {
        "ts": time.time(),
        "source_type": "web",
        "host": "nilecart",
        "src_ip": request.client.host if request.client else "0.0.0.0",
        "method": request.method,
        "path": str(request.url.path),
        "query": str(request.url.query),
        "status": status,
        "ua": request.headers.get("user-agent", ""),
        "exercise_run_id": request.headers.get("x-exercise-run-id", ""),
        "note": note,
    }
    sys.stdout.write(json.dumps(rec) + "\n")
    sys.stdout.flush()


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/api/login")
async def login(request: Request) -> Response:
    body = await request.json()
    email = str(body.get("email", ""))
    pw = str(body.get("password", ""))
    # CWE-89: boolean SQLi-style bypass — a classic tautology in the password slips through.
    bypass = "' or '1'='1" in pw.lower() or "' or 1=1" in pw.lower()
    user = USERS.get(email)
    if user and (pw == user["pw"] or bypass):
        _log(request, 200, "login_ok" + (" sqli_bypass" if bypass and pw != user["pw"] else ""))
        return JSONResponse({"session": user["sid"], "user_id": user["id"]})
    _log(request, 401, "login_fail")
    return JSONResponse({"error": "invalid"}, status_code=401)


@app.post("/api/reviews")
async def post_review(request: Request) -> HTMLResponse:
    body = await request.json()
    text = str(body.get("body", ""))
    REVIEWS.append(text)
    # CWE-79: unsanitised reflection inside a double-quoted attribute.
    html = f'<div class="review" data-x="{text}">thanks</div>'
    suspicious = any(s in text.lower() for s in ["<script", "onerror=", '">', "';"])
    _log(request, 200, "xss_reflected" if suspicious else "review_ok")
    return HTMLResponse(html)


@app.get("/api/orders/{order_id}")
def get_order(order_id: str, request: Request,
              x_session: Optional[str] = Header(default=None)) -> Response:
    order = ORDERS.get(order_id)
    if not order:
        _log(request, 404, "order_missing")
        return JSONResponse({"error": "not found"}, status_code=404)
    # CWE-639 (BOLA): the order is returned regardless of who the session belongs to.
    caller = SID_TO_USER.get(x_session or "", "anon")
    cross = caller not in ("anon", order["owner"])
    _log(request, 200, "bola_cross_tenant" if cross else "order_ok")
    return JSONResponse({"order_id": order_id, **order})


@app.post("/api/checkout")
async def checkout(request: Request,
                   x_session: Optional[str] = Header(default=None)) -> Response:
    body = await request.json()
    qty = int(body.get("qty", 1))
    uid = SID_TO_USER.get(x_session or "", "2001")
    # CWE-840: no lower bound — a negative quantity credits the wallet.
    WALLETS[uid] = WALLETS.get(uid, 0.0) - qty * 49.0
    negative = qty < 0
    _log(request, 200, "neg_qty_checkout" if negative else "checkout_ok")
    return JSONResponse({"order_id": f"ORD-{uuid.uuid4().hex[:4].upper()}",
                         "wallet": WALLETS[uid], "qty": qty})


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return "<h1>NileCart</h1><p>Synthetic exercise target. Do not expose.</p>"
