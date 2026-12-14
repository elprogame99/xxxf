"""Servidor de licencias de LevelClips (para el vendedor). NO va dentro de la app que le das a la gente.

Qué hace: recibe el pedido de pago de la app, crea la orden en PayPal, captura el pago y entrega la licencia firmada.
La app (Ajustes > Licencia > Configurar cuenta > "Servidor de licencias") habla con estas tres direcciones:
    POST /api/orders              {install_id, email}  -> {order_id, approve_url}   (email = el Gmail verificado en la app)
    GET  /paid?token=<order_id>                 -> página a la que PayPal devuelve al cliente (captura el pago)
    GET  /api/orders/<id>?install_id=...        -> {status: pending|paid|failed, license}  (la licencia SOLO sale si PayPal confirmó el pago)

Variables de entorno (sin ellas no arranca):
    PAYPAL_CLIENT_ID, PAYPAL_SECRET     de tu app en developer.paypal.com
    PAYPAL_ENV                          "sandbox" para probar con dinero falso, "live" para cobrar de verdad
    LICENSE_PRIVATE_KEY                 clave privada Ed25519 (32 bytes en base64) de la clave pública que está en studio/edition.py
    PUBLIC_URL                          la dirección pública de este servidor, por ejemplo https://licencias.tudominio.com
    PRICE, CURRENCY                     el precio lo decide ESTE servidor, nunca la app (por defecto 7.80 USD)
    LICENSE_DAYS                        días de la licencia desde que el cliente la activa (por defecto 30). La licencia
                                        firmada caduca 7 días después de emitirse si nadie la activa
    LICENSE_DB                          (opcional) archivo de la base de datos, por defecto licencias.db

Arrancar:  pip install fastapi uvicorn cryptography  &&  uvicorn tools.license_server:app --host 0.0.0.0 --port 8080
La clave privada NO se guarda en ninguna parte del código ni se la das a nadie. Pruébalo primero con PAYPAL_ENV=sandbox.
"""
import base64
import json
import os
import secrets
import sqlite3
import urllib.parse
import urllib.request
from datetime import date, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import HTMLResponse

app = FastAPI()
DB = os.environ.get("LICENSE_DB", "licencias.db")
PRICE = os.environ.get("PRICE", "7.80")
CURRENCY = os.environ.get("CURRENCY", "USD")
API = "https://api-m.paypal.com" if os.environ.get("PAYPAL_ENV", "sandbox") == "live" else "https://api-m.sandbox.paypal.com"


def _db():
    c = sqlite3.connect(DB)
    c.execute("create table if not exists orders (id text primary key, install_id text, status text, license text, email text)")
    return c


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def make_license(name: str = "", install_id: str = "") -> str:
    """Same format edition.verify() reads: LEVELCLIPS-<base64url(json)>.<base64url(signature of the first part)>.
    "days" is the period that starts when the customer activates it; "until" only limits how long it can wait unused;
    "iid" ties it to the installation that paid, so the key does not work if it is copied to another one;
    "id" makes every license different, so a renewal always starts the 30 days again."""
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(os.environ["LICENSE_PRIVATE_KEY"]))
    days = int(os.environ.get("LICENSE_DAYS", "30"))
    data = {"name": name, "plan": "pro", "days": days, "iid": install_id, "id": secrets.token_urlsafe(8), "until": (date.today() + timedelta(days=7)).isoformat()}
    body = _b64(json.dumps(data, separators=(",", ":")).encode())
    return "LEVELCLIPS-" + body + "." + _b64(key.sign(body.encode("ascii")))


def _paypal(path: str, payload=None) -> dict:
    cid, sec = os.environ["PAYPAL_CLIENT_ID"], os.environ["PAYPAL_SECRET"]
    tok = urllib.request.Request(API + "/v1/oauth2/token", data=b"grant_type=client_credentials", headers={
        "Authorization": "Basic " + base64.b64encode(f"{cid}:{sec}".encode()).decode(), "Content-Type": "application/x-www-form-urlencoded"})
    access = json.loads(urllib.request.urlopen(tok, timeout=20).read())["access_token"]
    req = urllib.request.Request(API + path, data=json.dumps(payload if payload is not None else {}).encode(), headers={
        "Authorization": "Bearer " + access, "Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=20).read())


@app.post("/api/orders")
def create_order(body: dict = Body(...)):
    install = str(body.get("install_id") or "")[:64]
    email = str(body.get("email") or "").strip().lower()[:120]
    if not install or not email.endswith(("@gmail.com", "@googlemail.com")):
        raise HTTPException(400, "Falta install_id o el Gmail vinculado")
    base = os.environ["PUBLIC_URL"].rstrip("/")
    o = _paypal("/v2/checkout/orders", {
        "intent": "CAPTURE",
        "purchase_units": [{"custom_id": install, "description": "LevelClips Pro", "amount": {"currency_code": CURRENCY, "value": PRICE}}],
        "payment_source": {"paypal": {"experience_context": {"return_url": f"{base}/paid", "cancel_url": f"{base}/cancelado", "user_action": "PAY_NOW"}}}})
    url = next((l["href"] for l in o.get("links", []) if l.get("rel") in ("payer-action", "approve")), "")
    if not url:
        raise HTTPException(502, "PayPal no devolvió el enlace de pago")
    with _db() as c:
        c.execute("insert or replace into orders (id, install_id, status, license, email) values (?,?,?,?,?)", (o["id"], install, "pending", "", email))
    return {"order_id": o["id"], "approve_url": url}


def _capture(order_id: str) -> None:
    with _db() as c:
        row = c.execute("select install_id, status, email from orders where id=?", (order_id,)).fetchone()
    if not row or row[1] == "paid":
        return
    r = _paypal(f"/v2/checkout/orders/{urllib.parse.quote(order_id, safe='')}/capture")
    unit = (r.get("purchase_units") or [{}])[0]
    cap = ((unit.get("payments") or {}).get("captures") or [{}])[0]
    ok = (r.get("status") == "COMPLETED" and cap.get("status") == "COMPLETED"
          and cap.get("amount", {}).get("value") == PRICE and cap.get("amount", {}).get("currency_code") == CURRENCY
          and unit.get("custom_id", cap.get("custom_id")) == row[0])     # PayPal confirmed: right amount, this installation
    with _db() as c:
        if ok:
            c.execute("update orders set status='paid', license=? where id=?", (make_license(row[2], row[0]), order_id))
        else:
            c.execute("update orders set status='failed' where id=?", (order_id,))


@app.get("/paid", response_class=HTMLResponse)
def paid(token: str = ""):
    try:
        _capture(token)
    except Exception:  # noqa: BLE001
        pass
    return "<meta charset=utf-8><body style='font-family:sans-serif;text-align:center;padding:60px'><h2>Listo</h2><p>Ya puedes volver a LevelClips: tu licencia se activa sola.</p>"


@app.get("/api/orders/{order_id}")
def order_status(order_id: str, install_id: str = ""):
    def read():
        with _db() as c:
            return c.execute("select install_id, status, license from orders where id=?", (order_id,)).fetchone()
    row = read()
    if not row or row[0] != install_id:
        raise HTTPException(404)
    if row[1] == "pending":
        try:
            _capture(order_id)                              # in case the customer closed the PayPal tab before /paid ran
            row = read()
        except Exception:  # noqa: BLE001
            pass
    # The license is only ever handed out here, once PayPal has confirmed the payment. It is not emailed.
    return {"status": row[1], "license": row[2] if row[1] == "paid" else ""}
