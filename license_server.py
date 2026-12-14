"""Servidor de licencias de LevelClips.

Este servidor recibe órdenes de la aplicación, crea órdenes PayPal, captura pagos
aprobados y entrega licencias Ed25519 únicamente después de verificar el pago.

Rutas usadas por LevelClips:
    POST /api/orders
    GET  /paid?token=<paypal_order_id>
    GET  /api/orders/<paypal_order_id>?install_id=<install_id>

Variables obligatorias:
    PAYPAL_CLIENT_ID
    PAYPAL_SECRET
    LICENSE_PRIVATE_KEY  (clave Ed25519 privada de 32 bytes, codificada en base64)
    PUBLIC_URL

Variables opcionales:
    PAYPAL_ENV=sandbox|live (por defecto sandbox)
    PRICE=7.80
    CURRENCY=USD
    LICENSE_DAYS=30
    LICENSE_DB=licencias.db
"""

import base64
import json
import logging
import os
import secrets
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, timedelta
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import HTMLResponse

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("levelclips.license_server")

app = FastAPI(title="LevelClips License Server", version="1.1.0")

DB = os.environ.get("LICENSE_DB", "licencias.db")
PRICE = os.environ.get("PRICE", "7.80")
CURRENCY = os.environ.get("CURRENCY", "USD").upper()
PAYPAL_ENV = os.environ.get("PAYPAL_ENV", "sandbox").strip().lower()
API = (
    "https://api-m.paypal.com"
    if PAYPAL_ENV == "live"
    else "https://api-m.sandbox.paypal.com"
)


class PayPalAPIError(RuntimeError):
    """Error devuelto por PayPal, con código HTTP y detalle seguro para logs."""

    def __init__(self, status: int, detail: str):
        self.status = status
        self.detail = detail
        super().__init__(f"PayPal HTTP {status}: {detail}")


def _db():
    connection = sqlite3.connect(DB, timeout=30)
    connection.execute(
        """CREATE TABLE IF NOT EXISTS orders (
            id TEXT PRIMARY KEY,
            install_id TEXT NOT NULL,
            status TEXT NOT NULL,
            license TEXT NOT NULL,
            email TEXT NOT NULL
        )"""
    )
    return connection


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def make_license(name: str = "", install_id: str = "") -> str:
    """Genera una licencia con el formato que verifica studio/edition.py."""
    # Acepta Base64 estándar o Base64 URL-safe, con o sin el relleno "=".
    # Render puede conservar espacios/saltos de línea al pegar una variable.
    encoded_private_key = os.environ["LICENSE_PRIVATE_KEY"].strip()
    if (encoded_private_key.startswith("\"") and encoded_private_key.endswith("\"")) or (
        encoded_private_key.startswith("'") and encoded_private_key.endswith("'")
    ):
        encoded_private_key = encoded_private_key[1:-1].strip()
    encoded_private_key = "".join(encoded_private_key.split())
    padded_key = encoded_private_key + ("=" * (-len(encoded_private_key) % 4))
    try:
        private_key_bytes = base64.b64decode(
            padded_key.encode("ascii"), altchars=b"-_", validate=True
        )
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError(
            "LICENSE_PRIVATE_KEY no contiene una clave Base64 válida. "
            "Copia el contenido Base64 completo, sin etiquetas ni texto adicional."
        ) from exc
    if len(private_key_bytes) != 32:
        raise ValueError(
            "LICENSE_PRIVATE_KEY debe representar exactamente 32 bytes "
            f"(se decodificaron {len(private_key_bytes)}). Comprueba que pegaste la clave privada completa."
        )

    key = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    days = int(os.environ.get("LICENSE_DAYS", "30"))
    data = {
        "name": name,
        "plan": "pro",
        "days": days,
        "iid": install_id,
        "id": secrets.token_urlsafe(8),
        "until": (date.today() + timedelta(days=7)).isoformat(),
    }
    body = _b64(json.dumps(data, separators=(",", ":")).encode("utf-8"))
    return "LEVELCLIPS-" + body + "." + _b64(key.sign(body.encode("ascii")))


def _paypal_access_token() -> str:
    client_id = os.environ["PAYPAL_CLIENT_ID"]
    secret = os.environ["PAYPAL_SECRET"]
    request = urllib.request.Request(
        API + "/v1/oauth2/token",
        data=b"grant_type=client_credentials",
        headers={
            "Authorization": "Basic "
            + base64.b64encode(f"{client_id}:{secret}".encode("utf-8")).decode("ascii"),
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            result = json.loads(response.read().decode("utf-8"))
        return result["access_token"]
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise PayPalAPIError(exc.code, detail[:2000]) from exc


def _paypal(path: str, payload: Optional[dict] = None, method: str = "POST") -> dict:
    """Llama a PayPal y conserva el detalle de errores para los logs."""
    access_token = _paypal_access_token()
    data = None if method.upper() == "GET" else json.dumps(payload or {}).encode("utf-8")
    headers = {"Authorization": "Bearer " + access_token, "Content-Type": "application/json"}
    request = urllib.request.Request(API + path, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read().decode("utf-8")
        return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise PayPalAPIError(exc.code, detail[:3000]) from exc


def _order_payment_details(order: dict):
    """Devuelve (order_status, capture, purchase_unit) de la respuesta PayPal."""
    units = order.get("purchase_units") or []
    if not units:
        return order.get("status", "UNKNOWN"), {}, {}
    unit = units[0]
    captures = ((unit.get("payments") or {}).get("captures") or [])
    capture = captures[0] if captures else {}
    return order.get("status", "UNKNOWN"), capture, unit


def _capture(order_id: str) -> None:
    """Captura una orden aprobada; si ya se capturó, consulta la orden existente."""
    with _db() as connection:
        row = connection.execute(
            "SELECT install_id, status, email FROM orders WHERE id=?", (order_id,)
        ).fetchone()

    if not row:
        logger.warning("Se solicitó capturar una orden que no existe en la base local: %s", order_id)
        return
    if row[1] == "paid":
        return
    if row[1] == "failed":
        return

    encoded_order_id = urllib.parse.quote(order_id, safe="")
    try:
        try:
            paypal_order = _paypal(f"/v2/checkout/orders/{encoded_order_id}/capture", {})
            logger.info("Respuesta de captura PayPal para orden %s: status=%s", order_id, paypal_order.get("status"))
        except PayPalAPIError as exc:
            # PayPal puede responder 422 si la orden ya fue capturada. En ese caso,
            # consultar la orden permite recuperar una captura completada previamente.
            if exc.status == 422:
                logger.warning("PayPal devolvió 422 al capturar %s; se consultará la orden: %s", order_id, exc.detail)
                paypal_order = _paypal(f"/v2/checkout/orders/{encoded_order_id}", method="GET")
            else:
                raise

        order_status, capture, unit = _order_payment_details(paypal_order)
        capture_status = capture.get("status", "UNKNOWN")
        amount = capture.get("amount") or {}
        returned_custom_id = unit.get("custom_id") or capture.get("custom_id")

        amount_matches = amount.get("value") == PRICE and amount.get("currency_code") == CURRENCY
        install_matches = returned_custom_id == row[0]
        payment_completed = order_status == "COMPLETED" and capture_status == "COMPLETED"

        if payment_completed and amount_matches and install_matches:
            license_key = make_license(row[2], row[0])
            with _db() as connection:
                connection.execute(
                    "UPDATE orders SET status='paid', license=? WHERE id=? AND status!='paid'",
                    (license_key, order_id),
                )
            logger.info("Pago verificado y licencia emitida para la orden %s", order_id)
            return

        # No marcar como fallida una orden que simplemente todavía no terminó.
        # Si hay discrepancia de importe/divisa/instalación, no se entrega licencia.
        if payment_completed and not (amount_matches and install_matches):
            logger.error(
                "Pago completado pero no válido para %s: amount_matches=%s install_matches=%s currency=%s value=%s",
                order_id, amount_matches, install_matches,
                amount.get("currency_code"), amount.get("value"),
            )
            with _db() as connection:
                connection.execute("UPDATE orders SET status='failed' WHERE id=? AND status!='paid'", (order_id,))
            return

        logger.warning(
            "Orden %s todavía no verificable: order_status=%s capture_status=%s. Se conserva pending.",
            order_id, order_status, capture_status,
        )

    except Exception:
        # Se registra el error completo en Render. La orden queda pending para
        # permitir que LevelClips vuelva a consultar sin entregar una licencia falsa.
        logger.exception("Error al capturar/verificar el pago PayPal de la orden %s", order_id)


@app.get("/", response_class=HTMLResponse)
def home():
    return "<meta charset='utf-8'><h2>LevelClips License Server</h2><p>Servidor activo.</p>"


@app.get("/health")
def health():
    return {"ok": True, "environment": PAYPAL_ENV}


@app.post("/api/orders")
def create_order(body: dict = Body(...)):
    install_id = str(body.get("install_id") or "")[:64]
    email = str(body.get("email") or "").strip().lower()[:120]
    if not install_id or not email.endswith(("@gmail.com", "@googlemail.com")):
        raise HTTPException(400, "Falta install_id o el Gmail vinculado")

    public_url = os.environ.get("PUBLIC_URL", "").rstrip("/")
    if not public_url.startswith("https://"):
        raise HTTPException(500, "PUBLIC_URL debe ser la dirección HTTPS pública del servidor")

    try:
        order = _paypal(
            "/v2/checkout/orders",
            {
                "intent": "CAPTURE",
                "purchase_units": [
                    {
                        "custom_id": install_id,
                        "description": "LevelClips Pro",
                        "amount": {"currency_code": CURRENCY, "value": PRICE},
                    }
                ],
                "payment_source": {
                    "paypal": {
                        "experience_context": {
                            "return_url": f"{public_url}/paid",
                            "cancel_url": f"{public_url}/cancelado",
                            "user_action": "PAY_NOW",
                        }
                    }
                },
            },
        )
    except Exception as exc:
        logger.exception("No se pudo crear la orden PayPal")
        raise HTTPException(502, f"No se pudo crear la orden PayPal: {type(exc).__name__}") from exc

    approve_url = next(
        (link["href"] for link in order.get("links", []) if link.get("rel") in ("payer-action", "approve")),
        "",
    )
    if not approve_url or not order.get("id"):
        logger.error("PayPal no devolvió id/enlace de aprobación. Respuesta: %s", order)
        raise HTTPException(502, "PayPal no devolvió el enlace de pago")

    with _db() as connection:
        connection.execute(
            "INSERT OR REPLACE INTO orders (id, install_id, status, license, email) VALUES (?,?,?,?,?)",
            (order["id"], install_id, "pending", "", email),
        )
    logger.info("Orden PayPal creada: %s", order["id"])
    return {"order_id": order["id"], "approve_url": approve_url}


@app.get("/paid", response_class=HTMLResponse)
def paid(token: str = ""):
    if not token:
        return HTMLResponse(
            "<meta charset='utf-8'><h2>No se recibió el identificador del pago.</h2>",
            status_code=400,
        )

    _capture(token)
    with _db() as connection:
        row = connection.execute("SELECT status FROM orders WHERE id=?", (token,)).fetchone()

    if row and row[0] == "paid":
        title = "Pago confirmado"
        message = "Tu pago fue confirmado. Vuelve a LevelClips; la licencia se activará automáticamente."
    elif row and row[0] == "failed":
        title = "No se pudo validar el pago"
        message = "No se pudo validar esta compra. Vuelve a LevelClips y consulta el estado del pedido."
    else:
        title = "Pago en verificación"
        message = "PayPal devolvió la operación. Vuelve a LevelClips; estamos verificando el pago."

    return HTMLResponse(
        "<meta charset='utf-8'><body style='font-family:sans-serif;text-align:center;padding:60px'>"
        f"<h2>{title}</h2><p>{message}</p></body>"
    )


@app.get("/cancelado", response_class=HTMLResponse)
def cancelled():
    return "<meta charset='utf-8'><body style='font-family:sans-serif;text-align:center;padding:60px'><h2>Pago cancelado</h2><p>Puedes volver a LevelClips e intentarlo de nuevo.</p></body>"


@app.get("/api/orders/{order_id}")
def order_status(order_id: str, install_id: str = ""):
    with _db() as connection:
        row = connection.execute(
            "SELECT install_id, status, license FROM orders WHERE id=?", (order_id,)
        ).fetchone()

    if not row or row[0] != install_id:
        raise HTTPException(404, "Orden no encontrada")

    if row[1] == "pending":
        _capture(order_id)
        with _db() as connection:
            row = connection.execute(
                "SELECT install_id, status, license FROM orders WHERE id=?", (order_id,)
            ).fetchone()

    # La licencia solo se entrega después de verificar estado, importe, divisa e instalación.
    return {"status": row[1], "license": row[2] if row[1] == "paid" else ""}
