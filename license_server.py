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
