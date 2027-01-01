"""Offline licences, signed with SP Sankar's Ed25519 key. No call-home.

When a licence expires, the product keeps running and shows a reminder; the buyer decides what happens next.
Licence file: PAYSEC_LICENCE (path) or $PAYSEC_DATA/licence.json.
"""
from __future__ import annotations

import base64
import json
import os
from datetime import date

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from .db import DATA_DIR

PUBLIC_KEY_HEX = "ec978726b2d864e784a5f4ec1b8d41fa052f75dc71ea83c1fa5bf5d1c6fe8df7"


def _canon(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def issue(private_key_pem: bytes, customer: str, edition: str, expires: str, seats: int = 25) -> dict:
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("The licence key must be an Ed25519 private key.")
    payload = {"product": "PaySec Review", "customer": customer, "edition": edition, "expires": expires,
               "seats": seats, "issued": date.today().isoformat()}
    return {"licence": payload, "signature": base64.b64encode(key.sign(_canon(payload))).decode()}


def status() -> dict:
    path = os.environ.get("PAYSEC_LICENCE", os.path.join(DATA_DIR, "licence.json"))
    if not os.path.exists(path):
        return {"valid": False, "state": "missing", "message": "No licence installed. Running in evaluation mode with the sample app."}
    try:
        data = json.load(open(path))
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(PUBLIC_KEY_HEX))
        pub.verify(base64.b64decode(data["signature"]), _canon(data["licence"]))
    except (InvalidSignature, KeyError, ValueError, json.JSONDecodeError):
        return {"valid": False, "state": "invalid", "message": "The licence file could not be verified."}
    lic = data["licence"]
    days = (date.fromisoformat(lic["expires"]) - date.today()).days
    if days < 0:
        return {"valid": True, "state": "expired", "days_left": days, **lic,
                "message": f"Your {lic['edition']} licence ended on {lic['expires']}. Everything keeps working; contact SP Sankar to continue."}
    return {"valid": True, "state": "active", "days_left": days, **lic,
            "message": f"{lic['edition']} licence for {lic['customer']}, {days} days left."}
