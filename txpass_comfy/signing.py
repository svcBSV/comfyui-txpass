"""txpass-agent-request-v1 signing helpers (secp256k1 ECDSA over SHA-256)."""

from __future__ import annotations

import hashlib
import os
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

AUTH_METHOD = "txpass-agent-request-v1"


def generate_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256K1())


def serialize_private_key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_key_pem(data: bytes) -> ec.EllipticCurvePrivateKey:
    loaded = serialization.load_pem_private_key(data, password=None)
    if not isinstance(loaded, ec.EllipticCurvePrivateKey) or not isinstance(
        loaded.curve, ec.SECP256K1
    ):
        raise ValueError("Expected a secp256k1 EC private key.")
    return loaded


def compressed_public_key_hex(key: ec.EllipticCurvePrivateKey) -> str:
    return (
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.CompressedPoint,
        )
        .hex()
        .lower()
    )


def build_agent_request_message(
    *,
    method: str,
    audience: str,
    path_and_query: str,
    timestamp: int | str,
    nonce: str,
    raw_body: bytes = b"",
) -> bytes:
    body_hash = hashlib.sha256(raw_body).hexdigest().lower()
    lines = [
        AUTH_METHOD,
        method.upper(),
        audience,
        path_and_query,
        str(timestamp),
        nonce.lower(),
        body_hash,
    ]
    return "\n".join(lines).encode("utf-8")


def sign_agent_request_headers(
    private_key: ec.EllipticCurvePrivateKey,
    *,
    method: str,
    audience: str,
    path_and_query: str,
    raw_body: bytes = b"",
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    nonce_hex = os.urandom(16).hex() if nonce is None else nonce.lower()
    msg = build_agent_request_message(
        method=method,
        audience=audience,
        path_and_query=path_and_query,
        timestamp=ts,
        nonce=nonce_hex,
        raw_body=raw_body,
    )
    sig_der = private_key.sign(msg, ec.ECDSA(hashes.SHA256()))
    return {
        "Txpass-Agent-Key": compressed_public_key_hex(private_key),
        "Txpass-Agent-Timestamp": str(ts),
        "Txpass-Agent-Nonce": nonce_hex,
        "Txpass-Agent-Signature": sig_der.hex().lower(),
    }
