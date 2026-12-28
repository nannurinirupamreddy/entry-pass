"""Pass tokens: base64url(JSON payload) + "." + base64url(HMAC-SHA256 signature).

The payload carries a random pass id, the holder, and issue/expiry times in
whole seconds. Verification checks the signature in constant time before it
trusts anything inside the payload.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass


class InvalidToken(Exception):
    """Raised with a short machine-readable reason."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Pass:
    pass_id: str
    holder_id: str
    issued_at: int
    expires_at: int


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(p: Pass, key: bytes) -> str:
    body = json.dumps(
        {"pid": p.pass_id, "hid": p.holder_id, "iat": p.issued_at, "exp": p.expires_at},
        separators=(",", ":"), sort_keys=True,
    ).encode()
    mac = hmac.new(key, body, hashlib.sha256).digest()
    return f"{_b64e(body)}.{_b64e(mac)}"


def new_pass(holder_id: str, now: int, ttl_seconds: int) -> Pass:
    return Pass(secrets.token_urlsafe(16), holder_id, now, now + ttl_seconds)


def verify(token: str, key: bytes, now: int, leeway: int = 2) -> Pass:
    """Return the pass if the signature is valid and it has not expired."""
    try:
        body_part, mac_part = token.split(".")
        body, mac = _b64d(body_part), _b64d(mac_part)
    except (ValueError, TypeError):
        raise InvalidToken("malformed")
    expected = hmac.new(key, body, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise InvalidToken("bad_signature")
    try:
        d = json.loads(body)
        p = Pass(str(d["pid"]), str(d["hid"]), int(d["iat"]), int(d["exp"]))
    except (ValueError, KeyError, TypeError):
        raise InvalidToken("malformed")
    if p.issued_at > now + leeway:
        raise InvalidToken("not_yet_valid")
    if now > p.expires_at + leeway:
        raise InvalidToken("expired")
    return p
