"""HMAC-SHA256 request signing with timestamp window & nonce replay protection."""

import hashlib
import hmac
import time
from typing import Dict


class ReplayProtectionError(Exception):
    """Raised when an HMAC-signed request fails integrity or anti-replay validation."""


class HMACRequestVerifier:
    """Verifies X-Signature, X-Timestamp, and X-Nonce headers to prevent tampering & replay attacks."""

    def __init__(self, shared_secret: bytes, max_skew_seconds: int = 30) -> None:
        self._secret = shared_secret
        self.max_skew_seconds = max_skew_seconds
        self._seen_nonces: Dict[str, float] = {}

    def _prune_nonces(self, now: float) -> None:
        cutoff = now - (self.max_skew_seconds * 2)
        expired = [n for n, ts in self._seen_nonces.items() if ts < cutoff]
        for n in expired:
            del self._seen_nonces[n]

    def sign(self, method: str, path: str, body: bytes, timestamp: str, nonce: str) -> str:
        body_hash = hashlib.sha256(body).hexdigest()
        canonical = f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body_hash}".encode("utf-8")
        return hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()

    def verify(self, method: str, path: str, body: bytes, headers: Dict[str, str]) -> None:
        norm = {k.lower(): v for k, v in headers.items()}
        sig = norm.get("x-signature", "")
        ts_str = norm.get("x-timestamp", "")
        nonce = norm.get("x-nonce", "")

        if not sig or not ts_str or not nonce:
            raise ReplayProtectionError("Missing required HMAC headers (X-Signature, X-Timestamp, X-Nonce)")

        try:
            ts = float(ts_str)
        except ValueError as exc:
            raise ReplayProtectionError("Invalid X-Timestamp header") from exc

        now = time.time()
        if abs(now - ts) > self.max_skew_seconds:
            raise ReplayProtectionError("Request timestamp outside allowed skew window")

        self._prune_nonces(now)
        if nonce in self._seen_nonces:
            raise ReplayProtectionError("Replay attack detected: duplicate X-Nonce")

        expected = self.sign(method, path, body, ts_str, nonce)
        if not hmac.compare_digest(sig, expected):
            raise ReplayProtectionError("Invalid HMAC-SHA256 request signature")

        self._seen_nonces[nonce] = now
