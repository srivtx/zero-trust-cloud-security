"""Stateless HS256 JWT implementation and RBAC policy enforcement."""

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Set


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


class AuthError(Exception):
    """Raised when JWT authentication or RBAC authorization fails."""

    def __init__(self, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class Principal:
    subject: str
    role: str
    scopes: Set[str]


ROLE_PERMISSIONS: Dict[str, Set[str]] = {
    "viewer": {"read:data"},
    "editor": {"read:data", "write:data"},
    "admin": {"read:data", "write:data", "admin:audit", "admin:users"},
}


class JWTAuthenticator:
    """Signs and verifies HS256 JSON Web Tokens with expiration and RBAC checks."""

    def __init__(self, secret_key: bytes, issuer: str = "zero-trust-gateway") -> None:
        if len(secret_key) < 16:
            raise ValueError("JWT secret key must be at least 16 bytes")
        self._secret = secret_key
        self.issuer = issuer

    def issue_token(self, subject: str, role: str, ttl_seconds: int = 3600) -> str:
        if role not in ROLE_PERMISSIONS:
            raise ValueError(f"Unknown role: {role}")
        now = int(time.time())
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "iss": self.issuer,
            "sub": subject,
            "role": role,
            "scopes": sorted(ROLE_PERMISSIONS[role]),
            "iat": now,
            "exp": now + ttl_seconds,
        }
        h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"

    def verify_token(self, token: str) -> Principal:
        parts = token.split(".")
        if len(parts) != 3:
            raise AuthError("Malformed JWT", 401)
        h_b64, p_b64, s_b64 = parts
        try:
            header = json.loads(_b64url_decode(h_b64))
            payload = json.loads(_b64url_decode(p_b64))
            provided_sig = _b64url_decode(s_b64)
        except Exception as exc:
            raise AuthError("Invalid JWT encoding", 401) from exc

        # Reject algorithm confusion attacks (e.g., alg=none)
        if header.get("alg") != "HS256":
            raise AuthError("Unsupported JWT algorithm", 401)

        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise AuthError("Invalid JWT signature", 401)

        now = int(time.time())
        if payload.get("iss") != self.issuer:
            raise AuthError("Invalid JWT issuer", 401)
        if int(payload.get("exp", 0)) <= now:
            raise AuthError("JWT has expired", 401)

        role = payload.get("role", "")
        scopes = set(payload.get("scopes", []))
        return Principal(subject=str(payload.get("sub", "")), role=role, scopes=scopes)

    @staticmethod
    def require_scope(principal: Principal, required_scope: str) -> None:
        if required_scope not in principal.scopes:
            raise AuthError(
                f"Insufficient permissions: role '{principal.role}' lacks '{required_scope}'",
                403,
            )
