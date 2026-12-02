"""Zero-Trust HTTP Security Gateway enforcing JWT, RBAC, HMAC anti-replay, and OWASP headers."""

import asyncio
import json
import ssl
from typing import Dict, Optional

from .auditor import CloudSecurityAuditor
from .auth import AuthError, JWTAuthenticator
from .hmac_signer import HMACRequestVerifier, ReplayProtectionError

OWASP_SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def build_hardened_response(status: int, reason: str, payload: dict) -> bytes:
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
        "Connection": "close",
        **OWASP_SECURITY_HEADERS,
    }
    head = "\r\n".join([f"HTTP/1.1 {status} {reason}"] + [f"{k}: {v}" for k, v in headers.items()])
    return (head + "\r\n\r\n").encode("latin-1") + body


class ZeroTrustGateway:
    """Async API security gateway enforcing Zero-Trust protocols."""

    def __init__(
        self,
        jwt_secret: bytes,
        hmac_secret: bytes,
        listen_host: str = "127.0.0.1",
        listen_port: int = 8443,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.ssl_context = ssl_context
        self.auth = JWTAuthenticator(jwt_secret)
        self.hmac_verifier = HMACRequestVerifier(hmac_secret)
        self.auditor = CloudSecurityAuditor()
        self._server: Optional[asyncio.AbstractServer] = None

    @property
    def bound_port(self) -> int:
        assert self._server is not None and self._server.sockets
        return self._server.sockets[0].getsockname()[1]

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle,
            self.listen_host,
            self.listen_port,
            ssl=self.ssl_context,
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=5.0)
                if not chunk:
                    return
                raw += chunk
            head_b, rest = raw.split(b"\r\n\r\n", 1)
            lines = head_b.decode("latin-1").split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            headers: Dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()

            cl = int({k.lower(): v for k, v in headers.items()}.get("content-length", "0"))
            body = rest
            while len(body) < cl:
                chunk = await asyncio.wait_for(reader.read(cl - len(body)), timeout=5.0)
                if not chunk:
                    break
                body += chunk
            body = body[:cl]

            if path == "/health":
                writer.write(build_hardened_response(200, "OK", {"status": "secure", "tls": self.ssl_context is not None}))
                await writer.drain()
                return

            # 1. Verify HMAC-SHA256 signature & anti-replay nonce
            try:
                self.hmac_verifier.verify(method, path, body, headers)
            except ReplayProtectionError as exc:
                writer.write(build_hardened_response(401, "Unauthorized", {"error": str(exc)}))
                await writer.drain()
                return

            # 2. Verify Bearer JWT & RBAC scope
            auth_header = {k.lower(): v for k, v in headers.items()}.get("authorization", "")
            if not auth_header.startswith("Bearer "):
                writer.write(build_hardened_response(401, "Unauthorized", {"error": "Missing Bearer JWT"}))
                await writer.drain()
                return

            try:
                principal = self.auth.verify_token(auth_header[7:].strip())
                if path == "/api/data" and method == "GET":
                    self.auth.require_scope(principal, "read:data")
                    resp = build_hardened_response(200, "OK", {"user": principal.subject, "role": principal.role, "data": "classified-ok"})
                elif path == "/api/audit" and method == "POST":
                    self.auth.require_scope(principal, "admin:audit")
                    doc = json.loads(body.decode("utf-8"))
                    findings = self.auditor.audit_iam_policy(doc.get("iam_policy", {})) + self.auditor.audit_cloud_config(doc.get("cloud_config", {}))
                    resp = build_hardened_response(200, "OK", self.auditor.summarize(findings))
                else:
                    resp = build_hardened_response(404, "Not Found", {"error": "Unknown route"})
            except AuthError as exc:
                reason = "Forbidden" if exc.status_code == 403 else "Unauthorized"
                resp = build_hardened_response(exc.status_code, reason, {"error": str(exc)})

            writer.write(resp)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
