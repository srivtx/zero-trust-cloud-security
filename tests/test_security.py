import asyncio
import json
import secrets
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cloudsec import (
    AuthError,
    CloudSecurityAuditor,
    HMACRequestVerifier,
    JWTAuthenticator,
    OWASP_SECURITY_HEADERS,
    ZeroTrustGateway,
)


async def send_signed_request(
    port: int,
    method: str,
    path: str,
    hmac_secret: bytes,
    token: str = "",
    body: bytes = b"",
    nonce: str | None = None,
    timestamp: str | None = None,
    tamper_sig: bool = False,
):
    signer = HMACRequestVerifier(hmac_secret)
    ts = timestamp or str(time.time())
    nc = nonce or secrets.token_hex(12)
    sig = signer.sign(method, path, body, ts, nc)
    if tamper_sig:
        sig = "0" * len(sig)

    headers = {
        "Host": f"127.0.0.1:{port}",
        "Content-Length": str(len(body)),
        "X-Timestamp": ts,
        "X-Nonce": nc,
        "X-Signature": sig,
        "Connection": "close",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    head = "\r\n".join([f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers.items()])
    raw_req = (head + "\r\n\r\n").encode("latin-1") + body

    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(raw_req)
        await writer.drain()
        raw_resp = await reader.read()
        resp_head, resp_body = raw_resp.split(b"\r\n\r\n", 1)
        lines = resp_head.decode("latin-1").split("\r\n")
        status = int(lines[0].split(" ")[1])
        resp_headers = dict(line.split(":", 1) for line in lines[1:] if ":" in line)
        resp_headers = {k.strip(): v.strip() for k, v in resp_headers.items()}
        return status, resp_headers, json.loads(resp_body.decode("utf-8"))
    finally:
        writer.close()
        await writer.wait_closed()


class TestZeroTrustCloudSecurity(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.jwt_secret = secrets.token_bytes(32)
        self.hmac_secret = secrets.token_bytes(32)

    async def test_jwt_tampering_and_expiration_rejected(self):
        auth = JWTAuthenticator(self.jwt_secret)
        token = auth.issue_token("alice", "admin", ttl_seconds=60)
        principal = auth.verify_token(token)
        self.assertEqual(principal.subject, "alice")
        self.assertEqual(principal.role, "admin")

        # Tampered payload should fail signature verification
        parts = token.split(".")
        tampered = f"{parts[0]}.{parts[1]}x.{parts[2]}"
        with self.assertRaises(AuthError):
            auth.verify_token(tampered)

        # Expired token should fail
        expired = auth.issue_token("bob", "viewer", ttl_seconds=-5)
        with self.assertRaises(AuthError):
            auth.verify_token(expired)

    async def test_gateway_rbac_hmac_replay_and_owasp_headers(self):
        gw = ZeroTrustGateway(self.jwt_secret, self.hmac_secret, listen_port=0)
        await gw.start()
        try:
            viewer_jwt = gw.auth.issue_token("viewer-1", "viewer")
            admin_jwt = gw.auth.issue_token("admin-1", "admin")

            # 1. Valid signed viewer request to /api/data succeeds + has OWASP headers
            fixed_nonce = secrets.token_hex(12)
            status, headers, data = await send_signed_request(
                gw.bound_port, "GET", "/api/data", self.hmac_secret, token=viewer_jwt, nonce=fixed_nonce
            )
            self.assertEqual(status, 200)
            self.assertEqual(data["role"], "viewer")
            for k, v in OWASP_SECURITY_HEADERS.items():
                self.assertEqual(headers.get(k), v)

            # 2. Replaying the exact same nonce is blocked (401 Replay Attack Detected)
            r_status, _, r_data = await send_signed_request(
                gw.bound_port, "GET", "/api/data", self.hmac_secret, token=viewer_jwt, nonce=fixed_nonce
            )
            self.assertEqual(r_status, 401)
            self.assertIn("Replay attack", r_data["error"])

            # 3. Tampered HMAC signature is blocked (401)
            t_status, _, _ = await send_signed_request(
                gw.bound_port, "GET", "/api/data", self.hmac_secret, token=viewer_jwt, tamper_sig=True
            )
            self.assertEqual(t_status, 401)

            # 4. Privilege escalation: viewer attempting POST /api/audit is blocked (403 Forbidden)
            audit_payload = json.dumps({"iam_policy": {}, "cloud_config": {}}).encode("utf-8")
            p_status, _, p_data = await send_signed_request(
                gw.bound_port, "POST", "/api/audit", self.hmac_secret, token=viewer_jwt, body=audit_payload
            )
            self.assertEqual(p_status, 403)
            self.assertIn("Insufficient permissions", p_data["error"])

            # 5. Admin submitting insecure cloud config to POST /api/audit gets full findings report
            insecure_doc = {
                "iam_policy": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}],
                },
                "cloud_config": {
                    "security_groups": [{"name": "prod-db-sg", "ingress": [{"cidr": "0.0.0.0/0", "port": 5432}]}],
                    "storage_buckets": [{"name": "customer-exports", "public_access": True, "encryption_at_rest": False}],
                    "endpoints": [{"name": "legacy-api", "min_tls_version": "1.0"}],
                },
            }
            a_status, _, report = await send_signed_request(
                gw.bound_port,
                "POST",
                "/api/audit",
                self.hmac_secret,
                token=admin_jwt,
                body=json.dumps(insecure_doc).encode("utf-8"),
            )
            self.assertEqual(a_status, 200)
            self.assertFalse(report["passed"])
            self.assertEqual(report["total_findings"], 6)
            self.assertEqual(report["by_severity"]["CRITICAL"], 3)
            self.assertEqual(report["by_severity"]["HIGH"], 2)
            self.assertEqual(report["by_severity"]["MEDIUM"], 1)
        finally:
            await gw.stop()

    def test_secret_scanner_detects_hardcoded_credentials(self):
        auditor = CloudSecurityAuditor()
        sample = 'aws_access_key = "AKIAIOSFODNN7EXAMPLE"\napi_key = "super_secret_prod_token_999"\n'
        findings = auditor.scan_text_for_secrets(sample, "deploy.env")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SEC-001", rule_ids)
        self.assertIn("SEC-003", rule_ids)


if __name__ == "__main__":
    unittest.main(verbosity=2)
