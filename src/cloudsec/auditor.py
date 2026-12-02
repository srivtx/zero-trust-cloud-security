"""Cloud Security Posture & IAM Policy Auditor (AWS IAM JSON & Infrastructure Configs)."""

import json
import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, List


@dataclass
class SecurityFinding:
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    resource: str
    message: str
    remediation: str


SECRET_PATTERNS = [
    ("SEC-001", "AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("SEC-002", "Generic Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("SEC-003", "Hardcoded Secret Assignment", re.compile(r"(?i)(?:api_key|secret_key|password|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]")),
]


class CloudSecurityAuditor:
    """Audits IAM policies, cloud network security groups, storage buckets, and configs."""

    def audit_iam_policy(self, policy: Dict[str, Any], name: str = "iam-policy") -> List[SecurityFinding]:
        findings: List[SecurityFinding] = []
        statements = policy.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        for idx, stmt in enumerate(statements):
            effect = str(stmt.get("Effect", "")).lower()
            if effect != "allow":
                continue
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            resources = stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]
            principals = stmt.get("Principal")

            if "*" in actions and "*" in resources:
                findings.append(SecurityFinding(
                    rule_id="IAM-001",
                    severity="CRITICAL",
                    resource=f"{name}:Statement[{idx}]",
                    message="Wildcard admin privileges detected (Action='*' on Resource='*').",
                    remediation="Apply principle of least privilege: scope Action and Resource to specific ARNs.",
                ))
            elif "*" in actions:
                findings.append(SecurityFinding(
                    rule_id="IAM-002",
                    severity="HIGH",
                    resource=f"{name}:Statement[{idx}]",
                    message="Overly permissive wildcard Action='*' granted.",
                    remediation="Replace wildcard actions with the minimal set of required API actions.",
                ))

            if principals == "*" or (isinstance(principals, dict) and principals.get("AWS") == "*"):
                findings.append(SecurityFinding(
                    rule_id="IAM-003",
                    severity="CRITICAL",
                    resource=f"{name}:Statement[{idx}]",
                    message="Public principal ('*') allowed in resource policy.",
                    remediation="Restrict Principal to specific AWS account/role ARNs or add a strict Condition.",
                ))

        return findings

    def audit_cloud_config(self, config: Dict[str, Any], name: str = "cloud-config") -> List[SecurityFinding]:
        findings: List[SecurityFinding] = []

        # 1. Check Security Group / Firewall ingress rules
        for sg in config.get("security_groups", []):
            sg_name = sg.get("name", "unnamed-sg")
            for rule in sg.get("ingress", []):
                cidr = rule.get("cidr", "")
                port = int(rule.get("port", -1))
                if cidr == "0.0.0.0/0" and port in {22, 3389, 3306, 5432, 6379, 27017}:
                    findings.append(SecurityFinding(
                        rule_id="NET-001",
                        severity="CRITICAL",
                        resource=f"{name}:{sg_name}:port-{port}",
                        message=f"Sensitive management/database port {port} exposed to the public internet (0.0.0.0/0).",
                        remediation="Restrict ingress CIDR to corporate VPN/bastion IP ranges or private VPC subnets.",
                    ))

        # 2. Check Object Storage (S3/GCS) encryption & public access
        for bucket in config.get("storage_buckets", []):
            b_name = bucket.get("name", "unnamed-bucket")
            if bucket.get("public_access", False):
                findings.append(SecurityFinding(
                    rule_id="STR-001",
                    severity="HIGH",
                    resource=f"{name}:{b_name}",
                    message="Cloud storage bucket allows public access.",
                    remediation="Enable Block Public Access and serve public assets through a CDN/signed URLs.",
                ))
            if not bucket.get("encryption_at_rest", False):
                findings.append(SecurityFinding(
                    rule_id="STR-002",
                    severity="MEDIUM",
                    resource=f"{name}:{b_name}",
                    message="Server-side encryption at rest is disabled.",
                    remediation="Enable AES-256 or KMS-managed encryption at rest.",
                ))

        # 3. Check TLS enforcement
        for endpoint in config.get("endpoints", []):
            ep_name = endpoint.get("name", "endpoint")
            min_tls = str(endpoint.get("min_tls_version", ""))
            if min_tls not in {"1.2", "1.3"}:
                findings.append(SecurityFinding(
                    rule_id="TLS-001",
                    severity="HIGH",
                    resource=f"{name}:{ep_name}",
                    message=f"Weak or missing minimum TLS version ('{min_tls or 'none'}').",
                    remediation="Enforce TLS 1.2 or TLS 1.3 minimum on all public endpoints.",
                ))

        return findings

    def scan_text_for_secrets(self, content: str, source_name: str = "config") -> List[SecurityFinding]:
        findings: List[SecurityFinding] = []
        for rule_id, label, pattern in SECRET_PATTERNS:
            if pattern.search(content):
                findings.append(SecurityFinding(
                    rule_id=rule_id,
                    severity="CRITICAL",
                    resource=source_name,
                    message=f"Potential hardcoded secret detected ({label}).",
                    remediation="Rotate credential immediately and inject via a cloud Secrets Manager / KMS.",
                ))
        return findings

    @staticmethod
    def summarize(findings: List[SecurityFinding]) -> Dict[str, Any]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return {
            "total_findings": len(findings),
            "by_severity": counts,
            "passed": counts["CRITICAL"] == 0 and counts["HIGH"] == 0,
            "findings": [asdict(f) for f in findings],
        }
