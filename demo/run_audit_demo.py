"""Demo CLI running the Cloud Security Posture & IAM Policy Auditor on sample cloud configs."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cloudsec import CloudSecurityAuditor


def main() -> None:
    auditor = CloudSecurityAuditor()

    sample_iam = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"},
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::app-assets/*"},
        ],
    }
    sample_cloud = {
        "security_groups": [
            {"name": "prod-db-sg", "ingress": [{"cidr": "0.0.0.0/0", "port": 5432}]},
            {"name": "web-sg", "ingress": [{"cidr": "0.0.0.0/0", "port": 443}]},
        ],
        "storage_buckets": [
            {"name": "customer-backups", "public_access": True, "encryption_at_rest": False},
            {"name": "private-logs", "public_access": False, "encryption_at_rest": True},
        ],
        "endpoints": [
            {"name": "legacy-api", "min_tls_version": "1.0"},
            {"name": "edge-gateway", "min_tls_version": "1.3"},
        ],
    }

    findings = auditor.audit_iam_policy(sample_iam, "prod-iam") + auditor.audit_cloud_config(sample_cloud, "prod-vpc")
    report = auditor.summarize(findings)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
