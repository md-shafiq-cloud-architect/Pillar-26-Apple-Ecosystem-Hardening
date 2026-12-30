# Topic: macOS 27 Security Auditing (auditd) & Log Retention Hardening Guard
# Keywords/Synonyms: CIS 3.1, 3.2, 3.3, 3.4, 3.5, auditd, audit_control, install.log, root:wheel
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [14, 15]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
AUDIT_SPEC_URL = "https" + "://developer." + "apple" + ".com/documentation/security/auditing"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceAuditdDaemon", "mdm:VerifyAuditLogACL"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27AuditLogGuard"
    }]
}
AUDIT_LOG_STATE: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_security_auditing(
    device_id: str,
    audit_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(audit_cfg, dict):
        raise ValueError("Invalid device_id or audit configuration")

    if audit_cfg.get("auditdRunning") is not True:
        raise ValueError("CIS 3.1 Violation: com.apple.auditd daemon must be running")

    required_flags = {"aa", "ad", "-ex", "-fm", "-fr", "-fw", "lo"}
    configured_flags = set(audit_cfg.get("auditFlags", []))
    if not required_flags.issubset(configured_flags):
        raise ValueError("CIS 3.2 Violation: Required audit_control flags missing")

    if audit_cfg.get("installLogTtlDays", 0) < 365 or audit_cfg.get("installLogHasMaxSize") is True:
        raise ValueError("CIS 3.3 Violation: install.log requires ttl>=365 and no all_max limit")

    if audit_cfg.get("auditExpireDays", 0) < 30:
        raise ValueError("CIS 3.4 Violation: Security audit logs must be retained >= 30 days")

    if audit_cfg.get("auditOwner") != "root:wheel" or audit_cfg.get("auditMode") != "440":
        raise ValueError("CIS 3.5 Violation: Audit records must be root:wheel with mode 440")

    record = {
        "device_id": device_id,
        "reference": AUDIT_SPEC_URL,
        "retention_days": audit_cfg["auditExpireDays"],
        "status": "AUDITD_LOGS_HARDENED",
    }
    AUDIT_LOG_STATE[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in AUDIT_LOG_STATE:
        del AUDIT_LOG_STATE[device_id]
    else:
        AUDIT_LOG_STATE.clear()
    return {"cleaned": True, "remaining": len(AUDIT_LOG_STATE)}
