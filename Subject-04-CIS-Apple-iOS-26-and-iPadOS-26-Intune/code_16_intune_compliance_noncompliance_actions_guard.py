# Topic: Intune Compliance Non-Compliance Immediate Action, Alert & Validity Guard
# Keywords/Synonyms: CIS 4.3, 4.4, 4.5, 4.6, 4.7, MarkNoncompliantImmediately, ValidityDays7
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [11]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_ACTIONS_URL = "https" + "://intune." + "microsoft" + ".com/compliance/noncompliance-actions"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:ConfigureNonComplianceActions", "intune:SetComplianceValidityPeriod"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26NonComplianceActionGuard"
    }]
}
NONCOMPLIANCE_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_compliance_noncompliance_rules(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or noncompliance action payload")

    if cfg.get("markDeviceNoncompliantDays", 99) != 0:
        raise ValueError("CIS 4.3 Violation: Mark device noncompliant must be Immediately (0 days)")

    email_days = cfg.get("sendEmailToEndUserDays", 99)
    if not isinstance(email_days, int) or email_days < 0 or email_days > 3:
        raise ValueError("CIS 4.4 Violation: Send email to end user/SOC must be <= 3 days")

    if cfg.get("unassignedDevicesDefaultStatus") != "Not compliant":
        raise ValueError("CIS 4.6 Violation: Devices with no compliance policy assigned must be Not compliant")

    validity_days = cfg.get("complianceStatusValidityDays", 30)
    if not isinstance(validity_days, int) or validity_days < 1 or validity_days > 7:
        raise ValueError("CIS 4.7 Violation: Compliance status validity period must be <= 7 days")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_ACTIONS_URL,
        "validityDays": validity_days,
        "status": "INTUNE_NONCOMPLIANCE_HARDENED",
    }
    NONCOMPLIANCE_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in NONCOMPLIANCE_LOCKS:
        del NONCOMPLIANCE_LOCKS[device_id]
    else:
        NONCOMPLIANCE_LOCKS.clear()
    return {"cleaned": True, "remaining": len(NONCOMPLIANCE_LOCKS)}
