# Topic: Intune iOS/iPadOS 26 Compliance Policy Jailbreak Block & Minimum OS Guard
# Keywords/Synonyms: CIS 4.1, 4.2, JailbrokenDevicesBlock, MinimumOSVersion, iOS26_7_4
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [1, 10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_COMP_URL = "https" + "://graph." + "microsoft" + ".com/v1.0/deviceManagement/deviceCompliancePolicies"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceComplianceHealth", "intune:ValidateMinimumOS"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26ComplianceHealthGuard"
    }]
}
COMPLIANCE_HEALTH_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_compliance_jailbreak_and_os(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or compliance health payload")

    if cfg.get("jailbrokenDevicesAction") != "Block":
        raise ValueError("CIS 4.1 Violation: Jailbroken devices must be set to Block")

    min_os = str(cfg.get("minimumOSVersion", "")).strip()
    if not min_os or min_os < "26.7.4":
        raise ValueError("CIS 4.2 Violation: Minimum OS version must be defined (>= 26.7.4)")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_COMP_URL,
        "minimumOS": min_os,
        "status": "INTUNE_COMPLIANCE_HEALTH_VERIFIED",
    }
    COMPLIANCE_HEALTH_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in COMPLIANCE_HEALTH_STATE:
        del COMPLIANCE_HEALTH_STATE[device_id]
    else:
        COMPLIANCE_HEALTH_STATE.clear()
    return {"cleaned": True, "remaining": len(COMPLIANCE_HEALTH_STATE)}
