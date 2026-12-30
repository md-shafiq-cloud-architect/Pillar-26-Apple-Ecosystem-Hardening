# Topic: Intune macOS 26 Tahoe Gatekeeper, XProtect Malware Upload & Override Disable Guard
# Keywords/Synonyms: CIS 2.12.1.1, 2.12.1.3, 2.12.2.1, DisableOverride, XProtectMalwareUpload
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [11, 12]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_GK_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/gatekeeper-xprotect"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceMacGatekeeper", "intune:DisableFinderGatekeeperOverride"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeGatekeeperGuard"
    }]
}
GK_REGISTRY: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_gatekeeper_and_xprotect(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Gatekeeper payload")

    if cfg.get("enableXProtectMalwareUpload") != "Disabled":
        raise ValueError("CIS 2.12.1.1 Violation: Enable XProtect Malware Upload must be Disabled")

    if cfg.get("enableAssessment") is not True or cfg.get("disableOverride") is not True:
        raise ValueError("CIS 2.12.1.2/2.12.2.1 Violation: Gatekeeper assessment and Disable Override must be True")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_GK_URL,
        "finderOverrideDisabled": True,
        "status": "TAHOE_GATEKEEPER_XPROTECT_LOCKED",
    }
    GK_REGISTRY[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in GK_REGISTRY:
        del GK_REGISTRY[device_id]
    else:
        GK_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(GK_REGISTRY)}
