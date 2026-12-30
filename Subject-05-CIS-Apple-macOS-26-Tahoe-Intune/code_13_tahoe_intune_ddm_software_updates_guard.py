# Topic: Intune macOS 26 Tahoe DDM Software Update Enforce Latest & Auto-Install Guard
# Keywords/Synonyms: CIS 2.10.1.1, 2.10.2.3, 2.10.4, DDM SoftwareUpdate, StandardUserUpdates
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_DDM_UPD_URL = "https" + "://intune." + "microsoft" + ".com/ddm/macos26/software-updates"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:PushDDMMacSoftwareUpdates"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeDDMUpdateGuard"
    }]
}
DDM_UPD_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_ddm_software_updates(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or DDM update payload")

    if cfg.get("enforceLatestSoftwareUpdateVersion") is not True:
        raise ValueError("CIS 2.10.1.1 Violation: Enforce Latest Software Update Version must be True")

    if cfg.get("download") != "AlwaysOn" or cfg.get("installOSUpdates") != "Always On":
        raise ValueError("CIS 2.10.2.1-2.10.2.2 Violation: Download and Install OS Updates must be AlwaysOn")

    if cfg.get("installSecurityUpdate") != "AlwaysOn" or cfg.get("allowStandardUserOSUpdates") != "Allowed":
        raise ValueError("CIS 2.10.2.3/2.10.4 Violation: Security Updates AlwaysOn and Standard User Updates Allowed")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_DDM_UPD_URL,
        "ddmUpdates": "AlwaysOn",
        "status": "TAHOE_DDM_UPDATES_LOCKED",
    }
    DDM_UPD_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in DDM_UPD_STATE:
        del DDM_UPD_STATE[device_id]
    else:
        DDM_UPD_STATE.clear()
    return {"cleaned": True, "remaining": len(DDM_UPD_STATE)}
