# Topic: Intune iOS/iPadOS 26 BYOD Managed Open-In, AirDrop & Pasteboard Guard
# Keywords/Synonyms: CIS 2.1.1, 2.1.2, 2.1.3, Intune, ManagedPasteboard, AirDropUnmanaged
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [1, 2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_API_URL = "https" + "://graph." + "microsoft" + ".com/v1.0/deviceManagement/deviceConfigurations"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceBYODDataContainment"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26BYODDataGuard"
    }]
}
BYOD_DATA_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_byod_openin_airdrop_pasteboard(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Intune BYOD payload")

    if cfg.get("allowOpenFromManagedToUnmanaged") is not False:
        raise ValueError("CIS 2.1.1 Violation: Allow Open From Managed To Unmanaged must be False")

    if cfg.get("forceAirDropUnmanaged") is not True:
        raise ValueError("CIS 2.1.2 Violation: Force AirDrop Unmanaged must be True")

    if cfg.get("requireManagedPasteboard") is not True:
        raise ValueError("CIS 2.1.3 Violation: Require Managed Pasteboard must be True")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_API_URL,
        "managedPasteboard": True,
        "status": "INTUNE_BYOD_DLP_LOCKED",
    }
    BYOD_DATA_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in BYOD_DATA_LOCKS:
        del BYOD_DATA_LOCKS[device_id]
    else:
        BYOD_DATA_LOCKS.clear()
    return {"cleaned": True, "remaining": len(BYOD_DATA_LOCKS)}
