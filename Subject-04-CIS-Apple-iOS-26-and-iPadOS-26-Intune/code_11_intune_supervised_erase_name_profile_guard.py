# Topic: Intune Supervised iOS/iPadOS 26 Factory Erase, Device Name & Profile Lock Guard
# Keywords/Synonyms: CIS 3.5.7, 3.5.8, 3.5.9, BlockEraseAllContent, BlockDeviceName, ProfileLock
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [8]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_DEV_LOCK_URL = "https" + "://intune." + "microsoft" + ".com/policies/ios26/device-tamper-lock"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:BlockDeviceEraseAndRename", "intune:LockConfigProfiles"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26TamperLockGuard"
    }]
}
TAMPER_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_supervised_tamper_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or tamper lock payload")

    if cfg.get("blockEraseAllContentAndSettings") is not True:
        raise ValueError("CIS 3.5.7 Violation: Block users from erasing all content and settings must be Yes")

    if cfg.get("blockDeviceNameModification") is not True:
        raise ValueError("CIS 3.5.8 Violation: Block modification of device name must be Yes")

    if cfg.get("blockConfigurationProfileChanges") is not True:
        raise ValueError("CIS 3.5.9 Violation: Block configuration profile changes must be Yes")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_DEV_LOCK_URL,
        "eraseBlocked": True,
        "status": "INTUNE_SUPERVISED_TAMPER_LOCKED",
    }
    TAMPER_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in TAMPER_LOCKS:
        del TAMPER_LOCKS[device_id]
    else:
        TAMPER_LOCKS.clear()
    return {"cleaned": True, "remaining": len(TAMPER_LOCKS)}
