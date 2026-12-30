# Topic: Intune macOS 26 Tahoe Sharing Modifications, Factory Erase & AirPlay Guard
# Keywords/Synonyms: CIS 2.7.1, 2.8.1, 2.8.6, 2.8.19, 2.8.28, RemovalPassword, AllowEraseContent
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [4, 6, 7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_RESTR_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/restrictions-sharing"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:LockMacSharingServices", "intune:BlockMacErase"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeSharingEraseGuard"
    }]
}
SHARING_ERASE_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_sharing_and_erase_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or restrictions payload")

    if cfg.get("removalPasswordSecurelyRestricted") is not True:
        raise ValueError("CIS 2.7.1 Violation: Removal Password must be absent or restricted to admins")

    false_keys = [
        "allowBluetoothSharingModification",
        "allowPasswordSharing",
        "allowFileSharingModification",
        "allowEraseContentAndSettings",
        "allowAirPlayIncomingRequests",
        "allowMediaSharingModification",
        "allowInternetSharingModification",
        "allowPrinterSharingModification",
    ]
    for key in false_keys:
        if cfg.get(key) is not False:
            raise ValueError(f"CIS 2.8 Violation: {key} must be False")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_RESTR_URL,
        "eraseDisabled": True,
        "status": "TAHOE_SHARING_ERASE_LOCKED",
    }
    SHARING_ERASE_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SHARING_ERASE_LOCKS:
        del SHARING_ERASE_LOCKS[device_id]
    else:
        SHARING_ERASE_LOCKS.clear()
    return {"cleaned": True, "remaining": len(SHARING_ERASE_LOCKS)}
