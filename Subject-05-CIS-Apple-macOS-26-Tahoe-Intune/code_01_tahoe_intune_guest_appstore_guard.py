# Topic: Intune macOS 26 Tahoe Guest Account Disable & App Store Update-Only Guard
# Keywords/Synonyms: CIS 2.1.1.1, 2.2.1, DisableGuestAccount, RestrictStoreSoftwareUpdateOnly, Intune
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [1, 2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_MAC_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/accounts-appstore"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:DisableMacGuestAccount", "intune:RestrictMacAppStore"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeAccountStoreGuard"
    }]
}
ACCOUNT_STORE_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_guest_and_appstore(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Tahoe account/store payload")

    if cfg.get("disableGuestAccount") is not True:
        raise ValueError("CIS 2.1.1.1 Violation: Disable Guest Account must be True")

    if cfg.get("restrictStoreSoftwareUpdateOnly") is not True:
        raise ValueError("CIS 2.2.1 Violation: Restrict Store Software Update Only must be True")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_MAC_URL,
        "guestDisabled": True,
        "status": "TAHOE_GUEST_APPSTORE_LOCKED",
    }
    ACCOUNT_STORE_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ACCOUNT_STORE_LOCKS:
        del ACCOUNT_STORE_LOCKS[device_id]
    else:
        ACCOUNT_STORE_LOCKS.clear()
    return {"cleaned": True, "remaining": len(ACCOUNT_STORE_LOCKS)}
