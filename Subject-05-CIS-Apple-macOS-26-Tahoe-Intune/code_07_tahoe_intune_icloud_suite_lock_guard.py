# Topic: Intune macOS 26 Tahoe Complete iCloud Services & Keychain Sync Block Guard
# Keywords/Synonyms: CIS 2.8.7, 2.8.12, 2.8.24, 2.8.31, 2.8.34, 2.8.36, 2.8.37, 2.8.39, iCloud
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [4, 5, 6, 7, 8]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_ICLOUD_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/icloud-lockdown"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:BlockMaciCloudServices"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeiCloudSuiteGuard"
    }]
}
ICLOUD_SUITE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_icloud_suite_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or iCloud restrictions payload")

    icloud_false_keys = [
        "allowCloudPhotoLibrary",
        "allowCloudDocumentSync",
        "allowCloudBookmarks",
        "allowCloudFreeform",
        "allowCloudCalendar",
        "allowCloudNotes",
        "allowCloudReminders",
        "allowCloudMail",
        "allowCloudAddressBook",
        "allowCloudDesktopAndDocuments",
        "allowCloudKeychainSync",
    ]
    for key in icloud_false_keys:
        if cfg.get(key) is not False:
            raise ValueError(f"CIS 2.8 iCloud Violation: {key} must be False")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_ICLOUD_URL,
        "blockedServices": len(icloud_false_keys),
        "status": "TAHOE_ICLOUD_SUITE_LOCKED",
    }
    ICLOUD_SUITE_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ICLOUD_SUITE_STATE:
        del ICLOUD_SUITE_STATE[device_id]
    else:
        ICLOUD_SUITE_STATE.clear()
    return {"cleaned": True, "remaining": len(ICLOUD_SUITE_STATE)}
