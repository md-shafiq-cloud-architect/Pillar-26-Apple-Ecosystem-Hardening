# Topic: Intune Supervised iOS/iPadOS 26 Total iCloud Backup, Docs & Keychain Lock
# Keywords/Synonyms: CIS 3.3.1, 3.3.11, BlockiCloudBackup, BlockiCloudKeychain, BlockiCloudDocs
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [6, 7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_ICLOUD_SUP_URL = "https" + "://intune." + "microsoft" + ".com/policies/ios26/supervised-icloud"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:BlockSupervisediCloudSync"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26SupervisedCloudGuard"
    }]
}
SUP_ICLOUD_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_supervised_total_icloud_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or supervised iCloud payload")

    required_yes = [
        "forceEncryptedBackup",
        "blockManagedAppsCloudSync",
        "blockiCloudBackup",
        "blockiCloudDocumentAndDataSync",
        "blockiCloudKeychainSync",
        "blockHandoff",
    ]
    for key in required_yes:
        if cfg.get(key) is not True:
            raise ValueError(f"CIS 3.3 Violation: {key} must be Yes on Supervised devices")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_ICLOUD_SUP_URL,
        "keychainBlocked": True,
        "status": "INTUNE_SUPERVISED_ICLOUD_LOCKED",
    }
    SUP_ICLOUD_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SUP_ICLOUD_STATE:
        del SUP_ICLOUD_STATE[device_id]
    else:
        SUP_ICLOUD_STATE.clear()
    return {"cleaned": True, "remaining": len(SUP_ICLOUD_STATE)}
