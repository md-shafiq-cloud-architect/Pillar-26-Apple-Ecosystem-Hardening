# Topic: Intune Supervised iOS/iPadOS 26 App Store, SMB & USB Drive Block Guard
# Keywords/Synonyms: CIS 3.1.1, 3.1.5, 3.4.5, BlockAppStore, BlockNetworkDrive, BlockUSBDrive
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [5, 7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_SUP_URL = "https" + "://intune." + "microsoft" + ".com/policies/ios26/supervised-storage"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceSupervisedAppAndStorageLock"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26SupervisedStorageGuard"
    }]
}
SUP_STORAGE_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_supervised_appstore_and_files(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or supervised storage payload")

    required_yes = [
        "blockCorporateDocsInUnmanagedApps",
        "treatAirDropAsUnmanaged",
        "allowCopyPasteManagedOpenIn",
        "blockAppStore",
        "blockNetworkDriveInFilesApp",
        "blockUSBDriveInFilesApp",
    ]
    for key in required_yes:
        if cfg.get(key) is not True:
            raise ValueError(f"CIS 3.1/3.4.5 Violation: {key} must be Yes on Supervised devices")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_SUP_URL,
        "appStoreBlocked": True,
        "status": "INTUNE_SUPERVISED_STORAGE_LOCKED",
    }
    SUP_STORAGE_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SUP_STORAGE_LOCKS:
        del SUP_STORAGE_LOCKS[device_id]
    else:
        SUP_STORAGE_LOCKS.clear()
    return {"cleaned": True, "remaining": len(SUP_STORAGE_LOCKS)}
