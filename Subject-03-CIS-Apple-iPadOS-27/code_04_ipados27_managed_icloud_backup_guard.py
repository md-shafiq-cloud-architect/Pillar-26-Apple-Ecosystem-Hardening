# Topic: iPadOS 27 Managed App iCloud Isolation & Encrypted Backup Guard
# Keywords/Synonyms: CIS 2.2.1.2, 2.2.1.3, ManagedAppsCloudSync, ForceEncryptedBackups, AppleDevices
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
BACKUP_SPEC_URL = "https" + "://support." + "apple" + ".com/guide/security/backup-security"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:BlockManagediCloudSync", "mdm:ForceLocalEncryptedBackup"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27CloudBackupGuard"
    }]
}
CLOUD_BACKUP_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_managed_icloud_and_backups(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or backup restriction payload")

    if cfg.get("allowManagedAppsCloudSync") is not False:
        raise ValueError("CIS 2.2.1.2 Violation: Managed apps storing data in iCloud must be False")

    if cfg.get("forceEncryptedBackups") is not True:
        raise ValueError("CIS 2.2.1.3 Violation: Force encrypted backups via Finder/Apple Devices must be True")

    record = {
        "device_id": device_id,
        "reference": BACKUP_SPEC_URL,
        "encryptedBackups": True,
        "status": "ICLOUD_AND_BACKUP_HARDENED",
    }
    CLOUD_BACKUP_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CLOUD_BACKUP_STATE:
        del CLOUD_BACKUP_STATE[device_id]
    else:
        CLOUD_BACKUP_STATE.clear()
    return {"cleaned": True, "remaining": len(CLOUD_BACKUP_STATE)}
