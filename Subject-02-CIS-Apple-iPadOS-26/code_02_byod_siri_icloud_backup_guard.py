# Topic: iPadOS 26 Locked Siri, Managed App iCloud Sync & Encrypted Backup Guard
# Keywords/Synonyms: CIS 2.2.1.1, 2.2.1.2, 2.2.1.3, allowAssistantWhileLocked, forceEncryptedBackup
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
RESTRICTIONS_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/restrictions"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceDeviceRestrictions", "mdm:EnforceEncryptedBackups"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26SiriCloudBackupGuard"
    }]
}
BACKUP_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_siri_icloud_and_backups(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or restrictions payload")

    if cfg.get("allowAssistantWhileLocked") is not False:
        raise ValueError("CIS 2.2.1.1 Violation: Allow Siri while device is locked must be False")

    if cfg.get("allowManagedAppsCloudSync") is not False:
        raise ValueError("CIS 2.2.1.2 Violation: Managed apps storing data in iCloud must be False")

    if cfg.get("forceEncryptedBackup") is not True:
        raise ValueError("CIS 2.2.1.3 Violation: Force encrypted backups must be True")

    record = {
        "device_id": device_id,
        "reference": RESTRICTIONS_URL,
        "encryptedBackups": True,
        "status": "SIRI_ICLOUD_BACKUP_LOCKED",
    }
    BACKUP_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in BACKUP_LOCKS:
        del BACKUP_LOCKS[device_id]
    else:
        BACKUP_LOCKS.clear()
    return {"cleaned": True, "remaining": len(BACKUP_LOCKS)}
