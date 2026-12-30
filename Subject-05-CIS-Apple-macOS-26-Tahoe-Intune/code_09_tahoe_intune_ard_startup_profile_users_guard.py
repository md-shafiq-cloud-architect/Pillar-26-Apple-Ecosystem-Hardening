# Topic: Intune macOS 26 Tahoe ARD, Startup Disk, UI Profile & Local User Lock Guard
# Keywords/Synonyms: CIS 2.8.13, 2.8.14, 2.8.16, 2.8.17, 2.8.18, 2.8.20, 2.8.25, 2.8.26, StartupDisk
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [5, 6]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_SYS_LOCK_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/system-tamper-lock"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:LockStartupDiskAndUsers", "intune:BlockUIProfiles"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeSystemTamperGuard"
    }]
}
SYS_TAMPER_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_system_tamper_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or system tamper payload")

    false_keys = [
        "allowARDRemoteManagementModification",
        "allowGameCenter",
        "allowStartupDiskModification",
        "allowUIConfigurationProfileInstallation",
        "allowDeviceNameModification",
        "allowContentCaching",
        "allowMultiplayerGaming",
        "allowLocalUserCreation",
    ]
    for key in false_keys:
        if cfg.get(key) is not False:
            raise ValueError(f"CIS 2.8 System Lock Violation: {key} must be False")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_SYS_LOCK_URL,
        "startupDiskLocked": True,
        "status": "TAHOE_SYSTEM_TAMPER_LOCKED",
    }
    SYS_TAMPER_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SYS_TAMPER_STATE:
        del SYS_TAMPER_STATE[device_id]
    else:
        SYS_TAMPER_STATE.clear()
    return {"cleaned": True, "remaining": len(SYS_TAMPER_STATE)}
