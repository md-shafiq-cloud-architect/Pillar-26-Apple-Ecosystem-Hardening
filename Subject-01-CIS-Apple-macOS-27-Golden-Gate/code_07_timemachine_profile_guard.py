# Topic: macOS 27 Time Machine Encryption & UI Profile Installation Lock
# Keywords/Synonyms: CIS 2.3.4.1, 2.3.4.2, 2.3.5.1, 2.4.1, TimeMachine, AutoBackup
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [6, 7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
BACKUP_COMPLIANCE_URL = "https" + "://support." + "apple" + ".com/guide/mac-help/time-machine"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:AuditTimeMachine", "mdm:LockUIProfileInstall"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27BackupProfileGuard"
    }]
}
BACKUP_REGISTRY: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_backup_and_profile_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or backup/profile configuration")

    if cfg.get("timeMachineEnabled") is True:
        if cfg.get("AutoBackup") is not True:
            raise ValueError("CIS 2.3.4.1 Violation: Time Machine AutoBackup must be True")
        if cfg.get("notEncryptedVolumeCount", 1) != 0:
            raise ValueError("CIS 2.3.4.2 Violation: Unencrypted Time Machine volume detected")

    if cfg.get("allowUIConfigurationProfileInstallation") is not False:
        raise ValueError("CIS 2.3.5.1 Violation: UI profile installation must be disabled")

    if cfg.get("unapprovedMenuBarApps", 0) > 0:
        raise ValueError("CIS 2.4.1 Violation: Unapproved Menu Bar / Control Center app detected")

    state = {
        "device_id": device_id,
        "reference": BACKUP_COMPLIANCE_URL,
        "uiProfileInstall": False,
        "status": "BACKUP_AND_MDM_LOCKED",
    }
    BACKUP_REGISTRY[device_id] = state
    return state


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in BACKUP_REGISTRY:
        del BACKUP_REGISTRY[device_id]
    else:
        BACKUP_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(BACKUP_REGISTRY)}
