# Topic: Intune macOS 26 Tahoe Screensaver Immediate Password & System Extensions Guard
# Keywords/Synonyms: CIS 2.11.2.1, 2.11.3.1, AskForPasswordDelay0, SystemExtensions, TeamID
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [11]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_SYSEXT_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/screensaver-sysext"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:LockScreensaverPassword", "intune:BlockSystemExtensionOverrides"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeScreensaverSysExtGuard"
    }]
}
SYSEXT_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_screensaver_and_sysext(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or screensaver/sysext payload")

    if cfg.get("askForPassword") is not True or cfg.get("askForPasswordDelay", 99) != 0:
        raise ValueError("CIS 2.11.2.1 Violation: Ask For Password must be True with delay 0")

    if cfg.get("allowSystemExtensionUserOverrides") is not False:
        raise ValueError("CIS 2.11.3.1 Violation: System Extensions Allow User Overrides must be False")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_SYSEXT_URL,
        "userOverridesBlocked": True,
        "status": "TAHOE_SCREENSAVER_SYSEXT_LOCKED",
    }
    SYSEXT_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SYSEXT_LOCKS:
        del SYSEXT_LOCKS[device_id]
    else:
        SYSEXT_LOCKS.clear()
    return {"cleaned": True, "remaining": len(SYSEXT_LOCKS)}
