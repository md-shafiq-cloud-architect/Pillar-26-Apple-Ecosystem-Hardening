# Topic: iPadOS 27 Lock-Screen Control Center & Notification Center Lockdown Guard
# Keywords/Synonyms: CIS 2.2.1.13, 2.2.1.14, LockScreenControlCenter, 2FAPreviewLeak, AirplaneMode
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
LOCKSCREEN_URL = "https" + "://support." + "apple" + ".com/guide/deployment/lock-screen-restrictions"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:LockScreenSurfaceHardening"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27LockScreenGuard"
    }]
}
LOCKSCREEN_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_lockscreen_surfaces(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or lockscreen payload")

    if cfg.get("showControlCenterInLockScreen") is not False:
        raise ValueError("CIS 2.2.1.13 Violation: Show Control Center in Lock screen must be False")

    if cfg.get("showNotificationCenterInLockScreen") is not False:
        raise ValueError("CIS 2.2.1.14 Violation: Show Notification Center in Lock screen must be False")

    record = {
        "device_id": device_id,
        "reference": LOCKSCREEN_URL,
        "controlCenterLocked": True,
        "status": "LOCKSCREEN_SURFACES_HARDENED",
    }
    LOCKSCREEN_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in LOCKSCREEN_LOCKS:
        del LOCKSCREEN_LOCKS[device_id]
    else:
        LOCKSCREEN_LOCKS.clear()
    return {"cleaned": True, "remaining": len(LOCKSCREEN_LOCKS)}
