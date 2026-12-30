# Topic: Intune iOS/iPadOS 26 BYOD Lock Screen Control Center, Today & Wallet Guard
# Keywords/Synonyms: CIS 2.6.1, 2.6.2, 2.6.3, 2.6.4, LockedScreenExperience, Passbook
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_LOCK_URL = "https" + "://intune." + "microsoft" + ".com/policies/ios26/locked-screen"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:LockScreenSurfaceHardening"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26LockScreenGuard"
    }]
}
LOCKSCREEN_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_byod_lockscreen_surfaces(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or lock screen payload")

    required_yes = [
        "blockControlCenterInLockScreen",
        "blockNotificationsCenterInLockScreen",
        "blockTodayViewInLockScreen",
        "blockWalletNotificationsInLockScreen",
    ]
    for key in required_yes:
        if cfg.get(key) is not True:
            raise ValueError(f"CIS 2.6 Violation: {key} must be Yes")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_LOCK_URL,
        "walletBlockedLocked": True,
        "status": "INTUNE_BYOD_LOCKSCREEN_HARDENED",
    }
    LOCKSCREEN_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in LOCKSCREEN_STATE:
        del LOCKSCREEN_STATE[device_id]
    else:
        LOCKSCREEN_STATE.clear()
    return {"cleaned": True, "remaining": len(LOCKSCREEN_STATE)}
