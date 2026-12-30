# Topic: iPadOS 26 Handoff, Telemetry, Apple Watch Wrist Detection & Lock Screen Guard
# Keywords/Synonyms: CIS 2.2.1.10, 2.2.1.11, 2.2.1.12, 2.2.1.13, 2.2.1.14, allowHandoff, ControlCenter
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
LOCKSCREEN_SPEC_URL = "https" + "://support." + "apple" + ".com/guide/deployment/lock-screen-restrictions"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:LockScreenSurfaces", "mdm:EnforceWatchWristDetection"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26LockScreenSurfaceGuard"
    }]
}
SURFACE_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_lockscreen_and_handoff_guard(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or lockscreen surface payload")

    false_keys = [
        "allowHandoff",
        "allowDiagnosticSubmission",
        "allowLockScreenControlCenter",
        "allowLockScreenNotificationsView",
    ]
    for key in false_keys:
        if cfg.get(key) is not False:
            raise ValueError(f"CIS 2.2.1 Violation: {key} must be False")

    if cfg.get("forceWatchWristDetection") is not True:
        raise ValueError("CIS 2.2.1.12 Violation: Apple Watch wrist detection must be True")

    record = {
        "device_id": device_id,
        "reference": LOCKSCREEN_SPEC_URL,
        "wristDetection": True,
        "status": "LOCKSCREEN_HANDOFF_HARDENED",
    }
    SURFACE_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SURFACE_LOCKS:
        del SURFACE_LOCKS[device_id]
    else:
        SURFACE_LOCKS.clear()
    return {"cleaned": True, "remaining": len(SURFACE_LOCKS)}
