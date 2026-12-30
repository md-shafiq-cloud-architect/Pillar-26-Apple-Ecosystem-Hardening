# Topic: macOS 27 Lock Screen Idle Timeout & Login Window Hardening Guard
# Keywords/Synonyms: CIS 2.11.1, 2.11.2, 2.11.3, 2.11.4, 2.11.5, idleTime, SHOWFULLNAME
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [11, 12]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
LOGINWINDOW_URL = "https" + "://support." + "apple" + ".com/guide/deployment/login-window"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceScreenSaver", "mdm:ConfigureLoginWindow"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27LockScreenGuard"
    }]
}
LOCKSCREEN_REGISTRY: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_lockscreen_and_loginwindow(
    device_id: str,
    lock_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(lock_cfg, dict):
        raise ValueError("Invalid device_id or lock screen configuration")

    idle_time = lock_cfg.get("idleTime", 9999)
    if not isinstance(idle_time, int) or idle_time <= 0 or idle_time > 900:
        raise ValueError("CIS 2.11.1 Violation: Screen saver idleTime must be 1 to 900 seconds")

    delay = lock_cfg.get("askForPasswordDelay", 99)
    if lock_cfg.get("askForPassword") is not True or delay not in (0, 1, 2, 3, 4, 5):
        raise ValueError("CIS 2.11.2 Violation: Password required within 0 to 5 seconds")

    if not str(lock_cfg.get("LoginwindowText", "")).strip():
        raise ValueError("CIS 2.11.3 Violation: Login window legal banner text is missing")

    if lock_cfg.get("SHOWFULLNAME") is not True or lock_cfg.get("RetriesUntilHint", 1) != 0:
        raise ValueError("CIS 2.11.4-2.11.5 Violation: Name/Password prompt required and hints disabled")

    record = {
        "device_id": device_id,
        "reference": LOGINWINDOW_URL,
        "idleTime": idle_time,
        "status": "LOCKSCREEN_LOGIN_HARDENED",
    }
    LOCKSCREEN_REGISTRY[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in LOCKSCREEN_REGISTRY:
        del LOCKSCREEN_REGISTRY[device_id]
    else:
        LOCKSCREEN_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(LOCKSCREEN_REGISTRY)}
