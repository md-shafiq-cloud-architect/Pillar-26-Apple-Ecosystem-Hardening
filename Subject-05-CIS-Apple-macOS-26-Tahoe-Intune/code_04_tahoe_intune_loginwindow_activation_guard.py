# Topic: Intune macOS 26 Tahoe Login Window Full Name, Login Items & Activation Lock Guard
# Keywords/Synonyms: CIS 2.4.1.1, 2.4.2.1, 2.5.1.1, ShowFullName, DisableLoginItemsSuppression
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_LOGIN_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/login-window"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:ConfigureMacLoginWindow", "intune:ConfigureMDMActivationLock"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeLoginWindowGuard"
    }]
}
LOGIN_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_loginwindow_and_activation(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or login window payload")

    if cfg.get("showFullName") is not True:
        raise ValueError("CIS 2.4.1.1 Violation: Show Full Name must be True")

    if cfg.get("disableLoginItemsSuppression") is not True:
        raise ValueError("CIS 2.4.2.1 Violation: Disable Login Items Suppression must be True")

    if cfg.get("activationLockAllowedWhileSupervised") not in ("Allowed", "Blocked"):
        raise ValueError("CIS 2.5.1.1 Violation: Activation Lock Allowed While Supervised must be explicitly configured")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_LOGIN_URL,
        "activationLockPolicy": cfg["activationLockAllowedWhileSupervised"],
        "status": "TAHOE_LOGINWINDOW_HARDENED",
    }
    LOGIN_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in LOGIN_LOCKS:
        del LOGIN_LOCKS[device_id]
    else:
        LOGIN_LOCKS.clear()
    return {"cleaned": True, "remaining": len(LOGIN_LOCKS)}
