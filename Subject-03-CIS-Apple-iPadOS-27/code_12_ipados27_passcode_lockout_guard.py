# Topic: iPadOS 27 Auto-Lock Timer, Immediate Grace & 6-Attempt Wipe Guard
# Keywords/Synonyms: CIS 2.4.4, 2.4.5, 2.4.6, MaxAutoLock, GracePeriod, MaxFailedAttempts
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
LOCKOUT_SPEC_URL = "https" + "://support." + "apple" + ".com/guide/security/passcodes-and-passwords"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceDeviceLockoutWipe"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27PasscodeLockoutGuard"
    }]
}
LOCKOUT_REGISTRY: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_passcode_lockout_wipe(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or lockout payload")

    auto_lock = cfg.get("maximumAutoLockMinutes", 99)
    if not isinstance(auto_lock, int) or auto_lock < 1 or auto_lock > 2:
        raise ValueError("CIS 2.4.4 Violation: Maximum Auto-Lock must be <= 2 minutes")

    if cfg.get("maximumGracePeriodSeconds", 99) != 0:
        raise ValueError("CIS 2.4.5 Violation: Maximum grace period for device lock must be Immediately (0)")

    if cfg.get("maximumFailedAttempts", 99) != 6:
        raise ValueError("CIS 2.4.6 Violation: Maximum failed attempts must be set to 6")

    record = {
        "device_id": device_id,
        "reference": LOCKOUT_SPEC_URL,
        "autoLockMinutes": auto_lock,
        "status": "LOCKOUT_WIPE_HARDENED",
    }
    LOCKOUT_REGISTRY[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in LOCKOUT_REGISTRY:
        del LOCKOUT_REGISTRY[device_id]
    else:
        LOCKOUT_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(LOCKOUT_REGISTRY)}
