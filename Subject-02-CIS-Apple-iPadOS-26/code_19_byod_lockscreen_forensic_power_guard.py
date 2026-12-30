# Topic: iPadOS 26 Lock-Screen Airplane Mode Block & Forensic Key Protection Guard
# Keywords/Synonyms: CIS 2.2.1.13, 2.2.1.14, LockScreen ControlCenter, USB Restricted Mode
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
FORENSIC_LOCK_URL = "https" + "://support." + "apple" + ".com/guide/security/data-protection-overview"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceLockScreenRadioLock", "mdm:EnforceUSBRestrictedMode"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26ForensicLockGuard"
    }]
}
FORENSIC_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_lockscreen_forensic_protection(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or lock-screen forensic payload")

    if cfg.get("lockScreenControlCenter") is not False or cfg.get("lockScreenNotifications") is not False:
        raise ValueError("CIS 2.2.1.13-2.2.1.14 Violation: Lock-screen Control & Notification Center must be False")

    if cfg.get("allowUSBAccessoriesWhileLocked") is not False:
        raise ValueError("Forensic Hardening Violation: USB Restricted Mode must block locked accessories")

    record = {
        "device_id": device_id,
        "reference": FORENSIC_LOCK_URL,
        "usbLocked": True,
        "status": "LOCKSCREEN_FORENSIC_HARDENED",
    }
    FORENSIC_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in FORENSIC_STATE:
        del FORENSIC_STATE[device_id]
    else:
        FORENSIC_STATE.clear()
    return {"cleaned": True, "remaining": len(FORENSIC_STATE)}
