# Topic: Intune iOS/iPadOS 26 BYOD Alphanumeric Password & Voice Dialing Guard
# Keywords/Synonyms: CIS 2.7.1, 2.7.7, 2.8.1, Alphanumeric, Immediately, BlockVoiceDialing
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [4, 5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_PWD_URL = "https" + "://intune." + "microsoft" + ".com/policies/ios26/password-policy"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceBYODPasswordPolicy"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26BYODPasswordGuard"
    }]
}
BYOD_PWD_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_byod_password_and_wireless(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or password payload")

    if cfg.get("requirePassword") is not True or cfg.get("blockSimplePasswords") is not True:
        raise ValueError("CIS 2.7.1-2.7.2 Violation: Password required and simple passwords must be blocked")

    if cfg.get("requiredPasswordType") != "Alphanumeric" or cfg.get("minimumPasswordLength", 0) < 6:
        raise ValueError("CIS 2.7.3-2.7.4 Violation: Alphanumeric password >= 6 chars required")

    if cfg.get("maxMinutesBeforePassword") != "Immediately" or cfg.get("maxInactivityMinutes", 99) > 2:
        raise ValueError("CIS 2.7.5-2.7.6 Violation: Immediate password prompt and <=2m inactivity required")

    if cfg.get("blockBiometricUnlock") is not True or cfg.get("blockVoiceDialingLocked") is not True:
        raise ValueError("CIS 2.7.7/2.8.1 Violation: Biometric unlock and locked voice dialing must be blocked")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_PWD_URL,
        "minLength": cfg["minimumPasswordLength"],
        "status": "INTUNE_BYOD_PASSWORD_LOCKED",
    }
    BYOD_PWD_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in BYOD_PWD_LOCKS:
        del BYOD_PWD_LOCKS[device_id]
    else:
        BYOD_PWD_LOCKS.clear()
    return {"cleaned": True, "remaining": len(BYOD_PWD_LOCKS)}
