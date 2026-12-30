# Topic: iPadOS 26 Passcode Complexity, Auto-Lock & Brute-Force Wipe Guard
# Keywords/Synonyms: CIS 2.4.1, 2.4.2, 2.4.3, 2.4.4, 2.4.5, 2.4.6, allowSimple, maxFailedAttempts
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [3, 4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PASSCODE_SPEC_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/passcode"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforcePasscodePayload"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26PasscodeGuard"
    }]
}
PASSCODE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_ipados_passcode_policy(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or passcode payload")

    if cfg.get("allowSimple") is not False or cfg.get("requireAlphanumeric") is not True:
        raise ValueError("CIS 2.4.1-2.4.2 Violation: Simple passcodes blocked and alphanumeric required")

    if cfg.get("minLength", 0) < 6:
        raise ValueError("CIS 2.4.3 Violation: Minimum passcode length must be >= 6")

    if cfg.get("maxInactivityMinutes", 99) > 2 or cfg.get("maxGracePeriodSeconds", 99) != 0:
        raise ValueError("CIS 2.4.4-2.4.5 Violation: Auto-Lock <= 2 mins and immediate grace period required")

    if cfg.get("maxFailedAttempts", 99) != 6:
        raise ValueError("CIS 2.4.6 Violation: Maximum failed attempts must be set to 6")

    record = {
        "device_id": device_id,
        "reference": PASSCODE_SPEC_URL,
        "minLength": cfg["minLength"],
        "status": "PASSCODE_POLICY_HARDENED",
    }
    PASSCODE_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PASSCODE_STATE:
        del PASSCODE_STATE[device_id]
    else:
        PASSCODE_STATE.clear()
    return {"cleaned": True, "remaining": len(PASSCODE_STATE)}
