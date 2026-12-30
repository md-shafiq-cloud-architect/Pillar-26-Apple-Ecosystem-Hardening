# Topic: iPadOS 27 Passcode Simple Value Block, Alphanumeric & Length Guard
# Keywords/Synonyms: CIS 2.4.1, 2.4.2, 2.4.3, AllowSimpleValue, RequireAlphanumeric, MinLength
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [3, 4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PASSCODE_DDM_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/passcode-settings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforcePasscodeComplexity"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27PasscodeComplexityGuard"
    }]
}
PASSCODE_COMPLEXITY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_passcode_complexity(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or passcode complexity payload")

    if cfg.get("allowSimpleValue") is not False:
        raise ValueError("CIS 2.4.1 Violation: Allow simple passcode value must be False")

    if cfg.get("requireAlphanumericValue") is not True:
        raise ValueError("CIS 2.4.2 Violation: Require alphanumeric passcode value must be True")

    min_len = cfg.get("minimumPasscodeLength", 0)
    if not isinstance(min_len, int) or min_len < 6:
        raise ValueError("CIS 2.4.3 Violation: Minimum passcode length must be >= 6")

    record = {
        "device_id": device_id,
        "reference": PASSCODE_DDM_URL,
        "minLength": min_len,
        "status": "PASSCODE_COMPLEXITY_LOCKED",
    }
    PASSCODE_COMPLEXITY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PASSCODE_COMPLEXITY_STATE:
        del PASSCODE_COMPLEXITY_STATE[device_id]
    else:
        PASSCODE_COMPLEXITY_STATE.clear()
    return {"cleaned": True, "remaining": len(PASSCODE_COMPLEXITY_STATE)}
