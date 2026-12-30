# Topic: Intune macOS 26 Tahoe DDM Passcode Regex, Lockout, Length & Rotation Guard
# Keywords/Synonyms: CIS 2.9.1.6, 2.9.1.13, ICU Regex, MinLength15, MaxFailedAttempts5
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [9]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_DDM_COMP_URL = "https" + "://intune." + "microsoft" + ".com/ddm/macos26/passcode-complexity"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceDDMPasscodeComplexity"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoePasscodeComplexGuard"
    }]
}
PWD_COMP_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_ddm_passcode_complexity(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or passcode complexity payload")

    if cfg.get("requirePasscodeOnDevice") is not True or not str(cfg.get("icuRegex", "")).strip():
        raise ValueError("CIS 2.9.1.6-2.9.1.7 Violation: Require Passcode and ICU Regex must be defined")

    failed = cfg.get("maximumNumberOfFailedAttempts", 99)
    if not isinstance(failed, int) or failed < 1 or failed > 5:
        raise ValueError("CIS 2.9.1.8 Violation: Max failed attempts must be 1 to 5")

    if cfg.get("requireComplexPasscode") is not True or cfg.get("failedAttemptsResetInMinutes", 0) < 15:
        raise ValueError("CIS 2.9.1.9-2.9.1.10 Violation: Complex passcode and >=15m reset required")

    if cfg.get("requireAlphanumericPasscode") != "Enabled" or cfg.get("minimumPasscodeLength", 0) < 15:
        raise ValueError("CIS 2.9.1.11-2.9.1.12 Violation: Alphanumeric and >=15 chars required")

    if cfg.get("changeAtNextAuth") != "Enabled":
        raise ValueError("CIS 2.9.1.13 Violation: Change At Next Auth must be Enabled")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_DDM_COMP_URL,
        "minLength": cfg["minimumPasscodeLength"],
        "status": "TAHOE_DDM_COMPLEXITY_HARDENED",
    }
    PWD_COMP_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PWD_COMP_LOCKS:
        del PWD_COMP_LOCKS[device_id]
    else:
        PWD_COMP_LOCKS.clear()
    return {"cleaned": True, "remaining": len(PWD_COMP_LOCKS)}
