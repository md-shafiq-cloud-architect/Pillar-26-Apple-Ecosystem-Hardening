# Topic: Intune macOS 26 Tahoe DDM Passcode Age, Grace Period, Auto-Lock & Reuse Guard
# Keywords/Synonyms: CIS 2.9.1.1, 2.9.1.5, DDM Passcode, MaxGracePeriod0, ReuseLimit24
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [8]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_DDM_PWD_URL = "https" + "://intune." + "microsoft" + ".com/ddm/macos26/passcode-timers"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceDDMPasscodeTimers"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoePasscodeTimerGuard"
    }]
}
PWD_TIMER_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_ddm_passcode_timers(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or DDM passcode timer payload")

    max_age = cfg.get("maximumPasscodeAgeInDays", 0)
    if not isinstance(max_age, int) or max_age < 1 or max_age > 365:
        raise ValueError("CIS 2.9.1.1 Violation: Maximum Passcode Age must be 1 to 365 days")

    if cfg.get("maximumGracePeriod", 99) != 0:
        raise ValueError("CIS 2.9.1.2 Violation: Maximum Grace Period must be 0")

    auto_lock = cfg.get("automaticDeviceLock", 0)
    if not isinstance(auto_lock, int) or auto_lock < 1 or auto_lock > 15:
        raise ValueError("CIS 2.9.1.3 Violation: Automatic Device Lock must be 1 to 15 minutes")

    if cfg.get("minimumComplexCharacters", 0) < 1 or cfg.get("passcodeReuseLimit", 0) < 24:
        raise ValueError("CIS 2.9.1.4-2.9.1.5 Violation: Complex chars >=1 and reuse limit >=24 required")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_DDM_PWD_URL,
        "reuseLimit": cfg["passcodeReuseLimit"],
        "status": "TAHOE_DDM_PASSCODE_TIMERS_LOCKED",
    }
    PWD_TIMER_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PWD_TIMER_STATE:
        del PWD_TIMER_STATE[device_id]
    else:
        PWD_TIMER_STATE.clear()
    return {"cleaned": True, "remaining": len(PWD_TIMER_STATE)}
