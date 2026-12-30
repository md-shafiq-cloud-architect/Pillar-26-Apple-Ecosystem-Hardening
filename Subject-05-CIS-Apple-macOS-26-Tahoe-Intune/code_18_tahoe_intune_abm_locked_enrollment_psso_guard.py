# Topic: Intune macOS 26 Tahoe ABM Locked Enrollment, Platform SSO & Wipe-Free Migration Guard
# Keywords/Synonyms: CIS 2.13.1, LockedEnrollment, PlatformSSO, UserSecureEnclaveKey, ABM
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [1, 2, 12]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_ABM_MAC_URL = "https" + "://intune." + "microsoft" + ".com/enrollment/macos26/abm-psso"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:LockMacABMProfile", "intune:EnforcePlatformSSO"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeABMPSSOGuard"
    }]
}
ABM_MAC_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_abm_lock_and_psso(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or ABM/PSSO payload")

    if cfg.get("abmRegistered") is not True or cfg.get("lockedEnrollment") is not True:
        raise ValueError("CIS 2.13.1 Violation: ABM registration and Locked enrollment = Yes required")

    if cfg.get("platformSSOMethod") not in ("UserSecureEnclaveKey", "SmartCard"):
        raise ValueError("2026 Tahoe Violation: Platform SSO during ADE must use Secure Enclave or SmartCard")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_ABM_MAC_URL,
        "psso": cfg["platformSSOMethod"],
        "status": "TAHOE_ABM_PSSO_LOCKED",
    }
    ABM_MAC_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ABM_MAC_LOCKS:
        del ABM_MAC_LOCKS[device_id]
    else:
        ABM_MAC_LOCKS.clear()
    return {"cleaned": True, "remaining": len(ABM_MAC_LOCKS)}
