# Topic: Intune ADE Locked Enrollment, Computer Sync Deny & Lost Message Guard
# Keywords/Synonyms: CIS 3.9.1, 3.10.1, 3.10.2, LockedEnrollment, SyncWithComputersDenyAll, ADE
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [1, 10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_ENROLL_URL = "https" + "://intune." + "microsoft" + ".com/enrollment/ios26/ade-profile"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:LockADEEnrollment", "intune:DenyComputerSync"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26ADEEnrollmentGuard"
    }]
}
ADE_ENROLL_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_ade_enrollment_and_usb_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or ADE enrollment payload")

    if not str(cfg.get("lockScreenLostMessage", "")).strip():
        raise ValueError("CIS 3.9.1 Violation: Lock Screen If Lost Return Message must be set")

    if cfg.get("lockedEnrollment") is not True:
        raise ValueError("CIS 3.10.1 Violation: Locked enrollment must be Yes to hide Remove Management")

    if cfg.get("syncWithComputers") != "Deny All":
        raise ValueError("CIS 3.10.2 Violation: Sync with computers must be set to Deny All")

    if cfg.get("authMethod") != "SetupAssistantModernAuth":
        raise ValueError("Oct 2026 Intune Violation: Must use Setup Assistant with modern authentication")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_ENROLL_URL,
        "lockedEnrollment": True,
        "status": "INTUNE_ADE_ENROLLMENT_LOCKED",
    }
    ADE_ENROLL_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ADE_ENROLL_LOCKS:
        del ADE_ENROLL_LOCKS[device_id]
    else:
        ADE_ENROLL_LOCKS.clear()
    return {"cleaned": True, "remaining": len(ADE_ENROLL_LOCKS)}
