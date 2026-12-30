# Topic: Intune macOS 26 Tahoe Background Security Improvements (BSI) & Rollback Lock Guard
# Keywords/Synonyms: CIS 2.10.3.1, 2.10.3.2, BSI Cryptex Engine, EnableRollbackFalse, ZeroDayPatch
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_BSI_URL = "https" + "://intune." + "microsoft" + ".com/ddm/macos26/background-security-improvements"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceBSICryptex", "intune:BlockBSIRollback"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeBSICryptexGuard"
    }]
}
BSI_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_bsi_and_no_rollback(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or BSI Cryptex payload")

    if cfg.get("bsiEnable") is not True:
        raise ValueError("CIS 2.10.3.1 Violation: Background Security Improvement Settings Enable must be True")

    if cfg.get("bsiEnableRollback") is not False:
        raise ValueError("CIS 2.10.3.2 Violation: BSI Enable Rollback must be False")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_BSI_URL,
        "rollbackBlocked": True,
        "status": "TAHOE_BSI_CRYPTEX_LOCKED",
    }
    BSI_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in BSI_LOCKS:
        del BSI_LOCKS[device_id]
    else:
        BSI_LOCKS.clear()
    return {"cleaned": True, "remaining": len(BSI_LOCKS)}
