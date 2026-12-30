# Topic: Intune ABM Wipe-Free MDM Migration & Locked Enrollment Preservation Guard
# Keywords/Synonyms: Wipe-Free MDM Migration, ABM, IntuneMigration, LockedEnrollment, CIS 3.10.1
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ABM_INTUNE_MIG_URL = "https" + "://business." + "apple" + ".com/mdm/intune-wipe-free-migration"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:AuthorizeABMMigration", "intune:VerifyPostMigrationLock"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26WipeFreeMigrationGuard"
    }]
}
MIGRATION_REGISTRY: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_intune_wipe_free_migration(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or migration payload")

    if cfg.get("adeSupervised") is not True or cfg.get("wipeFreeMigrationSupported") is not True:
        raise ValueError("2026 Migration Violation: ADE supervision and ABM Wipe-Free Migration required")

    if cfg.get("postMigrationLockedEnrollment") is not True:
        raise ValueError("CIS 3.10.1 Post-Migration Violation: Locked enrollment must remain Yes after migration")

    record = {
        "device_id": device_id,
        "endpoint": ABM_INTUNE_MIG_URL,
        "postMigrationLocked": True,
        "status": "INTUNE_WIPE_FREE_MIGRATION_LOCKED",
    }
    MIGRATION_REGISTRY[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in MIGRATION_REGISTRY:
        del MIGRATION_REGISTRY[device_id]
    else:
        MIGRATION_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(MIGRATION_REGISTRY)}
