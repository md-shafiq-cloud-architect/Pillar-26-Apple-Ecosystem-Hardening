# Topic: iPadOS 26 ABM Wipe-Free MDM Migration & ADE Supervision Guard
# Keywords/Synonyms: iPadOS 26 Wipe-Free MDM Migration, ABM, ADE, Supervised, DeviceEnrollment
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [1, 4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ABM_MIGRATION_URL = "https" + "://support." + "apple" + ".com/guide/apple-business-manager/mdm-migration"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:AuthorizeWipeFreeMigration", "mdm:VerifyADESupervision"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26MigrationGuard"
    }]
}
MIGRATION_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_wipe_free_mdm_migration(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or MDM migration payload")

    if cfg.get("enrolledViaADE") is not True or cfg.get("isSupervised") is not True:
        raise ValueError("CIS 1 / ABM Violation: Device must be ADE-enrolled and Supervised")

    if cfg.get("wipeFreeMigrationAuthorized") is not True:
        raise ValueError("iPadOS 26 Violation: ABM Wipe-Free MDM Migration authorization missing")

    if not str(cfg.get("targetMdmServerId", "")).strip():
        raise ValueError("iPadOS 26 Violation: Target ABM MDM Server ID must be specified")

    record = {
        "device_id": device_id,
        "reference": ABM_MIGRATION_URL,
        "targetServer": cfg["targetMdmServerId"],
        "status": "WIPE_FREE_MIGRATION_VERIFIED",
    }
    MIGRATION_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in MIGRATION_LOCKS:
        del MIGRATION_LOCKS[device_id]
    else:
        MIGRATION_LOCKS.clear()
    return {"cleaned": True, "remaining": len(MIGRATION_LOCKS)}
