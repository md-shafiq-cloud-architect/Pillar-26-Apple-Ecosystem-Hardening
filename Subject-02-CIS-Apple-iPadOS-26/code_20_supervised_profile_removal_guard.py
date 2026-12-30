# Topic: iPadOS 26 Institutionally-Owned Supervised Profile Non-Removal Guard
# Keywords/Synonyms: CIS 3.1.1, ProfileRemoval Never, Institutionally-Owned, Supervised MDM
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [1, 5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SUPERVISED_LOCK_URL = "https" + "://support." + "apple" + ".com/guide/deployment/supervision"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:LockInstitutionalProfile", "mdm:EnforceSupervisedState"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26InstitutionalLockGuard"
    }]
}
SUPERVISED_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_supervised_profile_non_removal(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or supervised profile payload")

    if cfg.get("ownershipType") != "Institutionally-Owned" or cfg.get("isSupervised") is not True:
        raise ValueError("CIS 3.1.1 Violation: Device must be Institutionally-Owned and Supervised")

    if cfg.get("profileRemovalControl") != "Never":
        raise ValueError("CIS 3.1.1 Violation: Controls when profile can be removed must be set to Never")

    record = {
        "device_id": device_id,
        "reference": SUPERVISED_LOCK_URL,
        "profileRemoval": "Never",
        "status": "SUPERVISED_PROFILE_LOCKED",
    }
    SUPERVISED_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SUPERVISED_LOCKS:
        del SUPERVISED_LOCKS[device_id]
    else:
        SUPERVISED_LOCKS.clear()
    return {"cleaned": True, "remaining": len(SUPERVISED_LOCKS)}
