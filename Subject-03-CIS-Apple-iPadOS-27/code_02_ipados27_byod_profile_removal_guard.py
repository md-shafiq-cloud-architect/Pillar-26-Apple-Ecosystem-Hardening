# Topic: iPadOS 27 BYOD Profile Removable Control Guard
# Keywords/Synonyms: CIS 2.1.2, ProfileRemoval Always, End-User Owned, VPN & Device Management
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [1, 2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PROFILE_SPEC_URL = "https" + "://support." + "apple" + ".com/guide/deployment/configuration-profiles"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:AuditBYODProfileRemoval"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27ProfileRemovalGuard"
    }]
}
PROFILE_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_byod_profile_removable(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or profile security payload")

    if cfg.get("ownershipType") != "End-User-Owned":
        raise ValueError("CIS 2.1.2 Scope Violation: Expected End-User-Owned BYOD device")

    if cfg.get("profileRemovalControl") != "Always":
        raise ValueError("CIS 2.1.2 Violation: Controls when the profile can be removed must be Always")

    record = {
        "device_id": device_id,
        "reference": PROFILE_SPEC_URL,
        "profileRemoval": "Always",
        "status": "BYOD_PROFILE_REMOVABLE_VERIFIED",
    }
    PROFILE_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PROFILE_LOCKS:
        del PROFILE_LOCKS[device_id]
    else:
        PROFILE_LOCKS.clear()
    return {"cleaned": True, "remaining": len(PROFILE_LOCKS)}
