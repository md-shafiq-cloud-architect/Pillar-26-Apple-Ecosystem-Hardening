# Topic: Intune macOS 26 Tahoe Continuity, AirDrop, iPhone Mirroring & Universal Control Guard
# Keywords/Synonyms: CIS 2.8.9, 2.8.15, 2.8.21, 2.8.22, 2.8.33, 2.8.35, 2.8.38, iPhoneMirroring
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [5, 6, 7, 8]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_CONT_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/continuity-isolation"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:IsolateMacContinuity"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeContinuityGuard"
    }]
}
CONTINUITY_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_continuity_isolation(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or continuity payload")

    false_keys = [
        "allowActivityContinuation",
        "allowAutoUnlock",
        "allowFindMyFriends",
        "allowAirDrop",
        "allowiPhoneMirroring",
        "allowUniversalControl",
        "allowiTunesFileSharing",
    ]
    for key in false_keys:
        if cfg.get(key) is not False:
            raise ValueError(f"CIS 2.8 Continuity Violation: {key} must be False")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_CONT_URL,
        "airDropAndMirroringBlocked": True,
        "status": "TAHOE_CONTINUITY_ISOLATED",
    }
    CONTINUITY_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CONTINUITY_LOCKS:
        del CONTINUITY_LOCKS[device_id]
    else:
        CONTINUITY_LOCKS.clear()
    return {"cleaned": True, "remaining": len(CONTINUITY_LOCKS)}
