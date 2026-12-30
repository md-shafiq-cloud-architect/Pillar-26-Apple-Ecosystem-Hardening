# Topic: iPadOS 26 Managed Open-In Containerization & AirDrop Isolation Guard
# Keywords/Synonyms: CIS 2.2.1.7, 2.2.1.8, 2.2.1.9, allowOpenFromManagedToUnmanaged, AirDrop
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [2, 3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
DLP_CONTAINER_URL = "https" + "://support." + "apple" + ".com/guide/deployment/managed-open-in"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceManagedOpenIn", "mdm:IsolateAirDropDestination"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26DataContainmentGuard"
    }]
}
CONTAINER_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_managed_openin_and_airdrop(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or data containment payload")

    if cfg.get("allowOpenFromManagedToUnmanaged") is not False:
        raise ValueError("CIS 2.2.1.7 Violation: Managed-to-unmanaged document sharing must be False")

    if cfg.get("allowOpenFromUnmanagedToManaged") is not False:
        raise ValueError("CIS 2.2.1.8 Violation: Unmanaged-to-managed document sharing must be False")

    if cfg.get("treatAirDropAsUnmanaged") is not True:
        raise ValueError("CIS 2.2.1.9 Violation: AirDrop must be treated as an unmanaged destination")

    record = {
        "device_id": device_id,
        "reference": DLP_CONTAINER_URL,
        "airDropUnmanaged": True,
        "status": "MANAGED_DATA_ISOLATED",
    }
    CONTAINER_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CONTAINER_LOCKS:
        del CONTAINER_LOCKS[device_id]
    else:
        CONTAINER_LOCKS.clear()
    return {"cleaned": True, "remaining": len(CONTAINER_LOCKS)}
