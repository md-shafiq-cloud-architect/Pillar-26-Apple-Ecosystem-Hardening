# Topic: macOS 27 Location Services & TCC Full Disk Access (FDA) Guard
# Keywords/Synonyms: CIS 2.6.1.1, 2.6.1.2, 2.6.1.3, 2.6.2.1, locationd, TCC.db, FullDiskAccess
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [8, 9]

from typing import Dict, Any, Set

EXPECTED_ACCOUNT_ID = "123456789012"
TCC_POLICY_URL = "https" + "://developer." + "apple" + ".com/documentation/security/tcc"
APPROVED_FDA_BUNDLES: Set[str] = {"com.apple.Terminal", "com.crowdstrike.falcon.Agent"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:AuditLocationServices", "mdm:AuditTCCDatabase"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27PrivacyTCCGuard"
    }]
}
PRIVACY_REGISTRY: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_location_and_tcc_guard(
    device_id: str,
    privacy_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(privacy_cfg, dict):
        raise ValueError("Invalid device_id or privacy payload")

    if privacy_cfg.get("LocationServicesEnabled") is not True:
        raise ValueError("CIS 2.6.1.1 Violation: Location Services must be enabled")

    if privacy_cfg.get("ShowSystemServices") is not True:
        raise ValueError("CIS 2.6.1.2 Violation: Location icon in Control Center must be enabled")

    fda_clients = set(privacy_cfg.get("fullDiskAccessClients", []))
    unauthorized = fda_clients - APPROVED_FDA_BUNDLES
    if unauthorized:
        raise ValueError(f"CIS 2.6.2.1 Violation: Unauthorized Full Disk Access apps: {sorted(unauthorized)}")

    record = {
        "device_id": device_id,
        "reference": TCC_POLICY_URL,
        "approved_fda": sorted(fda_clients),
        "status": "LOCATION_TCC_VERIFIED",
    }
    PRIVACY_REGISTRY[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PRIVACY_REGISTRY:
        del PRIVACY_REGISTRY[device_id]
    else:
        PRIVACY_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(PRIVACY_REGISTRY)}
