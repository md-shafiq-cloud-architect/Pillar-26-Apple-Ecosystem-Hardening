# Topic: iPadOS 27 Managed Open-In Container & AirDrop DLP Guard
# Keywords/Synonyms: CIS 2.2.1.7, 2.2.1.8, 2.2.1.9, ManagedOpenIn, ShortcutBypassFix, AirDrop
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
DLP_SPEC_URL = "https" + "://support." + "apple" + ".com/guide/deployment/managed-open-in"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceManagedOpenInBoundaries", "mdm:RestrictAirDropDLP"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27ManagedOpenInGuard"
    }]
}
OPENIN_LOCKS: Dict[str, Any] = {}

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
        raise ValueError("Invalid device_id or Managed Open-In payload")

    if cfg.get("allowDocsManagedToUnmanaged") is not False:
        raise ValueError("CIS 2.2.1.7 Violation: Managed-to-unmanaged document flow must be False")

    if cfg.get("allowDocsUnmanagedToManaged") is not False:
        raise ValueError("CIS 2.2.1.8 Violation: Unmanaged-to-managed document flow must be False")

    if cfg.get("treatAirDropAsUnmanaged") is not True:
        raise ValueError("CIS 2.2.1.9 Violation: AirDrop must be treated as unmanaged destination")

    if cfg.get("osBuildPatched27_2Plus") is not True:
        raise ValueError("iPadOS 27.2 Security Violation: Save-file Shortcut Managed Open-In bypass fix required")

    record = {
        "device_id": device_id,
        "reference": DLP_SPEC_URL,
        "airDropIsolated": True,
        "status": "MANAGED_OPENIN_AIRDROP_LOCKED",
    }
    OPENIN_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in OPENIN_LOCKS:
        del OPENIN_LOCKS[device_id]
    else:
        OPENIN_LOCKS.clear()
    return {"cleaned": True, "remaining": len(OPENIN_LOCKS)}
