# Topic: iPadOS 27 Apple Business Manager Apps & Books (VPP) Revocation Guard
# Keywords/Synonyms: CIS 2.0, ABM Apps and Books, VPP, ManagedAppRevocation, BYOD
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [1]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ABM_BOOKS_URL = "https" + "://business." + "apple" + ".com/apps-and-books/licenses"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceABMLicenseControl"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27ABMAppsBooksGuard"
    }]
}
ABM_LICENSE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_abm_apps_and_books(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or ABM Apps & Books payload")

    if cfg.get("abmAppsBooksConfigured") is not True:
        raise ValueError("CIS 2.0 Violation: ABM / ASM Apps and Books portal licensing must be configured")

    if cfg.get("revokeAppOnProfileRemoval") is not True:
        raise ValueError("CIS 2.0 DLP Violation: Managed apps must auto-revoke when BYOD profile is removed")

    record = {
        "device_id": device_id,
        "reference": ABM_BOOKS_URL,
        "licenseOwnership": "Organization-Revocable",
        "status": "ABM_APPS_BOOKS_HARDENED",
    }
    ABM_LICENSE_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ABM_LICENSE_STATE:
        del ABM_LICENSE_STATE[device_id]
    else:
        ABM_LICENSE_STATE.clear()
    return {"cleaned": True, "remaining": len(ABM_LICENSE_STATE)}
