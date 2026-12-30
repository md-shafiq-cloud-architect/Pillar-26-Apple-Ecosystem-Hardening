# Topic: iPadOS 26 ABM Apps & Books (VPP) Managed App Assignment Guard
# Keywords/Synonyms: CIS 2.0, VPP, Apple Business Manager Apps and Books, ManagedApps
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [1]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ABM_APPS_URL = "https" + "://business." + "apple" + ".com/apps-and-books/managed-distribution"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:AssignManagedApps", "mdm:RevokeUnlicensedApps"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26VPPDistributionGuard"
    }]
}
VPP_REGISTRY: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_vpp_managed_apps(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or ABM Apps & Books payload")

    if cfg.get("abmAppsAndBooksTokenValid") is not True:
        raise ValueError("CIS 2.0 Violation: Valid ABM Apps and Books (VPP) token is required")

    if cfg.get("appLicenseRetainedByOrg") is not True:
        raise ValueError("CIS 2.0 Violation: Managed app licenses must remain revocable by organization")

    if cfg.get("removeManagedAppsOnUnenroll") is not True:
        raise ValueError("CIS 2.0 DLP Violation: Managed apps must auto-remove upon MDM unenrollment")

    record = {
        "device_id": device_id,
        "reference": ABM_APPS_URL,
        "autoRemoveOnUnenroll": True,
        "status": "VPP_MANAGED_APPS_LOCKED",
    }
    VPP_REGISTRY[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in VPP_REGISTRY:
        del VPP_REGISTRY[device_id]
    else:
        VPP_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(VPP_REGISTRY)}
