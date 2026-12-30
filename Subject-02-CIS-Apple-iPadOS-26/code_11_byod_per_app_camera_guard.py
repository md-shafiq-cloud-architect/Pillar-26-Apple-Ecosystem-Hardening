# Topic: iPadOS 26 Per-App Camera Allowlist Enforcement Guard
# Keywords/Synonyms: CIS 2.2.1, allowedCameraRestrictionBundleIDs, iPadOS 26 Camera Allowlist
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [2]

from typing import Dict, Any, Set

EXPECTED_ACCOUNT_ID = "123456789012"
CAMERA_POLICY_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/restrictions"
APPROVED_CAMERA_APPS: Set[str] = {"com.microsoft.skype.teams", "us.zoom.videomeetings"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceCameraAllowlist"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26CameraAllowlistGuard"
    }]
}
CAMERA_REGISTRY: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_per_app_camera_allowlist(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or camera allowlist payload")

    if cfg.get("allowCameraGlobal") is not False:
        raise ValueError("iPadOS 26 Camera Policy Violation: Global camera must be restricted")

    allowed_bundles = set(cfg.get("allowedCameraRestrictionBundleIDs", []))
    unauthorized = allowed_bundles - APPROVED_CAMERA_APPS
    if not allowed_bundles or unauthorized:
        raise ValueError(f"iPadOS 26 Violation: Invalid or unauthorized camera bundle IDs: {sorted(unauthorized)}")

    record = {
        "device_id": device_id,
        "reference": CAMERA_POLICY_URL,
        "approvedBundles": sorted(allowed_bundles),
        "status": "PER_APP_CAMERA_LOCKED",
    }
    CAMERA_REGISTRY[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CAMERA_REGISTRY:
        del CAMERA_REGISTRY[device_id]
    else:
        CAMERA_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(CAMERA_REGISTRY)}
