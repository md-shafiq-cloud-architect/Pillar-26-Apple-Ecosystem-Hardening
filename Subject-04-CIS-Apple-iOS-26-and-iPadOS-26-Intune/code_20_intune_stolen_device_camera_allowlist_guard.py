# Topic: Intune iOS 26.4+ Stolen Device Protection & Per-App Camera Allowlist Guard
# Keywords/Synonyms: StolenDeviceProtection, allowedCameraRestrictionBundleIDs, CIS Benchmark Audit
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [1, 10, 12, 13]

from typing import Dict, Any, Set

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_SEC_URL = "https" + "://intune." + "microsoft" + ".com/policies/ios26/stolen-device-camera"
APPROVED_CAMERA_IDS: Set[str] = {"com.microsoft.skype.teams", "com.microsoft.Office.Outlook"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:VerifyStolenDeviceProtection", "intune:EnforceCameraBundleAllowlist"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26StolenCameraGuard"
    }]
}
STOLEN_CAM_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_stolen_protection_and_camera_allowlist(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or stolen protection/camera payload")

    if cfg.get("stolenDeviceProtectionActive") is not True:
        raise ValueError("Sept 2026 OS Violation: Stolen Device Protection must remain active on iOS 26.4+")

    allowed = set(cfg.get("allowedCameraRestrictionBundleIDs", []))
    unauthorized = allowed - APPROVED_CAMERA_IDS
    if not allowed or unauthorized:
        raise ValueError(f"Camera Allowlist Violation: Unauthorized or empty bundle IDs: {sorted(unauthorized)}")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_SEC_URL,
        "approvedCameras": sorted(allowed),
        "status": "INTUNE_STOLEN_CAMERA_HARDENED",
    }
    STOLEN_CAM_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in STOLEN_CAM_STATE:
        del STOLEN_CAM_STATE[device_id]
    else:
        STOLEN_CAM_STATE.clear()
    return {"cleaned": True, "remaining": len(STOLEN_CAM_STATE)}
