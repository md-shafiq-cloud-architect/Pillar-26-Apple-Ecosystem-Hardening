# Topic: Intune Company Portal DDM VPP/LOB Apps & Return to Service Preservation Guard
# Keywords/Synonyms: DDM VPP Apps, LOB Apps, CompanyPortal, ReturnToService, ManagedAppPreservation
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_APPS_DDM_URL = "https" + "://intune." + "microsoft" + ".com/apps/ios26/ddm-vpp-lob"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:DeployDDMVPPApps", "intune:ConfigureReturnToService"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26DDMAppRTSGuard"
    }]
}
APP_RTS_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_ddm_apps_and_return_to_service(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or DDM app/RTS payload")

    if cfg.get("ddmVppLobDeploymentEnabled") is not True:
        raise ValueError("Dec 2026 Intune Violation: DDM VPP and LOB app deployment must be enabled")

    if cfg.get("returnToServiceWipeUserData") is not True or cfg.get("preserveManagedAppsOnRTS") is not True:
        raise ValueError("iOS 26 RTS Violation: Must wipe user data while preserving managed app binaries")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_APPS_DDM_URL,
        "ddmApps": True,
        "status": "INTUNE_DDM_APPS_RTS_VERIFIED",
    }
    APP_RTS_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in APP_RTS_LOCKS:
        del APP_RTS_LOCKS[device_id]
    else:
        APP_RTS_LOCKS.clear()
    return {"cleaned": True, "remaining": len(APP_RTS_LOCKS)}
