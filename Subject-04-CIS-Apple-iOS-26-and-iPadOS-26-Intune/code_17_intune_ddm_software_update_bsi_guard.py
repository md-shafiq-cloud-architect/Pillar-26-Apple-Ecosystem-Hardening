# Topic: Intune iOS/iPadOS 26 DDM Software Update Enforce Latest & BSI Guard
# Keywords/Synonyms: DDM, SoftwareUpdateEnforceLatest, BackgroundSecurityImprovements, BSI
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-04
# Linked Notes: Subject-04 -> Notes [10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_DDM_UPD_URL = "https" + "://intune." + "microsoft" + ".com/settings-catalog/ddm-software-update"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:PushDDMSoftwareUpdate", "intune:EnableBSI"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneIOS26DDMUpdateGuard"
    }]
}
DDM_UPDATE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_intune_ddm_updates_and_bsi(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or DDM software update payload")

    if cfg.get("ddmSoftwareUpdateEnforceLatest") is not True:
        raise ValueError("2026 Intune DDM Violation: Software Update Enforce Latest must be active")

    if cfg.get("backgroundSecurityImprovementsEnabled") is not True:
        raise ValueError("2026 Security Violation: Background Security Improvements (BSI) must be enabled")

    if cfg.get("legacyMdmUpdatePayloadUsed") is True:
        raise ValueError("Deprecation Violation: Legacy MDM software update payloads are deprecated in iOS 26+")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_DDM_UPD_URL,
        "bsiActive": True,
        "status": "INTUNE_DDM_BSI_HARDENED",
    }
    DDM_UPDATE_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in DDM_UPDATE_STATE:
        del DDM_UPDATE_STATE[device_id]
    else:
        DDM_UPDATE_STATE.clear()
    return {"cleaned": True, "remaining": len(DDM_UPDATE_STATE)}
