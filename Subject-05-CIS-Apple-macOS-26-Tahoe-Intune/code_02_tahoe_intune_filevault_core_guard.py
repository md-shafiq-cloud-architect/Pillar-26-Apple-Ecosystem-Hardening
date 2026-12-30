# Topic: Intune macOS 26 Tahoe FileVault Core Activation & Zero-Bypass Guard
# Keywords/Synonyms: CIS 2.3.1.1, 2.3.1.2, 2.3.1.3, 2.3.1.4, FileVault2, MaxBypassAttempts0
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_FV_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/filevault-core"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceMacFileVault", "intune:HideRecoveryKey"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeFileVaultCoreGuard"
    }]
}
FV_CORE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_filevault_core(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or FileVault payload")

    if cfg.get("userEntersMissingInfo") is not True or cfg.get("fileVaultEnable") != "On":
        raise ValueError("CIS 2.3.1.1-2.3.1.2 Violation: FileVault must be On with User Enters Missing Info = True")

    if cfg.get("deferForceAtUserLoginMaxBypassAttempts", 99) != 0:
        raise ValueError("CIS 2.3.1.3 Violation: Max bypass attempts must be 0")

    if cfg.get("showRecoveryKey") != "Disabled":
        raise ValueError("CIS 2.3.1.4 Violation: Show Recovery Key must be Disabled")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_FV_URL,
        "maxBypass": 0,
        "status": "TAHOE_FILEVAULT_CORE_LOCKED",
    }
    FV_CORE_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in FV_CORE_STATE:
        del FV_CORE_STATE[device_id]
    else:
        FV_CORE_STATE.clear()
    return {"cleaned": True, "remaining": len(FV_CORE_STATE)}
