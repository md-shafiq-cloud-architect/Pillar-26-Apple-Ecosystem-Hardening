# Topic: Intune macOS 26 Tahoe Setup Assistant FileVault & Disable Prevention Guard
# Keywords/Synonyms: CIS 2.3.1.5, 2.3.1.6, 2.3.2.1, ForceEnableInSetupAssistant, PreventFileVaultDisable
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [2, 3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_FV_OPT_URL = "https" + "://intune." + "microsoft" + ".com/policies/macos26/filevault-options"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:LockFileVaultSetup", "intune:PreventFileVaultDisable"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeFileVaultLockGuard"
    }]
}
FV_LOCK_REGISTRY: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_filevault_setup_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or FileVault options payload")

    if cfg.get("forceEnableInSetupAssistant") is not True or cfg.get("defer") != "Enabled":
        raise ValueError("CIS 2.3.1.5-2.3.1.6 Violation: Force Enable In Setup Assistant and Defer must be active")

    if cfg.get("preventFileVaultFromBeingDisabled") is not True:
        raise ValueError("CIS 2.3.2.1 Violation: Prevent FileVault From Being Disabled must be True")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_FV_OPT_URL,
        "cantDisableFV": True,
        "status": "TAHOE_FILEVAULT_IMMUTABLE",
    }
    FV_LOCK_REGISTRY[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in FV_LOCK_REGISTRY:
        del FV_LOCK_REGISTRY[device_id]
    else:
        FV_LOCK_REGISTRY.clear()
    return {"cleaned": True, "remaining": len(FV_LOCK_REGISTRY)}
