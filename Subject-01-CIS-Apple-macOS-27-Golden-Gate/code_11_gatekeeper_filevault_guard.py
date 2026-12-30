# Topic: macOS 27 Gatekeeper, FileVault, Lockdown Mode & Admin Auth Guard
# Keywords/Synonyms: CIS 2.6.5, 2.6.6, 2.6.7, 2.6.8, spctl, FileVault, dontAllowFDEDisable
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
CORE_SEC_URL = "https" + "://support." + "apple" + ".com/guide/security/platform-security"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceGatekeeper", "mdm:EscrowFileVaultKey"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27CoreSecurityGuard"
    }]
}
CORE_SECURITY_LOCKS: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_gatekeeper_and_filevault(
    device_id: str,
    sec_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(sec_cfg, dict):
        raise ValueError("Invalid device_id or core security payload")

    if sec_cfg.get("EnableAssessment") is not True or sec_cfg.get("AllowIdentifiedDevelopers") is not True:
        raise ValueError("CIS 2.6.5 Violation: Gatekeeper assessment and identified developers must be True")

    if sec_cfg.get("fileVaultEnabled") is not True or sec_cfg.get("dontAllowFDEDisable") is not True:
        raise ValueError("CIS 2.6.6 Violation: FileVault must be active and locked against disable")

    if sec_cfg.get("recoveryKeyEscrowed") is not True:
        raise ValueError("CIS 2.6.6 Key Escrow Violation: FileVault recovery key must be escrowed")

    if sec_cfg.get("requireAdminForSystemPreferences") is not True:
        raise ValueError("CIS 2.6.8 Violation: Admin password required for system-wide settings")

    record = {
        "device_id": device_id,
        "reference": CORE_SEC_URL,
        "lockdownMode": bool(sec_cfg.get("LDMGlobalEnabled", False)),
        "status": "GATEKEEPER_FILEVAULT_LOCKED",
    }
    CORE_SECURITY_LOCKS[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CORE_SECURITY_LOCKS:
        del CORE_SECURITY_LOCKS[device_id]
    else:
        CORE_SECURITY_LOCKS.clear()
    return {"cleaned": True, "remaining": len(CORE_SECURITY_LOCKS)}
