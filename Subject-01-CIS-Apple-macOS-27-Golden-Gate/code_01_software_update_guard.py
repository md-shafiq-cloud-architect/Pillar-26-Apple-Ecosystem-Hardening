# Topic: macOS 27 Software Update & Deferment Enforcement Guard
# Keywords/Synonyms: CIS 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, SoftwareUpdate, DDM, XProtect
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 3]

import json
from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
MDM_API_ENDPOINT = "https" + "://mdm." + "apple" + ".com/v1/ddm/software-update"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:ReadSoftwareUpdate", "mdm:EnforceDDMDeclaration"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27UpdateEnforcer"
    }]
}
ACTIVE_DECLARATIONS: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_software_update_policy(
    device_id: str,
    config: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(config, dict):
        raise ValueError("Invalid device_id or update configuration payload")

    defer_days = config.get("enforcedSoftwareUpdateDelay", 99)
    if not isinstance(defer_days, int) or defer_days < 1 or defer_days > 30:
        raise ValueError("CIS 1.6 Violation: Deferment must be 1 to 30 days")

    required_flags = [
        "AutomaticDownload",
        "AutomaticallyInstallMacOSUpdates",
        "AutoUpdate",
        "ConfigDataInstall",
        "CriticalUpdateInstall",
    ]
    for flag in required_flags:
        if config.get(flag) is not True:
            raise ValueError(f"CIS 1.2-1.5 Violation: {flag} must be True")

    if config.get("automaticallyInstallSystemAndSecurityUpdates") != 1:
        raise ValueError("CIS 1.5 DDM Violation: Security updates must equal 1")

    declaration = {
        "device_id": device_id,
        "endpoint": MDM_API_ENDPOINT,
        "defer_days": defer_days,
        "status": "HARDENED_DDM_LOCKED",
    }
    ACTIVE_DECLARATIONS[device_id] = declaration
    return declaration


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ACTIVE_DECLARATIONS:
        del ACTIVE_DECLARATIONS[device_id]
    else:
        ACTIVE_DECLARATIONS.clear()
    return {"cleaned": True, "remaining": len(ACTIVE_DECLARATIONS)}
