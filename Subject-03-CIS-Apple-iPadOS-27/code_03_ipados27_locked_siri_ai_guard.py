# Topic: iPadOS 27 Locked Siri, Visual Intelligence & External AI Declaration Guard
# Keywords/Synonyms: CIS 2.2.1.1, Siri AI, Visual Intelligence, external-intelligence.settings
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
AI_DDM_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/external-intelligence"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:DisableLockedSiri", "mdm:EnforceExternalAIDeclaration"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27SiriAIGuard"
    }]
}
SIRI_AI_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_locked_siri_and_ai(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Siri/AI restriction payload")

    if cfg.get("allowSiriWhileLocked") is not False:
        raise ValueError("CIS 2.2.1.1 Violation: Allow Siri while device is locked must be False")

    if cfg.get("externalIntelligenceEnabled") is not False or cfg.get("externalIntelligenceAllowSignIn") is not False:
        raise ValueError("iPadOS 27 DDM Violation: External AI extensions and sign-in must be False")

    if cfg.get("allowVisualIntelligence") is not False:
        raise ValueError("iPadOS 27 AI Violation: Visual Intelligence must be restricted on managed profiles")

    record = {
        "device_id": device_id,
        "reference": AI_DDM_URL,
        "siriWhileLocked": False,
        "status": "SIRI_AND_AI_HARDENED",
    }
    SIRI_AI_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SIRI_AI_STATE:
        del SIRI_AI_STATE[device_id]
    else:
        SIRI_AI_STATE.clear()
    return {"cleaned": True, "remaining": len(SIRI_AI_STATE)}
