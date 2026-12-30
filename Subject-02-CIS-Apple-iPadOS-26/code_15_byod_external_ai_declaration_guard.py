# Topic: iPadOS 26 DDM External Intelligence Declaration & Shortcuts AI Guard
# Keywords/Synonyms: external-intelligence.settings, DDM AI, Shortcuts Apple Intelligence, ChatGPT
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
DDM_AI_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/external-intelligence"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:PushExternalIntelligenceDeclaration", "mdm:BlockShortcutsAI"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26ExternalAIDeclarationGuard"
    }]
}
DDM_AI_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_external_ai_declaration(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or external intelligence declaration")

    if cfg.get("externalIntelligenceDeclarationActive") is not True:
        raise ValueError("iPadOS 26 Violation: external-intelligence.settings declaration must be active")

    if cfg.get("allowThirdPartyModelRouting") is not False:
        raise ValueError("iPadOS 26 Violation: Third-party AI model routing (ChatGPT) must be False")

    if cfg.get("allowShortcutsAppleIntelligence") is not False:
        raise ValueError("iPadOS 26 Violation: Apple Intelligence actions in Shortcuts must be False")

    record = {
        "device_id": device_id,
        "reference": DDM_AI_URL,
        "shortcutsAI": False,
        "status": "DDM_EXTERNAL_AI_LOCKED",
    }
    DDM_AI_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in DDM_AI_LOCKS:
        del DDM_AI_LOCKS[device_id]
    else:
        DDM_AI_LOCKS.clear()
    return {"cleaned": True, "remaining": len(DDM_AI_LOCKS)}
