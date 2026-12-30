# Topic: iPadOS 26 Apple Intelligence, Private Cloud Compute & Supervised Lock Guard
# Keywords/Synonyms: CIS 2.9.1, 2.9.6, 3.1.1, WritingTools, PCC, allowExternalIntelligenceIntegrations
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PCC_RELAY_HOST = "apple-relay." + "apple" + ".com"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:DisableAppleIntelligenceFeatures", "mdm:BlockPCCEndpoints"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26AIGovernanceGuard"
    }]
}
AI_IPADOS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_ipados_ai_and_pcc_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Apple Intelligence payload")

    blocked_ai_keys = [
        "allowExternalIntelligenceIntegrations",
        "allowExternalIntelligenceIntegrationsSignIn",
        "allowNotesTranscription",
        "allowNotesTranscriptionSummary",
        "allowMailSummary",
        "allowWritingTools",
        "allowSafariSummary",
        "allowMailSmartReplies",
    ]
    for key in blocked_ai_keys:
        if cfg.get(key) is not False:
            raise ValueError(f"CIS 2.9 Violation: {key} must be False")

    if PCC_RELAY_HOST not in cfg.get("blockedDnsEndpoints", []):
        raise ValueError("CIS 2.9 PCC Violation: Private Cloud Compute relay endpoint must be blocked")

    record = {
        "device_id": device_id,
        "pccBlockedHost": PCC_RELAY_HOST,
        "status": "IPADOS_AI_PCC_HARDENED",
    }
    AI_IPADOS_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in AI_IPADOS_STATE:
        del AI_IPADOS_STATE[device_id]
    else:
        AI_IPADOS_STATE.clear()
    return {"cleaned": True, "remaining": len(AI_IPADOS_STATE)}
