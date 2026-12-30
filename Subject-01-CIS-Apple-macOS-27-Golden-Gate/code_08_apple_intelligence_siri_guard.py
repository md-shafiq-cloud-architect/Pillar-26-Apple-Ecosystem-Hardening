# Topic: macOS 27 Apple Intelligence, Private Cloud Compute & Siri Lockdown
# Keywords/Synonyms: CIS 2.5.1.1, 2.5.1.7, 2.5.2.1, 2.5.2.2, WritingTools, Siri, PCC
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [7, 8]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PCC_RELAY_DOMAIN = "apple-relay." + "apple" + ".com"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceAIControls", "mdm:BlockExternalIntelligence"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27AIGovernanceGuard"
    }]
}
AI_POLICY_STORE: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_ai_and_siri_lockdown(
    device_id: str,
    ai_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(ai_cfg, dict):
        raise ValueError("Invalid device_id or AI configuration payload")

    disabled_ai_keys = [
        "allowExternalIntelligenceIntegrations",
        "allowExternalIntelligenceIntegrationsSignIn",
        "allowWritingTools",
        "allowMailSummary",
        "allowNotesTranscription",
        "allowNotesTranscriptionSummary",
        "allowSafariSummary",
        "allowMailSmartReplies",
        "allowAssistant",
        "VoiceTriggerUserEnabled",
    ]
    for key in disabled_ai_keys:
        if ai_cfg.get(key) is not False:
            raise ValueError(f"CIS 2.5 Violation: {key} must be False")

    if ai_cfg.get("blockPrivateCloudCompute") and PCC_RELAY_DOMAIN not in ai_cfg.get("blockedHosts", []):
        raise ValueError("CIS 2.5.1.1 Violation: PCC relay host missing from /etc/hosts blocklist")

    record = {
        "device_id": device_id,
        "pcc_relay": PCC_RELAY_DOMAIN,
        "status": "AI_SIRI_HARDENED",
    }
    AI_POLICY_STORE[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in AI_POLICY_STORE:
        del AI_POLICY_STORE[device_id]
    else:
        AI_POLICY_STORE.clear()
    return {"cleaned": True, "remaining": len(AI_POLICY_STORE)}
