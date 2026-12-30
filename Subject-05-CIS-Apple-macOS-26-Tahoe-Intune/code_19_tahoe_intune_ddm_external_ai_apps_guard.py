# Topic: Intune macOS 26 Tahoe DDM External Intelligence & Mail/Notes/Safari AI Block Guard
# Keywords/Synonyms: CIS 2.14.1.1, 2.14.2.1.3.1, ExternalIntelligence, SmartReplies, Transcription
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [12, 13]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_AI_APP_URL = "https" + "://intune." + "microsoft" + ".com/ddm/macos26/intelligence-apps"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:BlockExternalIntelligence", "intune:BlockAppIntelligenceFeatures"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeAppAIGuard"
    }]
}
AI_APP_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_external_and_app_ai_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or DDM intelligence payload")

    if cfg.get("externalAllowSignIn") != "Blocked" or cfg.get("externalEnabled") != "Disabled":
        raise ValueError("CIS 2.14.1 Violation: External Intelligence Sign-In and Enabled must be Blocked/Disabled")

    blocked_app_features = [
        "mailAllowSmartReplies",
        "mailAllowSummary",
        "notesAllowTranscription",
        "notesAllowTranscriptionSummary",
        "safariAllowSummary",
    ]
    for feat in blocked_app_features:
        if cfg.get(feat) != "Blocked":
            raise ValueError(f"CIS 2.14.2.1 Violation: {feat} must be Blocked")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_AI_APP_URL,
        "externalAI": "Disabled",
        "status": "TAHOE_EXTERNAL_APP_AI_LOCKED",
    }
    AI_APP_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in AI_APP_LOCKS:
        del AI_APP_LOCKS[device_id]
    else:
        AI_APP_LOCKS.clear()
    return {"cleaned": True, "remaining": len(AI_APP_LOCKS)}
