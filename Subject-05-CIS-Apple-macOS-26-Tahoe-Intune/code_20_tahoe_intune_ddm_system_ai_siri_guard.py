# Topic: Intune macOS 26 Tahoe Writing Tools, Image Playground, Genmoji, Dictation & Siri Guard
# Keywords/Synonyms: CIS 2.14.2.2, 2.14.3.1, WritingTools, ImagePlayground, Genmoji, SiriDisabled
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-05
# Linked Notes: Subject-05 -> Notes [13]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_SYS_AI_URL = "https" + "://intune." + "microsoft" + ".com/ddm/macos26/system-ai-siri"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:BlockSystemIntelligence", "intune:DisableMacSiri"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneTahoeSystemAISiriGuard"
    }]
}
SYS_AI_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_tahoe_system_ai_and_siri_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or system AI/Siri payload")

    blocked_sys_ai = [
        "allowWritingTools",
        "allowImagePlayground",
        "allowAppleIntelligenceReport",
        "allowGenmoji",
    ]
    for item in blocked_sys_ai:
        if cfg.get(item) != "Blocked":
            raise ValueError(f"CIS 2.14.2 Violation: {item} must be Blocked")

    if cfg.get("forceOnDeviceOnlyDictation") != "Enabled" or cfg.get("siriEnabled") != "Disabled":
        raise ValueError("CIS 2.14.2.5/2.14.3.1 Violation: On-device dictation Enabled and Siri Disabled required")

    record = {
        "device_id": device_id,
        "endpoint": INTUNE_SYS_AI_URL,
        "siri": "Disabled",
        "status": "TAHOE_SYSTEM_AI_SIRI_LOCKED",
    }
    SYS_AI_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SYS_AI_STATE:
        del SYS_AI_STATE[device_id]
    else:
        SYS_AI_STATE.clear()
    return {"cleaned": True, "remaining": len(SYS_AI_STATE)}
