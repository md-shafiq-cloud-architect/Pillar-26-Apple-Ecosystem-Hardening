# Topic: iPadOS 27 Natural Language Calendar Event Editing & AI Restriction Guard
# Keywords/Synonyms: iPadOS 27 Calendar AI, NaturalLanguageCalendarEditing, MDM AI Restrictions
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
CALENDAR_AI_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/ai-restrictions"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:RestrictCalendarNLEditing"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27CalendarAIGuard"
    }]
}
CALENDAR_AI_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_calendar_nl_ai_lock(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Calendar AI payload")

    if cfg.get("allowNaturalLanguageCalendarEditing") is not False:
        raise ValueError("iPadOS 27 AI Violation: Natural Language Calendar Event Editing must be False")

    if cfg.get("allowSiriCalendarSuggestions") is not False:
        raise ValueError("iPadOS 27 Privacy Violation: Siri Calendar suggestions must be False")

    record = {
        "device_id": device_id,
        "reference": CALENDAR_AI_URL,
        "calendarNLRestricted": True,
        "status": "CALENDAR_NL_AI_LOCKED",
    }
    CALENDAR_AI_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CALENDAR_AI_LOCKS:
        del CALENDAR_AI_LOCKS[device_id]
    else:
        CALENDAR_AI_LOCKS.clear()
    return {"cleaned": True, "remaining": len(CALENDAR_AI_LOCKS)}
