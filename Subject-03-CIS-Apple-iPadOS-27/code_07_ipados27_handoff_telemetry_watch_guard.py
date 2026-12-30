# Topic: iPadOS 27 Handoff Block, Diagnostic Telemetry & Apple Watch Wrist Guard
# Keywords/Synonyms: CIS 2.2.1.10, 2.2.1.11, 2.2.1.12, AllowHandoff, WristDetection, Telemetry
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
CONTINUITY_URL = "https" + "://support." + "apple" + ".com/guide/deployment/restrictions-payload"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:DisableHandoff", "mdm:EnforceWristDetection"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27HandoffWatchGuard"
    }]
}
HANDOFF_WATCH_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_handoff_telemetry_and_watch(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or continuity/watch payload")

    if cfg.get("allowHandoff") is not False:
        raise ValueError("CIS 2.2.1.10 Violation: Allow Handoff must be False")

    if cfg.get("allowDiagnosticSubmission") is not False:
        raise ValueError("CIS 2.2.1.11 Violation: Sending diagnostic and usage data must be False")

    if cfg.get("forceAppleWatchWristDetection") is not True:
        raise ValueError("CIS 2.2.1.12 Violation: Force Apple Watch wrist detection must be True")

    record = {
        "device_id": device_id,
        "reference": CONTINUITY_URL,
        "wristDetection": True,
        "status": "HANDOFF_TELEMETRY_WATCH_LOCKED",
    }
    HANDOFF_WATCH_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in HANDOFF_WATCH_STATE:
        del HANDOFF_WATCH_STATE[device_id]
    else:
        HANDOFF_WATCH_STATE.clear()
    return {"cleaned": True, "remaining": len(HANDOFF_WATCH_STATE)}
