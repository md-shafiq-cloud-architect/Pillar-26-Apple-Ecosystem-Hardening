# Topic: iPadOS 27.3 Declarative Account Takeover Without Device Wipe Guard
# Keywords/Synonyms: iPadOS 27.3, DeclarativeAccountTakeover, DDM Migration, MailAccountAsset
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
DDM_TAKEOVER_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/declarative-accounts"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:ExecuteDeclarativeAccountTakeover"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27AccountTakeoverGuard"
    }]
}
TAKEOVER_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_declarative_account_takeover(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or declarative takeover payload")

    if cfg.get("declarativeAccountTakeoverEnabled") is not True:
        raise ValueError("iPadOS 27.3 Violation: Declarative Account Takeover must be enabled")

    if cfg.get("legacyPayloadDeprecationsMigrated") is not True:
        raise ValueError("iPadOS 27 DDM Violation: Legacy password/restriction payloads must migrate to DDM")

    record = {
        "device_id": device_id,
        "reference": DDM_TAKEOVER_URL,
        "wipeFreeTakeover": True,
        "status": "DECLARATIVE_ACCOUNT_TAKEOVER_READY",
    }
    TAKEOVER_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in TAKEOVER_STATE:
        del TAKEOVER_STATE[device_id]
    else:
        TAKEOVER_STATE.clear()
    return {"cleaned": True, "remaining": len(TAKEOVER_STATE)}
