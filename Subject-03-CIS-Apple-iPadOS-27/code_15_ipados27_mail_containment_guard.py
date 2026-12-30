# Topic: iPadOS 27 Enterprise Mail Message Move & Mail Drop DLP Guard
# Keywords/Synonyms: CIS 2.7.1, 2.7.2, AllowMoveMessages, AllowMailDrop, ManagedMailDLP
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
MAIL_SPEC_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/mail"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceMailContainment", "mdm:BlockMailDrop"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27MailGuard"
    }]
}
MAIL_LOCKS: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_enterprise_mail_containment(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or mail policy payload")

    if cfg.get("allowUserToMoveMessages") is not False:
        raise ValueError("CIS 2.7.1 Violation: Allow user to move messages from this account must be False")

    if cfg.get("allowMailDrop") is not False:
        raise ValueError("CIS 2.7.2 Violation: Allow Mail Drop must be False")

    record = {
        "device_id": device_id,
        "reference": MAIL_SPEC_URL,
        "mailDrop": False,
        "status": "ENTERPRISE_MAIL_ISOLATED",
    }
    MAIL_LOCKS[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in MAIL_LOCKS:
        del MAIL_LOCKS[device_id]
    else:
        MAIL_LOCKS.clear()
    return {"cleaned": True, "remaining": len(MAIL_LOCKS)}
