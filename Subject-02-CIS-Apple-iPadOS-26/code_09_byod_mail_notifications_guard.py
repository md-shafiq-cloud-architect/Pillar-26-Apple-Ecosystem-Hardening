# Topic: iPadOS 26 Enterprise Mail Isolation, Mail Drop & Managed Notifications Guard
# Keywords/Synonyms: CIS 2.7.1, 2.7.2, 2.8.1, PreventMove, allowMailDrop, ManagedAppNotifications
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-02
# Linked Notes: Subject-02 -> Notes [4, 5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
MAIL_POLICY_URL = "https" + "://developer." + "apple" + ".com/documentation/devicemanagement/mail"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceMailContainment", "mdm:ConfigureAppNotifications"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS26MailNotifyGuard"
    }]
}
MAIL_NOTIFY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_mail_and_notifications(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or mail/notification payload")

    if cfg.get("allowMoveMessagesFromAccount") is not False:
        raise ValueError("CIS 2.7.1 Violation: Moving messages from managed mail account must be False")

    if cfg.get("allowMailDrop") is not False:
        raise ValueError("CIS 2.7.2 Violation: Allow Mail Drop must be False")

    if cfg.get("managedAppNotificationsConfigured") is not True:
        raise ValueError("CIS 2.8.1 Violation: Notification settings must be configured for all managed apps")

    record = {
        "device_id": device_id,
        "reference": MAIL_POLICY_URL,
        "mailDropAllowed": False,
        "status": "MAIL_NOTIFICATIONS_HARDENED",
    }
    MAIL_NOTIFY_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in MAIL_NOTIFY_STATE:
        del MAIL_NOTIFY_STATE[device_id]
    else:
        MAIL_NOTIFY_STATE.clear()
    return {"cleaned": True, "remaining": len(MAIL_NOTIFY_STATE)}
