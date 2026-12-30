# Topic: macOS 27 iCloud Sync, Desktop/Documents & Security Key Guard
# Keywords/Synonyms: CIS 2.1.1.1, 2.1.1.2, 2.1.1.3, 2.1.1.4, 2.1.1.5, 2.1.1.6, iCloud, FIDO2
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [3, 4]

import json
from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ICLOUD_MGMT_URL = "https" + "://icloud." + "apple" + ".com/enterprise/policy"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceApplicationAccess", "mdm:AuditAppleAccount"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27iCloudAuditor"
    }]
}
ICLOUD_STATE: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_icloud_guard(
    device_id: str,
    profile: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(profile, dict):
        raise ValueError("Invalid device_id or iCloud profile payload")

    if profile.get("allowCloudDesktopAndDocuments") is not False:
        raise ValueError("CIS 2.1.1.3 Violation: Desktop & Documents sync must be False")

    blocked_sync_keys = [
        "allowCloudKeychainSync",
        "allowCloudDocumentSync",
        "allowCloudFreeform",
    ]
    for key in blocked_sync_keys:
        if profile.get(key) is not False:
            raise ValueError(f"CIS 2.1.1 Violation: {key} must be False for enterprise")

    security_keys = profile.get("hardwareSecurityKeysCount", 0)
    if not isinstance(security_keys, int) or security_keys < 2:
        raise ValueError("CIS 2.1.1.4 Violation: Minimum 2 hardware security keys required")

    if profile.get("mdmManaged") and profile.get("allowFindMyDevice") is True:
        raise ValueError("CIS 2.1.1.6 Violation: Personal Find My Mac must be disabled on MDM")

    record = {
        "device_id": device_id,
        "endpoint": ICLOUD_MGMT_URL,
        "security_keys": security_keys,
        "status": "ICLOUD_ISOLATED",
    }
    ICLOUD_STATE[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ICLOUD_STATE:
        del ICLOUD_STATE[device_id]
    else:
        ICLOUD_STATE.clear()
    return {"cleaned": True, "remaining": len(ICLOUD_STATE)}
