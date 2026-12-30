# Topic: macOS 27 Sharing Daemons, Remote Management & Hostname PII Guard
# Keywords/Synonyms: CIS 2.3.3.1, 2.3.3.11, ScreenSharing, SMB, SSH, ARD, BluetoothSharing
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [5, 6]

import re
from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SHARING_AUDIT_URL = "https" + "://support." + "apple" + ".com/guide/mac-help/sharing"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:DisableSharingDaemons", "mdm:AuditHostnamePII"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27SharingGuard"
    }]
}
SHARING_LOCKS: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_sharing_lockdown(
    device_id: str,
    sharing_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(sharing_cfg, dict):
        raise ValueError("Invalid device_id or sharing configuration")

    forbidden_services = [
        "screenSharing", "fileSharing", "printerSharing", "remoteLogin",
        "remoteManagement", "remoteAppleEvents", "internetSharing",
        "contentCaching", "mediaSharing", "bluetoothSharing"
    ]
    for svc in forbidden_services:
        if sharing_cfg.get(svc) is True:
            raise ValueError(f"CIS 2.3.3 Violation: {svc} must be disabled")

    hostname = str(sharing_cfg.get("computerName", ""))
    if not hostname or re.search(r"(@|\b\d{10,}\b|admin|ceo|personal)", hostname, re.I):
        raise ValueError("CIS 2.3.3.11 Violation: Computer Name missing or exposes PII")

    lock = {
        "device_id": device_id,
        "reference": SHARING_AUDIT_URL,
        "computerName": hostname,
        "status": "ALL_SHARING_DISABLED",
    }
    SHARING_LOCKS[device_id] = lock
    return lock


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in SHARING_LOCKS:
        del SHARING_LOCKS[device_id]
    else:
        SHARING_LOCKS.clear()
    return {"cleaned": True, "remaining": len(SHARING_LOCKS)}
