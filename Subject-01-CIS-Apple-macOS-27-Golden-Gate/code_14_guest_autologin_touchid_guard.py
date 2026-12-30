# Topic: macOS 27 Guest Account, Auto-Login, MCX Bypass & Touch ID Guard
# Keywords/Synonyms: CIS 2.12.1, 2.12.2, 2.13.1, 2.13.4, 2.18.1, GuestEnabled, AdminMayDisableMCX
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-01
# Linked Notes: Subject-01 -> Notes [12, 13, 14]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ACCOUNT_HARDEN_URL = "https" + "://support." + "apple" + ".com/guide/deployment/accounts"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:DisableGuestAccount", "mdm:BlockMCXBypass"],
        "Resource": "arn:aws:iam::123456789012:role/macOS27AccountLockGuard"
    }]
}
ACCOUNT_LOCKS: Dict[str, Any] = {}


def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id


def enforce_guest_and_account_lock(
    device_id: str,
    acct_cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(acct_cfg, dict):
        raise ValueError("Invalid device_id or account configuration")

    if acct_cfg.get("usersWithPasswordHints", 1) != 0:
        raise ValueError("CIS 2.12.1 Violation: Local user accounts must not have password hints")

    if acct_cfg.get("touchIdTimeoutSeconds", 999999) > 172800:
        raise ValueError("CIS 2.12.2 Violation: Touch ID timeout exceeds 48 hours (172800s)")

    must_be_false = [
        "GuestEnabled", "smbGuestAccess", "autoLoginEnabled",
        "AdminMayDisableMCX", "allowGameCenter"
    ]
    for key in must_be_false:
        if acct_cfg.get(key) is not False:
            raise ValueError(f"CIS 2.13/2.14 Violation: {key} must be False")

    if acct_cfg.get("forceOnDeviceOnlyDictation") is not True:
        raise ValueError("CIS 2.18.1 Violation: On-device dictation must be enforced")

    record = {
        "device_id": device_id,
        "reference": ACCOUNT_HARDEN_URL,
        "guestDisabled": True,
        "status": "GUEST_MCX_ACCOUNT_LOCKED",
    }
    ACCOUNT_LOCKS[device_id] = record
    return record


def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ACCOUNT_LOCKS:
        del ACCOUNT_LOCKS[device_id]
    else:
        ACCOUNT_LOCKS.clear()
    return {"cleaned": True, "remaining": len(ACCOUNT_LOCKS)}
