# Topic: iPadOS 27.3 Shared iPad Authenticated Guest Mode Session Isolation Guard
# Keywords/Synonyms: iPadOS 27.3, Shared iPad, AuthenticatedGuestMode, EphemeralSessionWipe
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-26-Apple-Ecosystem-Hardening | Subject-03
# Linked Notes: Subject-03 -> Notes [4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SHARED_IPAD_URL = "https" + "://support." + "apple" + ".com/guide/deployment/shared-ipad-overview"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["mdm:EnforceAuthenticatedGuestMode"],
        "Resource": "arn:aws:iam::123456789012:role/iPadOS27SharedGuestGuard"
    }]
}
GUEST_SESSION_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = (
        sts_client.get_caller_identity().get("Account", "")
        if sts_client is not None
        else EXPECTED_ACCOUNT_ID
    )
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_shared_ipad_guest_mode(
    device_id: str,
    cfg: Dict[str, Any],
    sts_client: Any = None
) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Shared iPad payload")

    if cfg.get("authenticatedGuestModeEnabled") is not True:
        raise ValueError("iPadOS 27.3 Violation: Authenticated Guest Mode must be enabled for Shared iPad")

    if cfg.get("wipeGuestDataOnLogout") is not True:
        raise ValueError("iPadOS 27.3 DLP Violation: Guest session data must auto-wipe on logout")

    record = {
        "device_id": device_id,
        "reference": SHARED_IPAD_URL,
        "autoWipeOnLogout": True,
        "status": "SHARED_IPAD_GUEST_HARDENED",
    }
    GUEST_SESSION_STATE[device_id] = record
    return record

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in GUEST_SESSION_STATE:
        del GUEST_SESSION_STATE[device_id]
    else:
        GUEST_SESSION_STATE.clear()
    return {"cleaned": True, "remaining": len(GUEST_SESSION_STATE)}
